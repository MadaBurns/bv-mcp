// SPDX-License-Identifier: BUSL-1.1
/**
 * Each minute the scheduler can run the shared Nimbus shard itself and send the remaining shards to
 * independent tail queues, whose consumers run each shard's tick (src/tailer/index.ts) over its own logs, with
 * its own cursors, kill-switch check and ledger row update.
 *
 * Why a queue: an invocation can have only HEADER_SLOTS requests waiting for headers, and one invocation could not
 * read the logs as fast as they grow (measured 2026-10-22: about 212k entries a minute against about 22k read). A
 * Worker reached through a service binding shares the caller's connection limit (Cloudflare limits docs,
 * "Simultaneous open connections"), so binding the Worker to itself adds no slots. Each queue consumer invocation is
 * its own top-level invocation.
 */

import type { EntryProducerEnv, Env } from '../index';
import { describeError, FETCH_PHASE_MS, loadPlanInputs, runTailer, type TickSummary } from './index';

/** Shards a tick fans out to. */
export const SHARDS = 4;
/**
 * Stop starting requests at second 50 of the scheduled minute. Reserve five seconds for in-flight
 * reads and five for final sends and cursor commits before the next tick can read these same ranges.
 */
export const STALE_SHARD_MS = 50_000;

export interface ShardPlan {
	/** Existing shard containing the paced Nimbus group, if any. */
	nimbusShard?: number;
	killed: boolean;
	/** Log ids per shard; empty shards are left out. */
	shards: string[][];
	logs: number;
	/** Entries the logs' heads were ahead of their cursors at their last write: what the tailer still has to read. */
	backlog: number;
}

/** One message on the `bv-ct-index-tail` queue. */
export interface ShardRequest {
	scheduledTime: number;
	shard: number;
	logIds: string[];
}

export interface FanoutSummary {
	killed: boolean;
	logs: number;
	backlog: number;
	shards: number;
	/** Dispatch failure or the failed inline shard. A queued shard is never dispatched again. */
	failed: string | null;
}

interface FanoutOptions {
	/** Spread distinct shards over independent consumers. A single queue still works during rollout. */
	additionalQueues?: Pick<Queue<ShardRequest>, 'sendBatch'>[];
	/** Opt into running the Nimbus shard in this invocation after dispatch. */
	onInline?: (outcome: ShardOutcome) => void;
	now?: number;
	fetch?: typeof fetch;
	shards?: number;
}

/**
 * Deals the logs out to `shards` shards, most behind first, round-robin, so the deep backlogs land on different
 * shards. A log with no cursor yet counts as not behind.
 */
export function partitionLogs(
	logIds: readonly string[],
	behind: ReadonlyMap<string, number>,
	shards: number,
	groups = new Map<string, string>(),
): string[][] {
	const lag = (logId: string) => behind.get(logId) ?? 0;
	const sorted = [...logIds].sort((a, b) => lag(b) - lag(a) || byId(a, b));
	const out: string[][] = Array.from({ length: Math.max(1, shards) }, () => []);
	// One shard owns each shared throttle so an observed 429 stops sibling requests immediately.
	const assigned = new Map<string, number>();
	let next = 0;
	for (const id of sorted) {
		const group = groups.get(id);
		const shard = (group ? assigned.get(group) : undefined) ?? next++ % out.length;
		if (group) assigned.set(group, shard);
		out[shard]!.push(id);
	}
	return out.filter((shard) => shard.length > 0);
}

/** Code-unit order, so the deal does not depend on the runtime's locale. */
function byId(a: string, b: string): number {
	if (a === b) return 0;
	return a < b ? -1 : 1;
}

/** The kill switch, then the tailed logs split into shards by how far each is behind. */
export async function planShards(env: EntryProducerEnv & Pick<Env, 'CURSORS'>, options: FanoutOptions = {}): Promise<ShardPlan> {
	const inputs = await loadPlanInputs(env, options);
	if (inputs.killed) return { killed: true, shards: [], logs: 0, backlog: 0 };
	const shards = partitionLogs(inputs.logIds, inputs.behind, options.shards ?? SHARDS, inputs.groups);
	const nimbusShard = shards.findIndex((ids) => ids.some((id) => inputs.groups?.has(id)));
	return {
		killed: false,
		shards,
		...(nimbusShard >= 0 ? { nimbusShard } : {}),
		logs: inputs.logIds.length,
		backlog: [...inputs.behind.values()].reduce((sum, n) => sum + n, 0),
	};
}

/** Preserve shard IDs and exactly one dispatch path per shard, even if the queue send fails. */
export async function runFanout(
	env: EntryProducerEnv & Pick<Env, 'CURSORS'>,
	scheduledTime: number,
	tail: Pick<Queue<ShardRequest>, 'sendBatch'>,
	options: FanoutOptions = {},
): Promise<FanoutSummary> {
	const plan = await planShards(env, options);
	const summary: FanoutSummary = { killed: plan.killed, logs: plan.logs, backlog: plan.backlog, shards: plan.shards.length, failed: null };
	if (plan.shards.length === 0) return summary;
	const requests = plan.shards.map((logIds, shard) => ({ scheduledTime, shard, logIds }));
	const inline = options.onInline && plan.nimbusShard !== undefined ? requests[plan.nimbusShard] : undefined;
	const queued = requests.filter((request) => request !== inline);
	const queues = [tail, ...(options.additionalQueues ?? [])];
	const sends = await Promise.allSettled(
		queues.map(async (queue, index) => {
			const batch = queued.filter((_, i) => i % queues.length === index);
			if (batch.length) await queue.sendBatch(batch.map((body) => ({ body, contentType: 'json' as const })));
		}),
	);
	const failed = sends.find((send) => send.status === 'rejected');
	if (failed) {
		summary.failed = describeError(failed.reason);
		return summary;
	}
	if (inline && options.onInline) {
		try {
			options.onInline(await runShard(env, inline, options));
		} catch (error) {
			summary.failed = `inline shard ${inline.shard}: ${describeError(error)}`;
		}
	}
	return summary;
}

export interface ShardOutcome {
	shard: number;
	/** Time since the cron tick at the start of this shard, including planning and queue delay. */
	scheduledAgeMs?: number;
	/** The shard's tick, or null when the message was dropped as stale or malformed. */
	summary: TickSummary | null;
	skipped?: 'stale' | 'malformed';
}

function isShardRequest(body: unknown): body is ShardRequest {
	const request = body as Partial<ShardRequest> | null;
	return (
		typeof request?.scheduledTime === 'number' &&
		typeof request.shard === 'number' &&
		Array.isArray(request.logIds) &&
		request.logIds.every((logId) => typeof logId === 'string')
	);
}

/**
 * Runs one shard message from the tail queue. A stale or malformed message is dropped, not retried: the next tick
 * plans the same logs again from their cursors.
 */
export async function runShard(
	env: EntryProducerEnv & Pick<Env, 'CURSORS'>,
	body: unknown,
	options: { now?: number; fetch?: typeof fetch } = {},
): Promise<ShardOutcome> {
	if (!isShardRequest(body)) return { shard: -1, summary: null, skipped: 'malformed' };
	const scheduledAgeMs = (options.now ?? Date.now()) - body.scheduledTime;
	if (scheduledAgeMs >= STALE_SHARD_MS) return { shard: body.shard, summary: null, skipped: 'stale', scheduledAgeMs };
	const summary = await runTailer(env, {
		scheduledTime: body.scheduledTime,
		fetchPhaseMs: Math.min(FETCH_PHASE_MS, STALE_SHARD_MS - scheduledAgeMs),
		// Slow reads may finish up to second 55, leaving five seconds to flush and commit.
		readBudgetMs: STALE_SHARD_MS + 5_000 - Math.max(0, scheduledAgeMs),
		now: options.now,
		fetch: options.fetch,
		logIds: new Set(body.logIds),
	});
	return { shard: body.shard, summary, scheduledAgeMs };
}
