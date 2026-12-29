// SPDX-License-Identifier: BUSL-1.1
/**
 * The tailer fan-out (src/tailer/fanout.ts) and the tailer across several logs, against miniflare D1 with a fake CT
 * network: shards are dealt by how far each log is behind and sent as one queue message each, a shard message runs
 * only its own logs and is dropped when stale or malformed, the kill switch sends none, a log never drops rows on the
 * strength of another log's send that is still in flight, and no request starts after the fetch phase.
 */

import { env } from 'cloudflare:workers';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import cursorsSql from '../../../migrations/0001_log_cursors.sql?raw';
import catalogSql from '../../../migrations/0002_catalog.sql?raw';
import cursorErrorsSql from '../../../migrations/0003_cursor_errors.sql?raw';
import type { Env } from '../../index';
import { LOG_LIST_URL, TILE_WIDTH, tilePath } from '../../tailer/ct';
import { STALE_SHARD_MS, partitionLogs, runFanout, runShard, type ShardRequest } from '../../tailer/fanout';
import { resetLogListMemo, runTailer } from '../../tailer';
import { readMessageBody } from '../../queue-envelope';
import type { ObservationBatch } from '../../types';
import { RFC6962_X509_LEAF_INPUT, STATIC_PRECERT_TILE_LEAF } from './fixtures';

const db = (env as unknown as Env).CURSORS;
const NOW = Date.parse('2026-10-17T06:00:00Z');
const interval = { start_inclusive: '2027-01-01T00:00:00Z', end_exclusive: '2027-07-01T00:00:00Z' };
const LOGS = ['a', 'b', 'c'].map((name) => ({ log_id: `${name}-log-id=`, monitoring_url: `https://${name}.ct.test/2027h1/` }));
const LIST = {
	operators: [
		{ name: "Let's Encrypt", logs: [], tiled_logs: LOGS.map((log) => ({ ...log, state: { usable: {} }, temporal_interval: interval })) },
	],
};
const SIZE = 6 * TILE_WIDTH;

const leaf = Uint8Array.from(atob(STATIC_PRECERT_TILE_LEAF), (c) => c.charCodeAt(0));
/** Every log serves the same tiles, so every log observes the same rows. */
const TILE = new Uint8Array(Array.from({ length: TILE_WIDTH }, () => [...leaf]).flat());

const TILE_URLS = new Set(
	LOGS.flatMap((log) => Array.from({ length: SIZE / TILE_WIDTH }, (_, t) => `${log.monitoring_url}tile/data/${tilePath(t)}`)),
);
const CHECKPOINTS = new Map(LOGS.map((log) => [`${log.monitoring_url}checkpoint`, `${log.log_id}\n${SIZE}\nAAAA\n\n— sig\n`]));

function respond(url: string): Response {
	if (url === LOG_LIST_URL) return Response.json(LIST);
	const checkpoint = CHECKPOINTS.get(url);
	if (checkpoint !== undefined) return new Response(checkpoint);
	if (TILE_URLS.has(url)) return new Response(TILE);
	return new Response('unexpected request', { status: 599 });
}

/** Serves LIST, every log's checkpoint and its tiles; tiles take `tileDelayMs` each. */
function fakeNetwork(tileDelayMs = 0) {
	const calls: Array<{ url: string; at: number }> = [];
	const fetcher = async (input: RequestInfo | URL) => {
		const url = String(input);
		calls.push({ url, at: Date.now() });
		if (TILE_URLS.has(url)) await new Promise((resolve) => setTimeout(resolve, tileDelayMs));
		return respond(url);
	};
	return { calls, fetch: fetcher as typeof fetch };
}

const quietQueue = { async send() {}, async sendBatch() {} } as unknown as Queue<ObservationBatch>;
const tailers = { CURSORS: db, ENTRIES: quietQueue };

async function seed(logIndex: number, nextIndex: number) {
	const log = LOGS[logIndex]!;
	await db
		.prepare('INSERT INTO log_cursors (log_id, kind, url, next_index, tree_size, updated_at) VALUES (?, ?, ?, ?, ?, ?)')
		.bind(log.log_id, 'static', log.monitoring_url, nextIndex, SIZE, '2026-10-17T05:59:00Z')
		.run();
}

const nextIndex = async (logIndex: number) =>
	(await db.prepare('SELECT next_index FROM log_cursors WHERE log_id = ?').bind(LOGS[logIndex]!.log_id).first<{ next_index: number }>())
		?.next_index;

function fakeTailQueue() {
	const sent: ShardRequest[] = [];
	const queue = {
		async sendBatch(messages: Iterable<MessageSendRequest<ShardRequest>>) {
			for (const message of messages) sent.push(message.body);
		},
	} as unknown as Pick<Queue<ShardRequest>, 'sendBatch'>;
	return { sent, queue };
}

beforeEach(async () => {
	resetLogListMemo();
	await db.batch(['log_cursors', 'runs', 'meta', 'ops_ledger'].map((table) => db.prepare(`DROP TABLE IF EXISTS ${table}`)));
	for (const sql of [cursorsSql, catalogSql, cursorErrorsSql]) {
		const statements = sql
			.replace(/--.*$/gm, '')
			.split(';')
			.map((statement) => statement.trim())
			.filter((statement) => statement !== '');
		await db.batch(statements.map((statement) => db.prepare(statement)));
	}
});

describe('partitionLogs', () => {
	it('deals the most-behind logs out first, round-robin, so deep backlogs land on different shards', () => {
		const behind = new Map([
			['a', 10],
			['b', 50],
			['c', 30],
			['d', 40],
			['e', 20],
		]);
		expect(partitionLogs(['a', 'b', 'c', 'd', 'e'], behind, 2)).toEqual([
			['b', 'c', 'a'],
			['d', 'e'],
		]);
	});

	it('puts a log with no cursor last and leaves out shards it has no logs for', () => {
		expect(partitionLogs(['new', 'old'], new Map([['old', 5]]), 4)).toEqual([['old'], ['new']]);
	});
});

describe('scheduled Nimbus lane', () => {
	function network(ids: string[]) {
		const logs = ids.map((id) => ({
			log_id: id,
			url: 'https://provider.test/logs/' + id + '/',
			state: { usable: {} },
			temporal_interval: interval,
		}));
		const reads: string[] = [];
		const fetch = (async (input: RequestInfo | URL) => {
			const url = String(input);
			if (url === LOG_LIST_URL) return Response.json({ operators: [{ logs, tiled_logs: [] }] });
			reads.push(url);
			return Response.json({ tree_size: 10 });
		}) as typeof globalThis.fetch;
		return { fetch, reads };
	}

	it('dispatches the other shards first and runs the complete Nimbus shard once with its original ID', async () => {
		const net = network(['a', 'nimbus2026', 'nimbus2027', 'x', 'y', 'z']);
		const tail = fakeTailQueue();
		const send = tail.queue.sendBatch;
		const onInline = vi.fn();
		tail.queue.sendBatch = async (messages) => {
			const reply = await send(messages);
			expect(net.reads).toEqual([]);
			return reply;
		};
		const summary = await runFanout(tailers, NOW, tail.queue, { now: NOW, fetch: net.fetch, shards: 3, onInline });
		expect(summary).toMatchObject({ logs: 6, shards: 3, failed: null });
		expect(tail.sent.map(({ shard, logIds }) => [shard, logIds])).toEqual([
			[0, ['a', 'y']],
			[2, ['x']],
		]);
		expect(onInline).toHaveBeenCalledExactlyOnceWith(
			expect.objectContaining({ shard: 1, summary: expect.objectContaining({ logs: 3, cursorsWritten: 3 }) }),
		);
		expect(net.reads.map((url) => url.split('/')[4]).sort()).toEqual(['nimbus2026', 'nimbus2027', 'z']);
	});

	it('dispatches each queued shard once on an independent queue and preserves its original ID', async () => {
		const net = network(['a', 'nimbus2026', 'nimbus2027', 'x', 'y']);
		const [first, second, third] = [fakeTailQueue(), fakeTailQueue(), fakeTailQueue()] as const;
		const onInline = vi.fn();
		const result = await runFanout(tailers, NOW, first.queue, {
			now: NOW,
			fetch: net.fetch,
			onInline,
			additionalQueues: [second.queue, third.queue],
		});
		expect(result).toMatchObject({ shards: 4, failed: null });
		expect([first, second, third].map((q) => q.sent.map((r) => r.shard))).toEqual([[0], [2], [3]]);
		expect(onInline).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ shard: 1 }));
	});

	it('settles independent sends after a failed dispatch without duplicating successful deliveries', async () => {
		const net = network(['a', 'nimbus2027', 'x', 'y']);
		const first = fakeTailQueue();
		const third = fakeTailQueue();
		const failed = { sendBatch: vi.fn().mockRejectedValue(new Error('unavailable')) };
		const result = await runFanout(tailers, NOW, first.queue, {
			now: NOW,
			fetch: net.fetch,
			onInline: vi.fn(),
			additionalQueues: [failed, third.queue],
		});
		expect(result.failed).toContain('unavailable');
		expect(first.sent).toHaveLength(1);
		expect(third.sent).toHaveLength(1);
		expect(failed.sendBatch).toHaveBeenCalledOnce();
		expect(net.reads).toEqual([]);
	});

	it('does not enqueue an empty batch and checks age before inline reads', async () => {
		const net = network(['nimbus2027']);
		const sendBatch = vi.fn();
		const onInline = vi.fn();
		await runFanout(tailers, NOW - STALE_SHARD_MS, { sendBatch }, { now: NOW, fetch: net.fetch, onInline });
		expect(sendBatch).not.toHaveBeenCalled();
		expect(onInline).toHaveBeenCalledWith(expect.objectContaining({ skipped: 'stale' }));
		expect(net.reads).toEqual([]);
	});

	it('reports a failed inline database read without repeating the queue dispatch', async () => {
		const net = network(['a', 'nimbus2027']);
		const sendBatch = vi.fn(async () => {
			await db.prepare('DROP TABLE ops_ledger').run();
			return {} as QueueSendBatchResponse;
		});
		const result = await runFanout(tailers, NOW, { sendBatch }, { now: NOW, fetch: net.fetch, onInline: vi.fn() });
		expect(result.failed).toContain('inline shard 1');
		expect(sendBatch).toHaveBeenCalledOnce();
		expect(net.reads).toEqual([]);
	});

	it('does not start the inline read after a failed queue dispatch', async () => {
		const net = network(['a', 'nimbus2027']);
		const sendBatch = vi.fn().mockRejectedValue(new Error('dispatch failed'));
		const onInline = vi.fn();
		const result = await runFanout(tailers, NOW, { sendBatch }, { now: NOW, fetch: net.fetch, onInline });
		expect(result.failed).toBe('dispatch failed');
		expect(onInline).not.toHaveBeenCalled();
		expect(net.reads).toEqual([]);
	});
});

describe('runFanout', () => {
	it('co-locates Nimbus logs and respects a single 429 through a cold shard without blocking other families', async () => {
		const logs = ['logs/nimbus2026', 'logs/nimbus2027', 'other'].map((path) => ({
			log_id: path,
			url: 'https://provider.test/' + path + '/',
			state: { usable: {} },
			temporal_interval: interval,
		}));
		const requests: string[] = [];
		const fetcher = (async (input: RequestInfo | URL) => {
			const url = String(input);
			if (url === LOG_LIST_URL) return Response.json({ operators: [{ logs, tiled_logs: [] }] });
			requests.push(url);
			if (url.includes('/other/')) return Response.json({ tree_size: 1 });
			return new Response(null, { status: 429, headers: { 'Retry-After': '120' } });
		}) as typeof fetch;
		const tail = fakeTailQueue();
		await runFanout(tailers, NOW, tail.queue, { now: NOW, fetch: fetcher, shards: 3 });
		expect(tail.sent.map((s) => s.logIds)).toEqual([['logs/nimbus2026', 'logs/nimbus2027'], ['other']]);
		for (const elapsed of [0, 60_000, 120_000]) {
			resetLogListMemo();
			await runTailer(tailers, { scheduledTime: NOW + elapsed, now: NOW + elapsed, fetch: fetcher });
			expect(requests.filter((u) => u.includes('nimbus'))).toHaveLength(elapsed < 120_000 ? 1 : 2);
		}
		expect(requests.filter((u) => u.includes('/other/'))).toHaveLength(3);
	});

	it('paces Nimbus pages and commits each contiguous range independently on a shared shard', async () => {
		const logs = ['2026', '2027'].map((year) => ({
			log_id: year,
			url: 'https://provider.test/logs/nimbus' + year + '/',
			state: { usable: {} },
			temporal_interval: interval,
		}));
		for (const log of logs) {
			await db
				.prepare('INSERT INTO log_cursors (log_id, kind, url, next_index, tree_size, updated_at) VALUES (?, ?, ?, ?, ?, ?)')
				.bind(log.log_id, 'rfc6962', log.url, 0, 257, '2026-10-17T05:59:00Z')
				.run();
		}
		const starts: number[] = [];
		const fetcher = (async (input: RequestInfo | URL) => {
			if (String(input) === LOG_LIST_URL) return Response.json({ operators: [{ logs, tiled_logs: [] }] });
			starts.push(Date.now());
			if (String(input).endsWith('get-sth')) return Response.json({ tree_size: 257 });
			const start = Number(new URL(String(input)).searchParams.get('start'));
			return Response.json({ entries: Array(start === 0 ? 256 : 1).fill({ leaf_input: RFC6962_X509_LEAF_INPUT }) });
		}) as typeof fetch;
		const result = await runTailer(tailers, { scheduledTime: NOW, now: NOW, fetch: fetcher });
		expect(result.errors).toEqual({});
		expect(starts).toHaveLength(6);
		expect(starts[5]! - starts[0]!).toBeGreaterThanOrEqual(950);
		const rows = await db.prepare('SELECT next_index FROM log_cursors').all<{ next_index: number }>();
		expect(rows.results.map((row) => row.next_index)).toEqual([257, 257]);
	});

	it('bounds Hetu pressure and fits slow data reads inside the scheduled minute', async () => {
		const url = 'https://provider.test/hetu2027/';
		const log = { log_id: 'slow', url, state: { usable: {} }, temporal_interval: interval };
		await db
			.prepare('INSERT INTO log_cursors (log_id, kind, url, next_index, tree_size, updated_at) VALUES (?, ?, ?, ?, ?, ?)')
			.bind('slow', 'rfc6962', url, 0, 1024, '2026-10-17T05:59:00Z')
			.run();
		const clock = vi.spyOn(Date, 'now').mockReturnValue(NOW);
		const timeout = vi.spyOn(AbortSignal, 'timeout');
		let peak = 0;
		let pending = 0;
		const fetcher = (async (input: RequestInfo | URL) => {
			if (String(input) === LOG_LIST_URL) return Response.json({ operators: [{ logs: [log], tiled_logs: [] }] });
			if (String(input).endsWith('get-sth')) return Response.json({ tree_size: 1024 });
			peak = Math.max(peak, ++pending);
			await new Promise((resolve) => setTimeout(resolve, 5));
			pending--;
			clock.mockReturnValue(NOW + 34_000);
			return Response.json({ entries: Array(256).fill({ leaf_input: RFC6962_X509_LEAF_INPUT }) });
		}) as typeof fetch;
		try {
			const result = await runShard(tailers, { scheduledTime: NOW - 6_000, shard: 0, logIds: ['slow'] }, { now: NOW, fetch: fetcher });
			expect(result.summary?.entries).toBe(1024);
			expect(peak).toBe(2);
			expect(timeout.mock.calls.map(([ms]) => ms)).toEqual([5000, 5000, 20000, 20000, 15000, 15000]);
		} finally {
			timeout.mockRestore();
			clock.mockRestore();
		}
	});

	it('uses small aligned Hetu reads to finish a partial block, then resumes full pages', async () => {
		const url = 'https://provider.test/hetu2027/';
		const log = { log_id: 'slow', url, state: { usable: {} }, temporal_interval: interval };
		await db
			.prepare('INSERT INTO log_cursors (log_id, kind, url, next_index, tree_size, updated_at) VALUES (?, ?, ?, ?, ?, ?)')
			.bind('slow', 'rfc6962', url, 29, 1025, '2026-10-17T05:59:00Z')
			.run();
		const ranges: number[][] = [];
		const fetcher = (async (input: RequestInfo | URL) => {
			if (String(input) === LOG_LIST_URL) return Response.json({ operators: [{ logs: [log], tiled_logs: [] }] });
			if (String(input).endsWith('get-sth')) return Response.json({ tree_size: 1025 });
			const params = new URL(String(input)).searchParams;
			const start = Number(params.get('start'));
			const end = Number(params.get('end'));
			ranges.push([start, end]);
			return Response.json({ entries: Array(end - start + 1).fill({ leaf_input: RFC6962_X509_LEAF_INPUT }) });
		}) as typeof fetch;
		const result = await runTailer(tailers, { scheduledTime: NOW, now: NOW, fetch: fetcher });
		expect(result.errors).toEqual({});
		expect(ranges[0]).toEqual([29, 31]);
		expect(ranges.at(-1)).toEqual([1024, 1024]);
		expect(ranges).toHaveLength(12);
		expect(ranges.slice(0, 8).every(([a, b]) => Math.floor(a! / 32) === Math.floor(b! / 32))).toBe(true);
		expect(ranges.slice(8, 11)).toEqual([
			[256, 511],
			[512, 767],
			[768, 1023],
		]);
	});

	it('sends one tail-queue message per shard, logs dealt by how far behind they are', async () => {
		await seed(0, 0);
		await seed(1, 4 * TILE_WIDTH);
		await seed(2, 2 * TILE_WIDTH);
		await db
			.prepare(
				'INSERT INTO log_cursors (log_id, kind, url, next_index, tree_size, updated_at) ' +
					"SELECT 'retired', kind, url, 0, 999999, updated_at FROM log_cursors LIMIT 1",
			)
			.run();
		const tail = fakeTailQueue();
		const summary = await runFanout(tailers, NOW, tail.queue, { now: NOW, fetch: fakeNetwork().fetch, shards: 2 });

		// Behind: a by 6 tiles, c by 4, b by 2. Dealt a -> 0, c -> 1, b -> 0.
		expect(tail.sent).toEqual([
			{ scheduledTime: NOW, shard: 0, logIds: [LOGS[0]!.log_id, LOGS[1]!.log_id] },
			{ scheduledTime: NOW, shard: 1, logIds: [LOGS[2]!.log_id] },
		]);
		const snapshot = await db.prepare("SELECT v FROM meta WHERE k = 'active_lag'").first<string>('v');
		expect(JSON.parse(snapshot!)).toEqual({ asOf: new Date(NOW).toISOString(), entriesBehind: 12 * TILE_WIDTH, maxEntriesBehind: SIZE });
		expect(summary).toEqual({ killed: false, logs: 3, backlog: (6 + 2 + 4) * TILE_WIDTH, shards: 2, failed: null });
	});

	it('sends no shard while the kill switch is set', async () => {
		await db
			.prepare('INSERT INTO ops_ledger (day, r2_class_a, r2_class_b, d1_rows, killed) VALUES (?, 0, 0, 0, 1)')
			.bind('2026-10-16')
			.run();
		const net = fakeNetwork();
		const tail = fakeTailQueue();
		const summary = await runFanout(tailers, NOW, tail.queue, { now: NOW, fetch: net.fetch });

		expect(tail.sent).toEqual([]);
		expect(net.calls).toEqual([]);
		expect(summary).toMatchObject({ killed: true, shards: 0 });
	});

	it('reports a failed send', async () => {
		await seed(0, 0);
		const failing = {
			async sendBatch() {
				throw new Error('queue unavailable');
			},
		};
		const summary = await runFanout(tailers, NOW, failing, { now: NOW, fetch: fakeNetwork().fetch });
		expect(summary.failed).toBe('queue unavailable');
	});
});

describe('runShard', () => {
	it('tails only the logs of its message, and its cursors advance', async () => {
		await seed(0, 0);
		await seed(1, 4 * TILE_WIDTH);
		const net = fakeNetwork();
		const outcome = await runShard(tailers, { scheduledTime: NOW, shard: 1, logIds: [LOGS[1]!.log_id] }, { now: NOW, fetch: net.fetch });

		expect(outcome).toMatchObject({ shard: 1, scheduledAgeMs: 0, summary: { logs: 1, entries: 2 * TILE_WIDTH } });
		expect(net.calls.some((call) => call.url.startsWith(LOGS[0]!.monitoring_url))).toBe(false);
		expect([await nextIndex(0), await nextIndex(1)]).toEqual([0, SIZE]);
	});

	it('deducts queue age before starting another page and leaves the cursor for the next tick', async () => {
		await seed(0, 0);
		const net = fakeNetwork();
		const clock = vi.spyOn(Date, 'now').mockReturnValue(NOW);
		try {
			const fetcher = (async (input: RequestInfo | URL) => {
				const response = await net.fetch(input);
				if (String(input).endsWith('checkpoint')) clock.mockReturnValue(NOW + 5_001);
				return response;
			}) as typeof fetch;
			const body = { scheduledTime: NOW - 45_000, shard: 0, logIds: [LOGS[0]!.log_id] };
			const late = await runShard(tailers, body, { now: NOW, fetch: fetcher });
			expect(late.summary?.entries).toBe(0);
			expect(await nextIndex(0)).toBe(0);
			expect(net.calls.some(({ url }) => url.endsWith('checkpoint'))).toBe(true);
			expect(net.calls.some(({ url }) => TILE_URLS.has(url))).toBe(false);
			const fresh = await runShard(tailers, { ...body, scheduledTime: NOW + 15_000 }, { now: NOW + 15_000, fetch: net.fetch });
			expect(fresh.summary?.entries).toBe(SIZE);
			expect(await nextIndex(0)).toBe(SIZE);
		} finally {
			clock.mockRestore();
		}
	});

	it('drops a stale message unread, as the next tick has sent a fresh one for the same logs', async () => {
		await seed(0, 0);
		const net = fakeNetwork();
		const outcome = await runShard(
			tailers,
			{ scheduledTime: NOW - STALE_SHARD_MS - 1, shard: 0, logIds: [LOGS[0]!.log_id] },
			{ now: NOW, fetch: net.fetch },
		);

		expect(outcome).toEqual({ shard: 0, summary: null, skipped: 'stale', scheduledAgeMs: STALE_SHARD_MS + 1 });
		expect(net.calls).toEqual([]);
		expect(await nextIndex(0)).toBe(0);
	});

	it('drops a malformed message', async () => {
		expect(await runShard(tailers, { shard: 0, logIds: 'a-log-id=' }, { now: NOW })).toEqual({
			shard: -1,
			summary: null,
			skipped: 'malformed',
		});
	});
});

describe('runTailer across logs', () => {
	it("still sends a log's rows while another log's send of the same rows is in flight, so that send failing loses nothing", async () => {
		await seed(0, 0);
		await seed(1, 0);
		// The first send waits for the second and then fails. The second must carry the rows both logs share.
		const sends: ObservationBatch[] = [];
		let second!: () => void;
		const secondArrived = new Promise<void>((resolve) => (second = resolve));
		const queue = {
			async send(body: unknown) {
				sends.push((await readMessageBody(body)) as ObservationBatch);
				if (sends.length === 1) {
					await Promise.race([secondArrived, new Promise((resolve) => setTimeout(resolve, 200))]);
					throw new Error('queue unavailable');
				}
				second();
			},
		} as unknown as Queue<ObservationBatch>;
		await runTailer(
			{ CURSORS: db, ENTRIES: queue },
			{ scheduledTime: NOW, now: NOW, fetch: fakeNetwork().fetch, flushRows: 1, logIds: new Set([LOGS[0]!.log_id, LOGS[1]!.log_id]) },
		);

		expect(sends.length).toBeGreaterThanOrEqual(2);
		const [failed, delivered] = sends;
		expect(delivered!.logId).not.toBe(failed!.logId);
		expect(delivered!.names.length).toBeGreaterThan(0);
		const failedIndex = LOGS.findIndex((log) => log.log_id === failed!.logId);
		expect(await nextIndex(failedIndex)).toBe(0);
	});

	it('starts no request after the fetch phase ends, even one that was waiting for a slot', async () => {
		await seed(0, 0);
		await seed(1, 0);
		await seed(2, 0);
		// Three logs, WINDOW tiles each, want 12 slots; six are free, and every tile outlasts the fetch phase, so six
		// requests are still waiting for a slot when it ends.
		// Prime the log-list memo outside the timed call (#1395). With a cold memo the log-list GET spent the timed budget,
		// and on a contended runner the LIST request itself was deferred, so runTailer rejected before any tile request.
		// A run that selects no logs fetches the list and nothing else.
		await runTailer(tailers, { scheduledTime: NOW, now: NOW, fetch: fakeNetwork().fetch, logIds: new Set() });
		// The phase still covers the kill-switch and cursor reads, so it is sized well above them (it was 20 ms, #1395).
		const fetchPhaseMs = 200;
		const net = fakeNetwork(fetchPhaseMs + 100);
		const start = Date.now();
		const summary = await runTailer(tailers, { scheduledTime: NOW, now: NOW, fetch: net.fetch, fetchPhaseMs });

		const late = net.calls.filter((call) => call.at > start + fetchPhaseMs + 5);
		expect(late).toEqual([]);
		expect(Object.values(summary.deferred)).toContain('fetch phase ended before this request had a slot');
		expect(summary.errors).toEqual({});
	});
});
