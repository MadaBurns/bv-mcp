// SPDX-License-Identifier: BUSL-1.1
/**
 * Tiered compaction (planner + jobs) and generations: T0 -> T1 -> T2 -> T3 against the merge-rule oracle,
 * crash and retry safety, the weekly snapshot, rollback and the garbage sweep.
 */

import { beforeEach, describe, expect, it } from 'vitest';
import { SIBLING_PREFIX } from '../codec';
import { runCompactionJob } from '../indexer/compact';
import { rollbackGeneration } from '../indexer/generations';
import {
	DEFAULT_PLAN_LIMITS,
	GROUP_MAX_SHARDS,
	MAX_JOB_INPUTS,
	MAX_T3_JOB_ROWS,
	MAX_T3_RANGE_ROWS,
	boundedChunks,
	components,
	rollUpChunks,
	cutsFor,
	runCompactionCron,
	t3JobInputs,
} from '../indexer/plan';
import type { PlanLimits } from '../indexer/plan';
import { createReader } from '../indexer/read';
import type { NameObservation, SiblingObservation } from '../types';
import {
	DAY_MS,
	DAY_S,
	HOUR_MS,
	T,
	T_S,
	applyCatalog,
	catalog,
	cronAndDrain,
	expectedRows,
	ingest,
	legacyCutsFor,
	objectKeys,
	obs,
	sib,
	testEnv,
	withFault,
} from './indexer-harness';

beforeEach(applyCatalog);

/** Day `day` (0 = the day of T) at hh:mm UTC. */
const at = (day: number, hh: number, mm: number) => Math.floor(T / DAY_MS) * DAY_MS + day * DAY_MS + hh * HOUR_MS + mm * 60_000;
/** Small output runs, so a few hundred rows split into several parts per job. */
const SMALL = { targetRawBytes: 8 * 1024 };

function many(count: number, tag: string, overrides: (i: number) => Partial<NameObservation> = () => ({})): NameObservation[] {
	const tlds = ['com', 'org', 'uk', 'se'];
	return Array.from({ length: count }, (_, i) => obs(`${tag}-${i}.zone${i % 7}.example${i % 3}.${tlds[i % tlds.length]}`, overrides(i)));
}

const kindOf = (key: string) => (key.startsWith(SIBLING_PREFIX) ? 'sibling' : 'name');

async function assertCatalogInvariants(): Promise<void> {
	const runs = await catalog();
	for (const run of runs) expect(kindOf(run.key_lo), run.r2_key).toBe(kindOf(run.key_hi));
	// The bucket holds exactly the objects the catalog lists: compaction deleted every consumed input.
	expect(await objectKeys()).toEqual([...new Set(runs.map((run) => run.r2_key))].sort());
	const t3 = runs.filter((run) => run.tier === 3);
	for (let i = 1; i < t3.length; i++) expect(t3[i - 1]!.key_hi < t3[i]!.key_lo).toBe(true);
}

async function readAll(nowMs: number): Promise<{ names: NameObservation[]; siblings: SiblingObservation[] }> {
	const reader = createReader(testEnv(), () => nowMs);
	const names = (await Promise.all(['com', 'org', 'se', 'uk'].map((tld) => reader.scan(tld, { limit: 100_000 })))).flatMap(
		(page) => page.names,
	);
	const siblings = (await reader.siblings('example.com', { limit: 1000 })).siblings;
	return { names, siblings };
}

describe('tiered compaction', () => {
	it('T0 -> T1 -> T2 -> T3 keeps the merge rule, drops expired rows and keeps runs single-kind and T3 disjoint', async () => {
		const env = testEnv();
		const names: NameObservation[] = [];
		const siblings: SiblingObservation[] = [];
		const add = async (nowMs: number, n: NameObservation[], s: SiblingObservation[] = []) => {
			names.push(...n);
			siblings.push(...s);
			expect((await ingest(env, nowMs, n, s)).ackedAll).toBe(true);
		};

		// Day 0, hour 01: two T0 runs that overlap on every key.
		await add(
			at(0, 1, 5),
			[
				obs('example.com', { firstSeen: T_S - 100, notAfter: T_S + 90 * DAY_S, issuer: 'R10' }),
				obs('www.example.com', { notAfter: T_S + 12 * 3600 }),
				...many(240, 'a'),
			],
			[sib('example.com', 'other.org'), sib('example.com', 'gone.net', { notAfter: T_S + 6 * 3600 })],
		);
		await add(
			at(0, 1, 30),
			[
				obs('*.example.com', { firstSeen: T_S - 500, notAfter: T_S + 60 * DAY_S, issuer: 'R11' }),
				...many(240, 'a', (i) => ({ firstSeen: T_S - i, notAfter: T_S + (i % 50) * DAY_S, issuer: `I${i % 4}` })),
			],
			[sib('example.com', 'other.org', { firstSeen: T_S - 9 * DAY_S, notAfter: T_S + 30 * DAY_S })],
		);
		const t1 = await cronAndDrain(env, at(0, 3, 17), SMALL);
		expect(t1.jobs.map((job) => job.tier)).toEqual([1]);
		expect(t1.outcomes).toEqual(['applied']);
		// Hour 04: a third T0 run, its own T1 job.
		await add(at(0, 4, 5), many(60, 'b'), [sib('example.com', 'third.io')]);
		expect((await cronAndDrain(env, at(0, 5, 17), SMALL)).outcomes).toEqual(['applied']);
		expect(new Set((await catalog()).map((run) => run.tier))).toEqual(new Set([1]));
		await assertCatalogInvariants();
		expect(await readAll(at(0, 5, 17))).toEqual({
			names: expectedRows(names, Math.floor(at(0, 5, 17) / 1000)),
			siblings: expectedRows(siblings, Math.floor(at(0, 5, 17) / 1000)),
		});

		// Day 1, 00:17: the day-0 T1 runs become T2, one job per key range (names below 's\0', siblings, names above 's\1').
		const t2 = await cronAndDrain(env, at(1, 0, 17), SMALL);
		expect(t2.jobs.map((job) => job.tier)).toEqual([2, 2, 2]);
		expect(t2.outcomes).toEqual(['applied', 'applied', 'applied']);
		const t2Now = Math.floor(at(1, 0, 17) / 1000);
		const t2Runs = await catalog();
		expect(new Set(t2Runs.map((run) => run.tier))).toEqual(new Set([2]));
		// Expired rows are gone from storage, not just filtered on read: a reader whose clock is still at day 0
		// sees exactly the rows that were alive at the T2 job's plan time.
		expect(t2Runs.reduce((sum, run) => sum + run.rows, 0)).toBe(expectedRows(names, t2Now).length + expectedRows(siblings, t2Now).length);
		expect(await readAll(T)).toEqual({ names: expectedRows(names, t2Now), siblings: expectedRows(siblings, t2Now) });
		expect((await readAll(T)).names.find((row) => row.name === 'example.com')).toMatchObject({
			firstSeen: T_S - 500,
			notAfter: T_S + 90 * DAY_S,
			issuer: 'R10',
			wildcard: true,
		});
		await assertCatalogInvariants();

		// Day 1, 01:17: T2 -> T3.
		expect((await cronAndDrain(env, at(1, 1, 17), SMALL)).jobs.map((job) => job.tier)).toEqual([3, 3, 3]);
		expect(new Set((await catalog()).map((run) => run.tier))).toEqual(new Set([3]));
		await assertCatalogInvariants();

		// Day 1: new and updated rows go through T1 and T2 again and merge into the existing T3 shards.
		await add(
			at(1, 2, 5),
			[...many(100, 'a', (i) => ({ firstSeen: T_S - 1000 - i, notAfter: T_S + 70 * DAY_S, issuer: 'Z9' })), ...many(30, 'c')],
			[sib('example.com', 'fourth.dev')],
		);
		await cronAndDrain(env, at(1, 3, 17), SMALL);
		await cronAndDrain(env, at(2, 0, 17), SMALL);
		const final = await cronAndDrain(env, at(2, 1, 17), SMALL);
		expect(final.jobs.every((job) => job.tier === 3 && job.inputs.some((id) => id.includes('/t3/')))).toBe(true);
		expect(new Set((await catalog()).map((run) => run.tier))).toEqual(new Set([3]));
		expect((await catalog()).length).toBeGreaterThan(3);
		await assertCatalogInvariants();
		const finalNow = Math.floor(at(2, 1, 17) / 1000);
		expect(await readAll(at(2, 1, 17))).toEqual({ names: expectedRows(names, finalNow), siblings: expectedRows(siblings, finalNow) });
	});

	it('loses nothing when a job dies between the catalog swap and the R2 deletes, and its retry finishes the deletes', async () => {
		const env = testEnv();
		const names = [...many(50, 'a'), obs('www.example.com')];
		await ingest(env, at(0, 1, 5), names.slice(0, 30));
		await ingest(env, at(0, 1, 20), names.slice(30));
		const [job] = (await runCompactionCron(env, at(0, 2, 17))).jobs;
		const t0Keys = (await catalog()).map((run) => run.r2_key);

		const crashing = testEnv({
			INDEX: withFault(env.INDEX, 'delete', async () => Promise.reject(new Error('injected crash before R2 delete'))),
		});
		await expect(runCompactionJob(crashing, job!, SMALL, at(0, 2, 17))).rejects.toThrow('injected crash before R2 delete');
		const swapped = await catalog();
		expect(new Set(swapped.map((run) => run.tier))).toEqual(new Set([1]));
		expect(await objectKeys()).toEqual([...t0Keys, ...swapped.map((run) => run.r2_key)].sort());
		const now = Math.floor(at(0, 2, 17) / 1000);
		expect((await readAll(at(0, 2, 17))).names).toEqual(expectedRows(names, now));

		expect(await runCompactionJob(env, job!, SMALL, at(0, 2, 18))).toBe('already-applied');
		expect(await catalog()).toEqual(swapped);
		await assertCatalogInvariants();
		expect((await readAll(at(0, 2, 18))).names).toEqual(expectedRows(names, now));
	});

	it('is idempotent on retry: the same job id writes the same output keys, and one swap goes through', async () => {
		const env = testEnv();
		const names = many(120, 'a');
		await ingest(env, at(0, 1, 5), names);
		const [job] = (await runCompactionCron(env, at(0, 2, 17))).jobs;
		const t0 = await catalog();

		// Attempt 1 writes its outputs, then D1 fails before the swap.
		const failingD1 = testEnv({ CURSORS: withFault(env.CURSORS, 'batch', async () => Promise.reject(new Error('injected D1 failure'))) });
		await expect(runCompactionJob(failingD1, job!, SMALL, at(0, 2, 17))).rejects.toThrow('injected D1 failure');
		expect(await catalog()).toEqual(t0);
		const afterFailure = await objectKeys();
		expect(afterFailure.length).toBeGreaterThan(2);

		// Attempt 2 rewrites the very same keys (no orphan from attempt 1 remains) and swaps.
		expect(await runCompactionJob(env, job!, SMALL, at(0, 2, 18))).toBe('applied');
		const swapped = await catalog();
		expect(swapped.map((run) => run.r2_key).sort()).toEqual(afterFailure.filter((key) => !t0.some((run) => run.r2_key === key)));
		await assertCatalogInvariants();

		// Attempt 3 (a duplicate delivery) changes nothing.
		expect(await runCompactionJob(env, job!, SMALL, at(0, 2, 19))).toBe('already-applied');
		expect(await catalog()).toEqual(swapped);
		await assertCatalogInvariants();

		// A job re-planned later over the same inputs (a different id) finds them consumed and changes nothing.
		const replanned = { ...job!, id: 'f'.repeat(32), now: job!.now + 3600 };
		expect(await runCompactionJob(env, replanned, SMALL, at(0, 3, 17))).toBe('stale');
		expect((await catalog()).filter((run) => run.tier === 1)).toEqual(swapped);
		expect((await readAll(at(0, 3, 17))).names).toEqual(expectedRows(names, Math.floor(at(0, 3, 17) / 1000)));
	});

	it('compacting a row written before lastIssued with a new row keeps the first date and takes the latest from the new row only', async () => {
		const env = testEnv({ LAST_ISSUED: 'on' });
		// The old row carries no lastIssued, so the codec writes it in the pre-change 8-column form.
		const old = obs('example.com', { firstSeen: T_S - 40 * DAY_S, notAfter: T_S + 50 * DAY_S, loggedAt: T_S - 40 * DAY_S });
		const fresh = obs('example.com', { firstSeen: T_S - DAY_S, lastIssued: T_S - DAY_S, notAfter: T_S + 89 * DAY_S, loggedAt: T_S - DAY_S });
		expect((await ingest(env, at(0, 1, 5), [old])).ackedAll).toBe(true);
		expect((await ingest(env, at(0, 1, 30), [fresh])).ackedAll).toBe(true);
		expect((await cronAndDrain(env, at(0, 3, 17), SMALL)).outcomes).toEqual(['applied']);
		expect((await catalog()).map((run) => run.tier)).toEqual([1]);

		const [row] = (await createReader(env, () => at(0, 3, 17)).scan('example.com', { limit: 10 })).names;
		expect(row!.firstSeen).toBe(old.firstSeen);
		expect(row!.lastIssued).toBe(fresh.lastIssued);
		expect(row!.loggedAt).toBe(old.loggedAt);
	});

	it('with LAST_ISSUED turned off again, still decodes and merges a 15-column row written while it was on', async () => {
		const details = { notBefore: T_S - DAY_S, serial: '0a1b', keyType: 'ec' as const, keyBits: 256, sigAlg: 'ecdsa-with-SHA256', sanCount: 2 };
		const fresh = obs('example.com', { firstSeen: T_S - DAY_S, lastIssued: T_S - DAY_S, notAfter: T_S + 89 * DAY_S, loggedAt: T_S - DAY_S, details });
		const old = obs('example.com', { firstSeen: T_S - 40 * DAY_S, notAfter: T_S + 50 * DAY_S, lastIssued: T_S });
		expect((await ingest(testEnv({ LAST_ISSUED: 'on' }), at(0, 1, 5), [fresh])).ackedAll).toBe(true);
		const off = testEnv();
		expect((await ingest(off, at(0, 1, 30), [old])).ackedAll).toBe(true);
		expect((await cronAndDrain(off, at(0, 3, 17), SMALL)).outcomes).toEqual(['applied']);

		const [row] = (await createReader(off, () => at(0, 3, 17)).scan('example.com', { limit: 10 })).names;
		expect(row!.firstSeen).toBe(old.firstSeen);
		// The second row's queued lastIssued was dropped with the switch off; the stored one survives the merge.
		expect(row!.lastIssued).toBe(fresh.lastIssued);
		expect(row!.details).toEqual(details);
	});
});

describe('planner', () => {
	it('groups runs by cut range, joining ranges a run straddles, and passes each job the cuts inside it', () => {
		const run = (key_lo: string, key_hi: string) => ({ key_lo, key_hi });
		const groups = components([run('a', 'a2'), run('b', 'c'), run('c5', 'e'), run('f', 'g')], ['b', 'd', 'f']);
		expect(groups).toEqual([
			{ runs: [run('a', 'a2')], cuts: [] },
			{ runs: [run('b', 'c'), run('c5', 'e')], cuts: ['d'] },
			{ runs: [run('f', 'g')], cuts: [] },
		]);
	});

	it('cuts at the sibling keyspace edges and at shard boundaries, never more than GROUP_MAX_SHARDS shards apart', () => {
		const shards = Array.from({ length: 200 }, (_, i) => ({ key_lo: `com\x01shard${String(i).padStart(4, '0')}` }));
		const cuts = cutsFor(shards);
		expect(cuts).toContain(SIBLING_PREFIX);
		expect(cuts).toContain('s\x01');
		const positions = cuts.filter((cut) => cut.startsWith('com')).map((cut) => shards.findIndex((shard) => shard.key_lo === cut));
		expect(positions.every((position) => position > 0)).toBe(true);
		for (const [i, position] of [0, ...positions, shards.length - 1].entries()) {
			if (i > 0) expect(position - [0, ...positions][i - 1]!).toBeLessThanOrEqual(GROUP_MAX_SHARDS);
		}
		expect(cutsFor([...shards].reverse())).toEqual(cuts);
	});
});

describe('bounded job sizes (SQ-362)', () => {
	/** Runs the cron with explicit plan limits, then every job it enqueued, in order. */
	async function planAndDrain(env: ReturnType<typeof testEnv>, nowMs: number, plan: PlanLimits) {
		const before = env.queue.sent.length;
		await runCompactionCron(env, nowMs, plan);
		const jobs = env.queue.sent.slice(before);
		const outcomes = [];
		for (const job of jobs) outcomes.push(await runCompactionJob(env, job, SMALL, nowMs));
		return { jobs, outcomes };
	}

	it('splits an hour of more than MAX_JOB_INPUTS T0 runs into bounded T1 jobs that all apply', async () => {
		const env = testEnv();
		const names: NameObservation[] = [];
		const runs = MAX_JOB_INPUTS + 3;
		for (let i = 0; i < runs; i++) {
			const batch = many(4, `r${i}`);
			names.push(...batch);
			await ingest(env, at(0, 1, 0) + i * 60_000, batch);
		}
		const t0 = (await catalog()).map((run) => run.id);
		expect(t0).toHaveLength(runs);

		const { jobs, outcomes } = await cronAndDrain(env, at(0, 2, 17), SMALL);
		expect(jobs.map((job) => job.tier)).toEqual([1, 1]);
		expect(jobs.every((job) => job.inputs.length <= MAX_JOB_INPUTS)).toBe(true);
		expect(jobs.flatMap((job) => job.inputs).sort()).toEqual([...t0].sort());
		expect(outcomes).toEqual(['applied', 'applied']);
		expect(new Set((await catalog()).map((run) => run.tier))).toEqual(new Set([1]));
		await assertCatalogInvariants();
		expect((await readAll(at(0, 2, 17))).names).toEqual(expectedRows(names, Math.floor(at(0, 2, 17) / 1000)));
	});

	it('caps rows per job, chunks T2 per key range, and T3 still merges every chunk', async () => {
		const env = testEnv();
		const names: NameObservation[] = [];
		for (let i = 0; i < 3; i++) {
			const batch = many(40, `r${i}`);
			names.push(...batch);
			await ingest(env, at(0, 1, 5 + i), batch);
		}
		// 40 + 40 > 70 rows: each T0 run is its own T1 job.
		const t1 = await planAndDrain(env, at(0, 2, 17), { ...DEFAULT_PLAN_LIMITS, maxInputs: 100, maxRows: 70 });
		expect(t1.jobs.map((job) => job.inputs.length)).toEqual([1, 1, 1]);
		expect(t1.outcomes).toEqual(['applied', 'applied', 'applied']);
		// Every T1 job wrote a run below the sibling keyspace (com, org) and one above it (se, uk).
		expect((await catalog()).filter((run) => run.tier === 1)).toHaveLength(6);

		// Day 1: three T1 runs per key range, at most two per T2 job.
		const t2 = await planAndDrain(env, at(1, 0, 17), { ...DEFAULT_PLAN_LIMITS, maxInputs: 2, maxRows: 1_000_000 });
		expect(t2.jobs.map((job) => [job.tier, job.inputs.length])).toEqual([
			[2, 2],
			[2, 1],
			[2, 2],
			[2, 1],
		]);
		expect(t2.outcomes.every((outcome) => outcome === 'applied')).toBe(true);
		expect(new Set((await catalog()).map((run) => run.tier))).toEqual(new Set([2]));

		const t3 = await planAndDrain(env, at(1, 1, 17), DEFAULT_PLAN_LIMITS);
		expect(t3.jobs.map((job) => job.tier)).toEqual([3, 3]);
		expect(new Set((await catalog()).map((run) => run.tier))).toEqual(new Set([3]));
		await assertCatalogInvariants();
		const now = Math.floor(at(1, 1, 17) / 1000);
		expect((await readAll(at(1, 1, 17))).names).toEqual(expectedRows(names, now));
	});

	it('boundedChunks keeps creation order and gives an oversized run its own chunk', () => {
		const run = (id: string, rows: number, created_at = '2026-10-17T07:00:00.000Z') => ({ id, rows, created_at });
		const runs = [run('c', 5), run('a', 5, '2026-10-17T06:59:00.000Z'), run('b', 50), run('d', 5), run('e', 5)];
		expect(boundedChunks(runs, { ...DEFAULT_PLAN_LIMITS, maxInputs: 2, maxRows: 20 }).map((chunk) => chunk.map((r) => r.id))).toEqual([
			['a'],
			['b'],
			['c', 'd'],
			['e'],
		]);
	});
});

describe('roll-up chunks never split an overlap group (L5)', () => {
	// created_at follows key order, so boundedChunks' oldest-first order is the roll-up's key order here.
	const run = (id: string, key_lo: string, key_hi: string, minute: number) => ({
		id,
		tier: 1,
		key_lo,
		key_hi,
		rows: 10,
		created_at: `2026-11-01T03:${String(minute).padStart(2, '0')}:00.000Z`,
	});
	const limits = { ...DEFAULT_PLAN_LIMITS, maxInputs: 4, maxRows: 1_000 };
	const ids = (chunks: Array<Array<{ id: string }>>) => chunks.map((chunk) => chunk.map((r) => r.id));
	const overlaps = (chunk: Array<{ key_lo: string; key_hi: string }>) =>
		chunk.some((a, i) => chunk.some((b, j) => i < j && a.key_lo <= b.key_hi && b.key_lo <= a.key_hi));

	it('keeps an overlapping pair that straddles a maxInputs boundary in one chunk', () => {
		// r3 [d, e5] overlaps r4 [e0, e1]; every other run is key-disjoint from all others.
		const runs = [
			run('r0', 'a0', 'a1', 0),
			run('r1', 'b0', 'b1', 1),
			run('r2', 'c0', 'c1', 2),
			run('r3', 'd0', 'e5', 3),
			run('r4', 'e0', 'e1', 4),
			run('r5', 'f0', 'f1', 5),
			run('r6', 'g0', 'g1', 6),
			run('r7', 'h0', 'h1', 7),
		];
		// The fixed cut puts r3 and r4 in different chunks, each internally disjoint, so neither was planned.
		const fixed = boundedChunks(runs, limits);
		expect(ids(fixed)).toEqual([
			['r0', 'r1', 'r2', 'r3'],
			['r4', 'r5', 'r6', 'r7'],
		]);
		expect(fixed.some(overlaps)).toBe(false);

		const chunks = rollUpChunks(runs, limits);
		expect(ids(chunks)).toEqual([['r0', 'r1', 'r2'], ['r3', 'r4', 'r5', 'r6'], ['r7']]);
		expect(chunks.filter(overlaps).map((chunk) => chunk.map((r) => r.id))).toEqual([['r3', 'r4', 'r5', 'r6']]);
		expect(chunks.flat()).toHaveLength(runs.length);
		expect(chunks.every((chunk) => chunk.length <= limits.maxInputs)).toBe(true);
	});

	it('splits a single overlap group over the limits by key, as before', () => {
		const runs = ['a', 'b', 'c', 'd', 'e'].map((k, i) => run(`g${i}`, `${k}0`, 'z', i));
		expect(ids(rollUpChunks(runs, limits))).toEqual([['g0', 'g1', 'g2', 'g3'], ['g4']]);
	});
});

describe('bounded T3 jobs (SQ-363)', () => {
	async function planAndDrain(env: ReturnType<typeof testEnv>, nowMs: number, plan: PlanLimits) {
		const before = env.queue.sent.length;
		await runCompactionCron(env, nowMs, plan);
		const jobs = env.queue.sent.slice(before);
		const outcomes = [];
		for (const job of jobs) outcomes.push(await runCompactionJob(env, job, SMALL, nowMs));
		return { jobs, outcomes };
	}
	const runsOf = async (tier: number) => (await catalog()).filter((run) => run.tier === tier);

	it('defers the T2 runs of a first-day range past the row budget to later crons, and reads match the full merge', async () => {
		const env = testEnv();
		const names: NameObservation[] = [];
		for (let i = 0; i < 3; i++) {
			// Shared names across batches: the deferred T3 merges must still fold them.
			const batch = [...many(40, `r${i}`), ...many(5, 'shared', () => ({ notAfter: T_S + (i + 1) * 30 * DAY_S }))];
			names.push(...batch);
			await ingest(env, at(0, 1, 5 + i), batch);
		}
		const oneRunPerJob = { ...DEFAULT_PLAN_LIMITS, maxInputs: 1 };
		await planAndDrain(env, at(0, 2, 17), oneRunPerJob);
		// Day 1, 00:17: three T2 runs per key range (one per T2 job), and no T3 shards yet: only the fixed cuts.
		await planAndDrain(env, at(1, 0, 17), oneRunPerJob);
		const t2 = await runsOf(2);
		expect(t2.length).toBeGreaterThanOrEqual(6);
		const budget = { ...DEFAULT_PLAN_LIMITS, maxT3Rows: 50 };

		// Each range's T2 runs hold ~22 rows, so the first T3 job per range may take two, and later ones fewer.
		let crons = 0;
		while ((await runsOf(2)).length > 0) {
			const pass = await planAndDrain(env, at(1, 1 + crons, 17), budget);
			expect(pass.jobs.length).toBeGreaterThan(0);
			expect(pass.outcomes.every((outcome) => outcome === 'applied')).toBe(true);
			// Tier 3 merges, plus tier-2 re-cuts of runs that straddle a cut the new shards added.
			for (const job of pass.jobs) expect([2, 3]).toContain(job.tier);
			await assertCatalogInvariants();
			const now = Math.floor(at(1, 1 + crons, 17) / 1000);
			// Partial progress reads the same as the full merge: T2 and T3 rows fold at read time.
			expect((await readAll(at(1, 1 + crons, 17))).names).toEqual(expectedRows(names, now));
			crons++;
			expect(crons).toBeLessThan(10);
		}
		// The first-day merge took more than one cron: some T2 runs were deferred.
		expect(crons).toBeGreaterThan(1);
		expect((await runsOf(3)).length).toBeGreaterThan(0);
	});

	it('re-cuts T2 runs that straddle a cut instead of joining ranges into one T3 job, and drains with reads intact', async () => {
		const env = testEnv();
		const names: NameObservation[] = [];
		for (let i = 0; i < 3; i++) {
			const batch = many(300, `r${i}`);
			names.push(...batch);
			await ingest(env, at(0, 1, 5 + i), batch);
		}
		const oneRunPerJob = { ...DEFAULT_PLAN_LIMITS, maxInputs: 1 };
		await planAndDrain(env, at(0, 2, 17), oneRunPerJob);
		// Day 1, 00:17: T2 runs cut only at the fixed cuts, each spanning its whole side of the sibling keyspace.
		await planAndDrain(env, at(1, 0, 17), oneRunPerJob);
		const budget = { ...DEFAULT_PLAN_LIMITS, maxT3Rows: 200 };
		const straddlesCut = (run: { key_lo: string; key_hi: string }, cuts: string[]) =>
			cuts.some((cut) => cut > run.key_lo && cut <= run.key_hi);

		let recuts = 0;
		let crons = 0;
		while ((await runsOf(2)).length > 0) {
			const before = await catalog();
			const cuts = cutsFor(
				before.filter((run) => run.tier === 3),
				budget.maxT3Rows / 2,
			);
			const tierOf = new Map(before.map((run) => [run.id, run]));
			const pass = await planAndDrain(env, at(1, 1 + crons, 17), budget);
			for (const job of pass.jobs) {
				const inputs = job.inputs.map((id) => tierOf.get(id)!);
				if (job.tier === 2) {
					// A re-cut: only straddling T2 runs, rewritten closed at the cuts they span.
					expect(inputs.every((run) => run.tier === 2 && straddlesCut(run, cuts))).toBe(true);
					recuts++;
				} else {
					expect(job.tier).toBe(3);
					// No straddling T2 run ever joins ranges into one T3 job.
					expect(inputs.some((run) => run.tier === 2 && straddlesCut(run, cuts))).toBe(false);
				}
			}
			expect(pass.outcomes.every((outcome) => outcome === 'applied')).toBe(true);
			await assertCatalogInvariants();
			const now = Math.floor(at(1, 1 + crons, 17) / 1000);
			expect((await readAll(at(1, 1 + crons, 17))).names).toEqual(expectedRows(names, now));
			crons++;
			expect(crons).toBeLessThan(20);
		}
		expect(recuts).toBeGreaterThan(0);
	});

	it('runs planned under the old cuts are re-cut or joined without two jobs sharing an input', async () => {
		const env = testEnv();
		const base = many(600, 'old');
		const keys = base.map((row) => row.key).sort();
		await ingest(env, at(0, 1, 0), base);
		// Tier 3 in shards of four rows, then the ranges the rule before #1341 made of them.
		const seed = {
			id: 'seed-t3',
			generation: 1,
			tier: 3 as const,
			inputs: (await runsOf(0)).map((run) => run.id),
			cuts: [SIBLING_PREFIX, 's\x01', ...keys.filter((_, i) => i > 0 && i % 4 === 0)].sort(),
			now: Math.floor(at(0, 1, 0) / 1000),
		};
		expect(await runCompactionJob(env, seed)).toBe('applied');
		const oldCuts = legacyCutsFor(await runsOf(3));
		const newCuts = cutsFor(await runsOf(3));
		expect(newCuts).not.toEqual(oldCuts);
		// Yesterday's T2 (two runs a range) and T1 (one run a range), every key seen again, each closed at the old cuts.
		const names = [...base];
		for (const [i, tier] of ([2, 2, 1] as const).entries()) {
			const batch = base.map((row) => ({ ...row, firstSeen: row.firstSeen - (i + 1) * 3600, notAfter: row.notAfter + (i + 1) * 3600 }));
			names.push(...batch);
			await ingest(env, at(0, 2 + i, 0), batch);
			const job = {
				id: `old-${i}`,
				generation: 1,
				tier,
				inputs: (await runsOf(0)).map((run) => run.id),
				cuts: oldCuts,
				now: seed.now + 3600 * (i + 1),
			};
			expect(await runCompactionJob(env, job)).toBe('applied');
		}
		const straddlesCut = (run: { key_lo: string; key_hi: string }) => newCuts.some((cut) => cut > run.key_lo && cut <= run.key_hi);
		const straddling = new Set((await runsOf(2)).filter(straddlesCut).map((run) => run.id));
		expect(straddling.size).toBeGreaterThan(0);
		expect((await runsOf(2)).length).toBeGreaterThan(straddling.size);

		let crons = 0;
		while ((await catalog()).some((run) => run.tier === 1 || run.tier === 2)) {
			const before = new Map((await catalog()).map((run) => [run.id, run]));
			const pass = await planAndDrain(env, at(1, 1 + crons, 17), DEFAULT_PLAN_LIMITS);
			const inputs = pass.jobs.flatMap((job) => job.inputs);
			expect(new Set(inputs).size, `cron ${crons}`).toBe(inputs.length);
			if (crons === 0) {
				// Old-range T2 runs that straddle a new cut are re-cut, never taken by a T3 job.
				for (const job of pass.jobs) if (job.inputs.some((id) => straddling.has(id))) expect(job.tier).toBe(2);
				expect(pass.jobs.some((job) => job.tier === 3)).toBe(true);
				// Old-range T1 runs that now share a range are joined into one T1 -> T2 job.
				const t1Inputs = pass.jobs.map((job) => job.inputs.filter((id) => before.get(id)!.tier === 1).length);
				expect(Math.max(...t1Inputs)).toBeGreaterThan(1);
			}
			expect(pass.outcomes.every((outcome) => outcome === 'applied')).toBe(true);
			await assertCatalogInvariants();
			const now = Math.floor(at(1, 1 + crons, 17) / 1000);
			expect((await readAll(at(1, 1 + crons, 17))).names).toEqual(expectedRows(names, now));
			crons++;
			expect(crons).toBeLessThan(10);
		}
	});

	it('t3JobInputs takes every T3 shard and the oldest T2 runs within the budget, and always at least one T2 run', () => {
		const run = (id: string, tier: number, rows: number, created_at = '2026-10-18T00:17:00.000Z') => ({ id, tier, rows, created_at });
		const limits = { ...DEFAULT_PLAN_LIMITS, maxT3Rows: 100 };
		const ids = (runs: Array<{ id: string }>) => runs.map((r) => r.id);
		const shards = [run('s1', 3, 30), run('s2', 3, 30)];
		const t2 = [run('c', 2, 20), run('a', 2, 20, '2026-10-17T00:17:00.000Z'), run('b', 2, 20), run('d', 2, 20)];
		expect(ids(t3JobInputs([...t2, ...shards], limits))).toEqual(['s1', 's2', 'a', 'b']);
		// Shards alone past the budget still take one T2 run.
		expect(ids(t3JobInputs([run('big', 3, 500), ...t2], limits))).toEqual(['big', 'a']);
		// A T2 run over the budget on its own still gets a job.
		expect(ids(t3JobInputs([run('huge', 2, 1000)], limits))).toEqual(['huge']);
		// Nothing to merge without T2.
		expect(t3JobInputs(shards, limits)).toEqual([]);
		expect(ids(t3JobInputs(t2, { ...limits, maxInputs: 2, maxT3Rows: 1e9 }))).toEqual(['a', 'b']);
		expect(MAX_T3_RANGE_ROWS).toBe(MAX_T3_JOB_ROWS / 2);
	});

	it('cutsFor closes a range before its shards pass the row cap', () => {
		// Keys chosen so no shard key is a hash cut: only the row cap can cut.
		const shards = ['b', 'c', 'd', 'e', 'f', 'g'].map((key) => ({ key_lo: `com\x01${key}`, rows: 40 }));
		const hashCuts = cutsFor(shards, Number.POSITIVE_INFINITY);
		const rowCuts = cutsFor(shards, 100);
		// Every range of the row-capped cuts holds at most 100 rows (2 shards of 40).
		const added = rowCuts.filter((cut) => !hashCuts.includes(cut));
		expect(added.length).toBeGreaterThan(0);
		const bounds = ['', ...rowCuts, '\uffff'];
		for (let i = 0; i < bounds.length - 1; i++) {
			const inRange = shards.filter((s) => s.key_lo >= bounds[i]! && s.key_lo < bounds[i + 1]!);
			expect(inRange.reduce((sum, s) => sum + s.rows, 0)).toBeLessThanOrEqual(100);
		}
	});
});

describe('generations', () => {
	it('snapshots weekly, keeps the previous generation intact, rolls back with one write, and sweeps garbage', async () => {
		const env = testEnv();
		const old = [obs('old.example.com'), obs('kept.example.com')];
		await ingest(env, at(0, 1, 5), old);
		const [beforeSnapshot] = (await runCompactionCron(env, at(0, 2, 17))).jobs;

		// Day 7: snapshot to generation 2, then compaction in generation 2. The generation-1 rows and objects stay.
		const week1 = await cronAndDrain(env, at(7, 2, 17));
		expect(week1.snapshot).toBe(2);
		expect(week1.outcomes).toEqual(['applied']);
		expect((await catalog(1)).map((run) => run.tier)).toEqual([0]);
		expect((await catalog(2)).map((run) => run.tier)).toEqual([1]);
		// The job planned before the snapshot is refused: its generation is no longer current.
		expect(await runCompactionJob(env, beforeSnapshot!, undefined, at(7, 2, 30))).toBe('stale');
		expect((await catalog(1)).map((run) => run.tier)).toEqual([0]);

		await ingest(env, at(7, 3, 5), [obs('new.example.com')]);
		const reader = createReader(env, () => at(7, 4, 0));
		const scanNames = async () => (await reader.scan('example.com', { limit: 100 })).names.map((row) => row.name);
		expect(await scanNames()).toEqual(['kept.example.com', 'new.example.com', 'old.example.com']);
		expect((await reader.meta()).generation).toBe(2);

		await rollbackGeneration(env.CURSORS, 1);
		expect(await scanNames()).toEqual(['kept.example.com', 'old.example.com']);
		expect((await reader.meta()).generation).toBe(1);
		await expect(rollbackGeneration(env.CURSORS, 7)).rejects.toThrow(RangeError);

		// Day 14: the next snapshot retires generation 2 (never reusing its number) and sweeps its objects.
		const week2 = await cronAndDrain(env, at(14, 2, 17));
		expect(week2.snapshot).toBe(3);
		expect(new Set((await catalog()).map((run) => run.generation))).toEqual(new Set([1, 3]));
		await assertCatalogInvariants();
		expect(await scanNames()).toEqual(['kept.example.com', 'old.example.com']);
	});
});
