// SPDX-License-Identifier: BUSL-1.1
/**
 * The T3 cut rule (#1341): cuts are positional (after GROUP_MAX_SHARDS shards, or before a range passes
 * MAX_T3_RANGE_ROWS), so key ranges follow shards and rows however many times tier 3 is rewritten. Under the rule
 * before it (a shard's first key was also a cut when its hash was 0 mod GROUP_SHARDS) every rewrite gave each new
 * shard boundary a 1-in-8 chance of becoming a cut for good, and the live catalog reached 8,091 ranges for 9,758
 * shards. Synthetic keys only.
 */

import { env } from 'cloudflare:workers';
import { beforeEach, describe, expect, it } from 'vitest';
import type { Env } from '../index';
import {
	GROUP_MAX_SHARDS,
	GROUP_SHARDS,
	MAX_JOB_ROWS,
	MAX_T3_JOB_ROWS,
	MAX_T3_RANGE_ROWS,
	cutsFor,
	planCompactions,
} from '../indexer/plan';
import { DAY_MS, HOUR_MS, T, applyCatalog, legacyCutsFor, legacyHash } from './indexer-harness';

beforeEach(applyCatalog);

interface Shard {
	key_lo: string;
	key_hi: string;
	rows: number;
}

type CutRule = (t3: readonly Shard[]) => string[];

/** mulberry32: a small seeded generator, so every run of a test sees the same keys. */
function seeded(seed: number): () => number {
	let state = seed >>> 0;
	return () => {
		state = (state + 0x6d2b79f5) >>> 0;
		let t = state;
		t = Math.imul(t ^ (t >>> 15), t | 1);
		t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
		return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
	};
}

/** `count` synthetic name keys, below the sibling keyspace. */
const freshKeys = (random: () => number, count: number) =>
	Array.from({ length: count }, () => `com\x01k${Math.floor(random() * 2 ** 40).toString(36)}`);

/**
 * One T3 rewrite of the whole index, one row a key: outputs close at every cut and at a size target, as compact.ts
 * closes them. A cut key that still holds a row stays a shard's first key.
 */
function rewrite(keys: readonly string[], cuts: readonly string[], target: number): Shard[] {
	const shards: Shard[] = [];
	let current: Shard | null = null;
	let next = 0;
	for (const key of keys) {
		let crossed = false;
		while (next < cuts.length && cuts[next]! <= key) {
			next++;
			crossed = true;
		}
		if (current === null || crossed || current.rows >= target) {
			current = { key_lo: key, key_hi: key, rows: 0 };
			shards.push(current);
		}
		current.key_hi = key;
		current.rows++;
	}
	return shards;
}

/** Key ranges the cuts make over the shards: one, plus every cut inside their span. */
const rangesOver = (cuts: readonly string[], shards: readonly Shard[]) =>
	1 + cuts.filter((cut) => cut > shards[0]!.key_lo && cut <= shards.at(-1)!.key_hi).length;

/**
 * `cycles` daily T3 rewrites under `rule`: each day adds `fresh` new keys, so every range's size-made boundaries move,
 * and the whole index is written back closed at the cuts of the shards it replaces.
 */
function simulate(rule: CutRule, cycles: number, { initial = 20_000, fresh = 1_000, target = 64, seed = 1341 } = {}) {
	const random = seeded(seed);
	let keys = [...new Set(freshKeys(random, initial))].sort();
	// Day one: no shards yet, so only the fixed cuts, which sit above every name key.
	let shards = rewrite(keys, [], target);
	const days: Array<{ shards: number; rows: number; ranges: number }> = [];
	let cuts: string[] = [];
	for (let day = 0; day < cycles; day++) {
		cuts = rule(shards);
		keys = [...new Set([...keys, ...freshKeys(random, fresh)])].sort();
		shards = rewrite(keys, cuts, target);
		days.push({ shards: shards.length, rows: keys.length, ranges: rangesOver(rule(shards), shards) });
	}
	return { days, shards, cuts: rule(shards) };
}

/** Within a fixed factor of shards / GROUP_SHARDS, the accumulation bound the old rule fails. */
const bound = (shards: number) => (2 * shards) / GROUP_SHARDS + 1;

/**
 * What the positional rule allows: a range closed by count holds GROUP_MAX_SHARDS shards, and two neighbouring ranges
 * of which the second was closed by rows hold more than `maxRangeRows` together.
 */
const positionalBound = (shards: number, rows: number, maxRangeRows = MAX_T3_RANGE_ROWS) =>
	shards / GROUP_MAX_SHARDS + (2 * rows) / maxRangeRows + 1;

describe('T3 cuts (#1341)', () => {
	it('cuts do not accumulate over repeated tier-3 rewrites', ({ task }) => {
		const current = simulate((t3) => cutsFor(t3), 30);
		const legacy = simulate((t3) => legacyCutsFor(t3), 30);
		Object.assign(task.meta, { current: current.days.at(-1), legacy: legacy.days.at(-1) });
		expect(current.days).toHaveLength(30);
		for (const [day, { shards, rows, ranges }] of current.days.entries()) {
			expect(ranges, `day ${day}: ${ranges} ranges for ${shards} shards`).toBeLessThanOrEqual(bound(shards));
			expect(ranges, `day ${day}: ${ranges} ranges for ${shards} shards, ${rows} rows`).toBeLessThanOrEqual(positionalBound(shards, rows));
			expect(ranges).toBeGreaterThanOrEqual(shards / GROUP_MAX_SHARDS);
		}
		// Ranges closed by rows, too: shards of 64 rows and ranges of at most 200 rows, so about 3 shards a range.
		const byRows = simulate((t3) => cutsFor(t3, 200), 30);
		for (const [day, { shards, rows, ranges }] of byRows.days.entries()) {
			expect(ranges, `day ${day}: ${ranges} ranges for ${shards} shards, ${rows} rows`).toBeLessThanOrEqual(
				positionalBound(shards, rows, 200),
			);
		}
		// Positive control: the old rule passes the same bound within a few days and ends near one range a shard.
		const last = legacy.days.at(-1)!;
		expect(last.ranges).toBeGreaterThan(bound(last.shards));
		expect(last.ranges).toBeGreaterThan(last.shards / 2);
	});

	it('a cut set built from shards that all hash to zero is still bounded', () => {
		const hashZero: string[] = [];
		for (let i = 0; hashZero.length < 800; i++) if (legacyHash(`com\x01z${i}`) % GROUP_SHARDS === 0) hashZero.push(`com\x01z${i}`);
		const shards = hashZero.map((key_lo) => ({ key_lo, rows: 10 }));
		const inside = cutsFor(shards).filter((cut) => cut > hashZero[0]! && cut < 's');
		expect(inside.length + 1).toBeLessThanOrEqual(bound(shards.length));
		expect(inside.length + 1).toBeLessThanOrEqual(positionalBound(shards.length, shards.length * 10));
		// Positive control: the old rule cut at every one of them.
		expect(legacyCutsFor(hashZero.map((key_lo) => ({ key_lo, rows: 10 }))).length).toBe(hashZero.length - 1 + 2);
	});

	it('a tier-3 job stays within MAX_T3_JOB_ROWS after ranges merge', async ({ task }) => {
		// A catalog whose shards were rewritten for 30 days under the old rule, at ~100k rows a shard.
		const legacy = simulate((t3) => legacyCutsFor(t3), 30, { initial: 6_000, fresh: 300 });
		const t3 = legacy.shards.map((shard, i) => ({ ...shard, id: `t3-${i}`, tier: 3, rows: shard.rows * 1_600 }));
		const oldCuts = legacyCutsFor(t3);
		const oldRange = (key: string) => oldCuts.filter((cut) => cut <= key).length;
		// One T2 run per old range, closed at the old cuts as the T1 -> T2 job of the old planner wrote it.
		const oldRanges = new Map<number, typeof t3>();
		for (const shard of t3) oldRanges.set(oldRange(shard.key_lo), [...(oldRanges.get(oldRange(shard.key_lo)) ?? []), shard]);
		const t2 = [...oldRanges.values()].map((range, i) => ({
			id: `t2-${i}`,
			tier: 2,
			key_lo: range[0]!.key_lo,
			key_hi: range.at(-1)!.key_hi,
			rows: 200_000,
		}));
		const db = (env as unknown as Env).CURSORS;
		const created = new Date(Math.floor(T / DAY_MS) * DAY_MS).toISOString();
		await db.batch(
			[...t3, ...t2].map((run) =>
				db
					.prepare(
						'INSERT INTO runs (id, generation, tier, key_lo, key_hi, r2_key, rows, created_at) VALUES (?1, 1, ?2, ?3, ?4, ?5, ?6, ?7)',
					)
					.bind(run.id, run.tier, run.key_lo, run.key_hi, `runs/${run.id}.run`, run.rows, created),
			),
		);

		const newCuts = cutsFor(t3);
		const jobs = await planCompactions(db, Math.floor(T / DAY_MS) * DAY_MS + DAY_MS + 17 * 60_000 + HOUR_MS);
		const byId = new Map([...t3, ...t2].map((run) => [run.id, run]));
		const rowsOf = (inputs: string[]) => inputs.reduce((sum, id) => sum + byId.get(id)!.rows, 0);
		const t3Jobs = jobs.filter((job) => job.tier === 3);
		Object.assign(task.meta, {
			shards: t3.length,
			oldRanges: rangesOver(oldCuts, t3),
			newRanges: rangesOver(newCuts, t3),
			t3Jobs: t3Jobs.length,
			largest: Math.max(...t3Jobs.map((job) => rowsOf(job.inputs))),
		});
		// The old catalog had about one range a shard; the new cuts merge most of them.
		expect(rangesOver(oldCuts, t3)).toBeGreaterThan(t3.length / 2);
		expect(rangesOver(newCuts, t3)).toBeLessThan(rangesOver(oldCuts, t3) / 2);
		expect(t3Jobs.length).toBeGreaterThan(0);
		for (const job of t3Jobs) expect(rowsOf(job.inputs), job.inputs.join(',')).toBeLessThanOrEqual(MAX_T3_JOB_ROWS);
		// Some T3 job takes the shards of several old ranges: the ranges did merge.
		const spans = t3Jobs.map(
			(job) => new Set(job.inputs.filter((id) => id.startsWith('t3-')).map((id) => oldRange(byId.get(id)!.key_lo))).size,
		);
		expect(Math.max(...spans)).toBeGreaterThan(1);
		// Re-cuts of T2 runs that now straddle a cut stay within the T2 bound too.
		for (const job of jobs.filter((job) => job.tier === 2)) expect(rowsOf(job.inputs)).toBeLessThanOrEqual(MAX_JOB_ROWS);
		const inputs = jobs.flatMap((job) => job.inputs);
		expect(new Set(inputs).size).toBe(inputs.length);
	});
});
