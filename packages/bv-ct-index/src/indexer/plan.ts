// SPDX-License-Identifier: BUSL-1.1
/**
 * The `2,17,32,47 * * * *` cron (COMPACTION_CRON): the compaction planner, which reads the catalog of the current
 * generation and enqueues jobs (compact.ts) to `COMPACT`. Every tick plans T0 -> T1; the :17 tick (FULL_PLAN_MINUTE)
 * first takes the weekly generation snapshot (generations.ts) and also plans the other tiers:
 *
 * - T0 -> T1: the T0 runs of the 15-min window (T0_WINDOW_MS) that ended at least ~10 min ago, in jobs of at most
 *   MAX_JOB_INPUTS runs and MAX_JOB_ROWS rows (`boundedChunks`); the :17 tick also takes any older T0 run, e.g.
 *   one whose job was lost. Every T0 run spans the whole keyspace, so each one is a run that every read opens: an
 *   hourly plan left up to ~435 of them live, a 15-min one about 180 (SQ-402). A job that has not swapped by the
 *   next :17 tick, ~15 min after the :02 tick planned it, is planned again; the guard lets one swap through. Its
 *   output closes at a coarse subset of the cuts only (`coarseCuts`, SQ-491), at most MAX_T1_RANGES ranges a job
 *   (compact.ts also closes a run at its size target and at its key filter's limit).
 * - T1 roll-up (:17): per key range, the overlapping T1 runs created earlier today before this hour, merged into
 *   one T1 run per range in bounded jobs taken in key order, each of runs that overlap (`planRollUp`, SQ-518).
 * - T1 -> T2: every T1 run created on a UTC day that has ended, per day and key range, in the same bounded jobs.
 * - T2 + T3 -> T3: per key range, the range's T3 shards with its oldest T2 runs, in one job per range of at most
 *   MAX_T3_JOB_ROWS rows; T2 runs past the budget wait for the next cron (SQ-363).
 * - T2 -> T2 re-cut: a T2 run that spans a cut is rewritten at the current cuts first, in the same bounded jobs.
 *
 * Key ranges come from "cuts": keys every job closes its output runs at. The cuts are the edges of the sibling
 * keyspace plus T3 shard boundaries chosen by position (`cutsFor`): walking the shards in key order, a shard's
 * first key is a cut when GROUP_MAX_SHARDS shards have passed without one, or when adding the shard would take
 * the range's shards past MAX_T3_RANGE_ROWS. So the number of ranges follows rows / MAX_T3_RANGE_ROWS (and at
 * least shards / GROUP_MAX_SHARDS), not the number of rewrites. Because T1 and T2 outputs are cut at the same
 * keys, each later job reads only the runs of its own range, and a T3 job rewrites at most MAX_T3_RANGE_ROWS rows
 * of shards however big the index grows. Its output is closed every ~10 MB, which splits a grown shard and merges
 * shrunken neighbours.
 *
 * Why position and not content (#1341): until then a shard's first key was also a cut when its hash was 0 mod
 * GROUP_SHARDS. Jobs close their output at every cut, so such a key stayed a shard boundary and stayed a cut, and
 * every rewrite made new size-made boundaries, each with a 1-in-8 chance of becoming one more cut for good. Cuts
 * only accumulated: 8,091 ranges for 9,758 shards on 2026-12-15, and every range costs the roll-up, T1 -> T2 and
 * T3 steps at least one output run (an R2 put and a catalog insert) a day. Replayed on that catalog, the
 * positional rule gives 1,819 ranges against 8,320 under the hash rule. Positional cuts may move when shard
 * boundaries move; the same replay measured no re-cut outputs from that, because tier-2 runs are planned and
 * consumed against the same cuts within one daily pass.
 *
 * A run planned against older cuts either sits inside one current range or straddles a cut. A straddling T2 run is
 * re-cut (below); any other straddling run joins the neighbouring range's job (`components`), so jobs never share
 * an input. A T0 -> T1 run, closed at coarse cuts only, straddles cuts the same way: the roll-up and T1 -> T2 jobs
 * take its whole coarse range and write it back closed at every cut.
 *
 * Job size (SQ-362): every T0 run spans the whole keyspace, so a T1 job opens all of its inputs at once, each
 * holding a read window and a decoded block. One job per clock hour (~235 runs, ~3.4M rows at the 2026-10-17
 * ingest rate) does not fit a 128 MB isolate: the same merge in V8 runs out of a 96 MB heap and takes ~34 s
 * CPU, while the go-live hour's job (~50 runs, ~0.8M rows) fit. So T1 and T2 jobs are capped; an hour or a day
 * becomes several jobs, whose outputs overlap the way T0 runs do until the next tier merges them.
 *
 * T3 job size (SQ-363): a T3 job must take every T3 shard of its range, or its output would overlap the shards it
 * left out, so the bound works on both sides. `cutsFor` also cuts once a range's shards reach MAX_T3_RANGE_ROWS,
 * and the job takes T2 runs, oldest first, only while the total stays within MAX_T3_JOB_ROWS (always at least
 * one, so every range progresses). On the first day there are no shards and only the fixed cuts, so one range
 * held a whole day of T2: ~10M rows, measured at ~134 s CPU in V8 for 9.6M rows (~14 us a row), inside the
 * 300 s limit but without a 2x margin. Memory, not CPU, binds first: at 00:17Z 2026-10-18 the ~1.4M-row T2 jobs ran out of the 128 MB isolate on 1-2 of their attempts, so jobs are capped at 1.5M (T3) and 750k (T1/T2) rows.
 * Deferring is safe: reads merge every tier with the commutative `mergeObservations`, so a row in T2 or in T3
 * reads the same, and a re-planned job over the same inputs only repeats a swap the guard refuses.
 *
 * Re-cut (SQ-363): a T2 run is cut at the cuts of its plan time. The first day's T2 runs saw only the fixed cuts, so
 * each spans about half the name keyspace; once T3 shards add cuts, those runs straddle them and `components` joins
 * every range they touch into one T3 job, which then rewrites all of that keyspace's shards for about one T2 run a
 * cron (rehearsed on the 2026-10-17 data: ~17 crons of ~7M rows). So a straddling T2 run never goes to T3: a bounded
 * T2 -> T2 job rewrites it closed at today's cuts, and the next cron merges each range's pieces in parallel. Cuts
 * that move later can make a run straddle again; it is simply re-cut again.
 */

import { SIBLING_PREFIX } from '../codec';
import type { Env } from '../index';
import { DAY_MS, HOUR_MS, currentGeneration, isKilled } from './catalog';
import type { CompactionJob } from './compact';
import { maybeSnapshot } from './generations';

/** T0 -> T1 is planned at every tick; everything else only at FULL_PLAN_MINUTE (SQ-402). */
export const COMPACTION_CRON = '2,17,32,47 * * * *';
/** Accepted during cron propagation only; never registered alongside the canonical schedule. */
export const TRANSITIONAL_COMPACTION_CRON = '2,7,12,17,22,27,32,37,42,47,52,57 * * * *';
export const FULL_PLAN_MINUTE = 17;
/** T0 runs are compacted in windows of this length... */
export const T0_WINDOW_MS = 15 * 60_000;
/** ...once the window has been over for this long. */
export const T0_MIN_AGE_MS = 10 * 60_000;
/** The modulus of the hash cut rule `cutsFor` used before #1341; kept for the tests that replay that rule. */
export const GROUP_SHARDS = 8;
/** `cutsFor` cuts once this many shards pass without a cut. */
export const GROUP_MAX_SHARDS = 24;
/** The sibling keyspace is ['s\x00', 's\x01'): no output run spans its edges, so every run holds one kind. */
const FIXED_CUTS = [SIBLING_PREFIX, 's\x01'];
/** Queues: at most 100 messages and 256 KB per sendBatch. */
const SEND_BATCH_MESSAGES = 100;
const SEND_BATCH_BYTES = 200 * 1024;
/** At most this many input runs per T1 or T2 job: bounds the merge's open inputs, and so its memory. */
export const MAX_JOB_INPUTS = 32;
/**
 * At most this many input rows per T1 or T2 job (catalog `rows`): bounds its CPU. The merge measured ~9 us per
 * input row in Node on a loaded workstation, so a full job stays well inside even the 30 s default CPU limit.
 */
export const MAX_JOB_ROWS = 750_000;
/** At most this many input rows (T3 shards plus T2 runs) per T3 job, unless one T2 run alone exceeds it. */
export const MAX_T3_JOB_ROWS = 1_500_000;
/** A range closes once its T3 shards hold this many rows, leaving at least half of a T3 job for T2 runs. */
export const MAX_T3_RANGE_ROWS = MAX_T3_JOB_ROWS / 2;
/**
 * At most this many coarse key ranges per T0 -> T1 job (SQ-491), each closed into one output run unless compact.ts
 * closes it sooner at its size target or key filter limit. A T0 run spans the whole keyspace, so a job closed at every
 * cut wrote one ~17 KB run per cut range, ~940 of them on the 2026-11-01 catalog, each an R2 put and a D1 insert. A
 * read still opens one run per job, and the roll-up writes every cut back.
 */
export const MAX_T1_RANGES = 128;

export interface PlanLimits {
	maxInputs: number;
	maxRows: number;
	/** MAX_T3_JOB_ROWS; ranges close at half of it. */
	maxT3Rows: number;
	/** MAX_T1_RANGES: the most coarse key ranges a T0 -> T1 job's output is closed at (`coarseCuts`). */
	maxT1Ranges: number;
}

export const DEFAULT_PLAN_LIMITS: PlanLimits = {
	maxInputs: MAX_JOB_INPUTS,
	maxRows: MAX_JOB_ROWS,
	maxT3Rows: MAX_T3_JOB_ROWS,
	maxT1Ranges: MAX_T1_RANGES,
};

interface PlanRun {
	id: string;
	tier: number;
	key_lo: string;
	key_hi: string;
	rows: number;
	created_at: string;
}

const compareText = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/** FNV-1a over UTF-16 code units: a stable, runtime-independent hash for picking cuts. */
function fnv1a(text: string): number {
	let hash = 0x811c9dc5;
	for (let i = 0; i < text.length; i++) hash = Math.imul(hash ^ text.charCodeAt(i), 0x01000193);
	return hash >>> 0;
}

/**
 * The cut keys for the current T3 shards, sorted: the fixed cuts, and a shard's first key wherever GROUP_MAX_SHARDS
 * shards pass without a cut or the range's shards would pass `maxRangeRows`. No key is a cut for its content (#1341).
 */
export function cutsFor(t3: ReadonlyArray<{ key_lo: string; rows?: number }>, maxRangeRows = MAX_T3_RANGE_ROWS): string[] {
	const cuts = new Set(FIXED_CUTS);
	const shards = [...t3].sort((a, b) => compareText(a.key_lo, b.key_lo));
	const rowsOf = (shard: { rows?: number }) => Number(shard.rows) || 0;
	let sinceCut = 0;
	let rangeRows = shards.length > 0 ? rowsOf(shards[0]!) : 0;
	for (const shard of shards.slice(1)) {
		sinceCut++;
		if (sinceCut >= GROUP_MAX_SHARDS || rangeRows + rowsOf(shard) > maxRangeRows) {
			cuts.add(shard.key_lo);
			sinceCut = 0;
			rangeRows = 0;
		}
		rangeRows += rowsOf(shard);
	}
	return [...cuts].sort(compareText);
}

/** murmur3's 32-bit finalizer. FNV-1a's top bits barely move between keys that differ only near their end. */
function mix(hash: number): number {
	const a = Math.imul(hash ^ (hash >>> 16), 0x85ebca6b);
	const b = Math.imul(a ^ (a >>> 13), 0xc2b2ae35);
	return (b ^ (b >>> 16)) >>> 0;
}

/** A fixed cut's level, above any hash's (Math.clz32 is at most 32). */
const FIXED_LEVEL = 33;

/**
 * A cut's level for `coarseCuts`: the leading zero bits of its mixed hash, so each level holds about half of the cuts
 * at it or above. Unmixed, the cut keys `com\x01cut0000`..`cut0937` put 432 of their 941 ranges in one coarse range.
 */
export function cutLevel(cut: string): number {
	return FIXED_CUTS.includes(cut) ? FIXED_LEVEL : Math.clz32(mix(fnv1a(cut)));
}

/**
 * The cuts a T0 -> T1 job closes its output at (SQ-491): at most `max(maxRanges - 1, 2)` of `cuts`, always the
 * fixed ones, so at most `maxRanges` ranges once maxRanges is 3 or more. The subset is every cut at the lowest
 * level (`cutLevel`) that fits, or above. So it is chosen by content (the cuts themselves are not, #1341): a cut
 * that comes or goes adds or drops at most itself while the level holds, and when the level moves, the ranges of
 * one level nest in those of the other. That holds while the cut set changes one cut at a time. Positional cuts can
 * move many at once when a shard boundary moves, and then runs planned before and after may chain neighbouring ranges
 * together in `components`: more work for that component's jobs, never a shared input.
 *
 * Ties only lower the count, since the whole boundary level goes, and so widen the coarse ranges. No content rule can
 * cap a coarse range's width in cuts: a cap by position would move other coarse cuts when one cut comes or goes. The
 * widest measured 5 to 7 times the mean (indexer-coarse-t1.test.ts). A wide range only costs the roll-up more jobs,
 * and `planRollUp` keeps those bounded (SQ-518).
 */
export function coarseCuts(cuts: readonly string[], maxRanges: number): string[] {
	const keep = Math.max(maxRanges - 1, FIXED_CUTS.length);
	if (cuts.length <= keep) return [...cuts];
	const levels = cuts.map(cutLevel);
	// The (keep + 1)-th highest level must go, so the subset is every cut above it.
	const level = [...levels].sort((a, b) => b - a)[keep]! + 1;
	return cuts.filter((_, i) => levels[i]! >= level);
}

/** True when a run spans more than one cut range. */
function straddles(run: { key_lo: string; key_hi: string }, cuts: readonly string[]): boolean {
	return rangeIndex(cuts, run.key_lo) !== rangeIndex(cuts, run.key_hi);
}

/** The index of the cut range holding `key`: the number of cuts <= key. */
function rangeIndex(cuts: readonly string[], key: string): number {
	let lo = 0;
	let hi = cuts.length;
	while (lo < hi) {
		const mid = (lo + hi) >>> 1;
		if (cuts[mid]! <= key) lo = mid + 1;
		else hi = mid;
	}
	return lo;
}

/**
 * Groups runs into sets that share a cut range, joined transitively through runs that straddle a cut. Each set
 * comes with the cuts strictly inside its span, which its job's output must respect.
 */
export function components<T extends { key_lo: string; key_hi: string }>(
	runs: readonly T[],
	cuts: readonly string[],
): Array<{ runs: T[]; cuts: string[] }> {
	const spans = runs
		.map((run) => ({ run, first: rangeIndex(cuts, run.key_lo), last: rangeIndex(cuts, run.key_hi) }))
		.sort((a, b) => a.first - b.first);
	const out: Array<{ runs: T[]; cuts: string[] }> = [];
	let current: { runs: T[]; first: number; last: number } | null = null;
	const flush = () => {
		if (current) out.push({ runs: current.runs, cuts: cuts.slice(current.first, current.last) });
	};
	for (const span of spans) {
		if (current && span.first <= current.last) {
			current.runs.push(span.run);
			current.last = Math.max(current.last, span.last);
		} else {
			flush();
			current = { runs: [span.run], first: span.first, last: span.last };
		}
	}
	flush();
	return out;
}

type ChunkRun = { id: string; rows: number; created_at: string };

/** Oldest first. */
const byAge = (a: ChunkRun, b: ChunkRun) => compareText(a.created_at, b.created_at) || compareText(a.id, b.id);
/** By first key, then oldest first: a chunk holds the runs of one stretch of keys (the roll-up, SQ-518). */
const byKey = (a: PlanRun, b: PlanRun) => compareText(a.key_lo, b.key_lo) || byAge(a, b);

/**
 * Splits runs, in `order` (oldest first by default), into consecutive chunks of at most `maxInputs` runs and
 * `maxRows` rows. A run over `maxRows` on its own still gets a chunk, so nothing is left unplanned.
 */
export function boundedChunks<T extends ChunkRun>(runs: readonly T[], limits: PlanLimits, order: (a: T, b: T) => number = byAge): T[][] {
	const sorted = [...runs].sort(order);
	const chunks: T[][] = [];
	let chunk: T[] = [];
	let rows = 0;
	for (const run of sorted) {
		const size = Number(run.rows) || 0;
		if (chunk.length > 0 && (chunk.length >= limits.maxInputs || rows + size > limits.maxRows)) {
			chunks.push(chunk);
			chunk = [];
			rows = 0;
		}
		chunk.push(run);
		rows += size;
	}
	if (chunk.length > 0) chunks.push(chunk);
	return chunks;
}

/** Runs in key order, grouped where each run's key range overlaps the group's span so far (singletons included). */
function overlapGroups<T extends PlanRun>(runs: readonly T[]): T[][] {
	const groups: T[][] = [];
	let hi = '';
	for (const run of [...runs].sort(byKey)) {
		const group = groups.at(-1);
		if (group && run.key_lo <= hi) {
			group.push(run);
			if (run.key_hi > hi) hi = run.key_hi;
		} else {
			groups.push([run]);
			hi = run.key_hi;
		}
	}
	return groups;
}

const rowsOf = (runs: readonly ChunkRun[]) => runs.reduce((sum, run) => sum + (Number(run.rows) || 0), 0);
/** True when `runs` fit in one job under `limits`. */
const fits = (runs: readonly ChunkRun[], limits: PlanLimits) => runs.length <= limits.maxInputs && rowsOf(runs) <= limits.maxRows;

/**
 * The roll-up's key-ordered chunks (L5): `boundedChunks` by key, except that a chunk is never cut inside a group of
 * overlapping runs. A fixed cut could split an overlapping pair across two chunks whose other runs were all
 * key-disjoint, so neither chunk was planned and the pair waited. Whole groups are packed into chunks within
 * `limits`; a group over the limits by itself is split by key, as before.
 */
export function rollUpChunks<T extends PlanRun>(runs: readonly T[], limits: PlanLimits): T[][] {
	const chunks: T[][] = [];
	let chunk: T[] = [];
	const flush = () => {
		if (chunk.length > 0) chunks.push(chunk);
		chunk = [];
	};
	for (const group of overlapGroups(runs)) {
		if (!fits(group, limits)) {
			flush();
			chunks.push(...boundedChunks(group, limits, byKey));
			continue;
		}
		if (!fits([...chunk, ...group], limits)) flush();
		chunk.push(...group);
	}
	flush();
	return chunks;
}

/**
 * The inputs of one range's T3 job: every T3 shard (the output must replace them all to stay disjoint from the
 * rest of tier 3), then T2 runs oldest first while the total stays within `limits.maxT3Rows` rows and
 * `limits.maxInputs` T2 runs. At least one T2 run is taken, so a range always progresses.
 */
export function t3JobInputs<T extends { id: string; tier: number; rows: number; created_at: string }>(
	runs: readonly T[],
	limits: PlanLimits,
): T[] {
	const shards = runs.filter((run) => Number(run.tier) === 3);
	const t2 = runs.filter((run) => Number(run.tier) === 2);
	let rows = shards.reduce((sum, run) => sum + (Number(run.rows) || 0), 0);
	const taken: T[] = [];
	for (const run of [...t2].sort((a, b) => compareText(a.created_at, b.created_at) || compareText(a.id, b.id))) {
		const size = Number(run.rows) || 0;
		if (taken.length > 0 && (taken.length >= limits.maxInputs || rows + size > limits.maxT3Rows)) break;
		taken.push(run);
		rows += size;
	}
	return taken.length > 0 ? [...shards, ...taken] : [];
}

function groupBy<T>(items: readonly T[], keyOf: (item: T) => string): Map<string, T[]> {
	const groups = new Map<string, T[]>();
	for (const item of items) {
		const key = keyOf(item);
		const group = groups.get(key);
		if (group) group.push(item);
		else groups.set(key, [item]);
	}
	return groups;
}

async function makeJob(generation: number, tier: 1 | 2 | 3, runs: readonly PlanRun[], cuts: string[], now: number): Promise<CompactionJob> {
	const inputs = runs.map((run) => run.id).sort(compareText);
	const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(JSON.stringify({ generation, tier, inputs, cuts, now })));
	const id = [...new Uint8Array(digest).slice(0, 16)].map((byte) => byte.toString(16).padStart(2, '0')).join('');
	return { id, generation, tier, inputs, cuts, now };
}

/** True when runs, sorted by key_lo, overlap: merging key-disjoint runs would only rewrite them. */
function overlapping(runs: ReadonlyArray<{ key_lo: string; key_hi: string }>): boolean {
	const sorted = [...runs].sort((a, b) => compareText(a.key_lo, b.key_lo));
	for (let i = 1; i < sorted.length; i++) if (sorted[i]!.key_lo <= sorted[i - 1]!.key_hi) return true;
	return false;
}

/** True when a run's created_at falls in [from, to). */
const createdIn = (run: PlanRun, from: number, to: number) => {
	const created = Date.parse(run.created_at);
	return created >= from && created < to;
};

/**
 * Plans every compaction job that is due at `nowMs` in the current generation. Pure catalog reads. A tick that is
 * not `full` plans only the T0 window that has just come due; a full tick also plans every older T0 run (one whose
 * job was lost), the T1 roll-up and the T1 -> T2, re-cut and T3 jobs. `recoverT0` widens only T0 eligibility
 * during previous-fast-cron propagation; it never enables the other tiers or snapshots.
 */
export async function planCompactions(
	db: D1Database,
	nowMs: number,
	limits: PlanLimits = DEFAULT_PLAN_LIMITS,
	full = true,
	recoverT0 = false,
): Promise<CompactionJob[]> {
	const generation = await currentGeneration(db);
	const { results } = await db
		.prepare('SELECT id, tier, key_lo, key_hi, rows, created_at FROM runs WHERE generation = ?1')
		.bind(generation)
		.all<PlanRun>();
	const tier = (n: number) => results.filter((run) => Number(run.tier) === n);
	const plan: Plan = { generation, cuts: cutsFor(tier(3), limits.maxT3Rows / 2), now: Math.floor(nowMs / 1000), limits, jobs: [] };
	const windowEnd = Math.floor((nowMs - T0_MIN_AGE_MS) / T0_WINDOW_MS) * T0_WINDOW_MS;
	const windowStart = full || recoverT0 ? -Infinity : windowEnd - T0_WINDOW_MS;
	// T0 runs span the whole keyspace, so a T1 job takes cuts across all of it: the coarse subset (SQ-491).
	const t1Cuts = coarseCuts(plan.cuts, limits.maxT1Ranges);
	for (const runs of groupBy(
		tier(0).filter((run) => createdIn(run, windowStart, windowEnd)),
		(run) => run.created_at.slice(0, 13),
	).values()) {
		await planChunks(plan, 1, runs, t1Cuts);
	}
	if (!full) return plan.jobs;
	await planRollUp(plan, tier(1), nowMs);
	await planT2(plan, tier(1), nowMs);
	await planT3(plan, tier(2), tier(3));
	return plan.jobs;
}

/** What the planner functions share: the jobs they plan and the inputs every job is made from. */
interface Plan {
	generation: number;
	cuts: string[];
	now: number;
	limits: PlanLimits;
	jobs: CompactionJob[];
}

/** One job of output `tier` per bounded chunk of `runs`. */
async function planChunks(plan: Plan, tier: 1 | 2, runs: readonly PlanRun[], cuts: string[]): Promise<void> {
	for (const chunk of boundedChunks(runs, plan.limits)) plan.jobs.push(await makeJob(plan.generation, tier, chunk, cuts, plan.now));
}

/**
 * The T1 roll-up (SQ-402): every T0 window adds one T1 run per coarse range per job, and a read of
 * a key opens each of them. So every hour, a range's overlapping T1 runs from earlier hours of the day (the last
 * roll-up's output among them) merge into one T1 run, in jobs bounded like T1 -> T2. A range then holds about one
 * T1 run per job since the last full hour, plus one or two; the day's T1 -> T2 job still takes them all. A component
 * is a whole coarse range (its runs straddle the cuts inside it), and its jobs write one run per cut range.
 *
 * Chunks follow key order, not age, are never cut inside a group of overlapping runs (rollUpChunks), and a chunk
 * whose runs are key-disjoint is not planned (SQ-518). A coarse range
 * wider than a job leaves the last roll-up's output as more than `maxInputs` key-disjoint runs, all older than the
 * new coarse runs: oldest-first chunks rewrote them unmerged every hour, and the range gained a run per cut range
 * each hour. In key order the new coarse runs, which start the range, merge with the runs of its first cut ranges.
 * Each later chunk either holds runs that overlap, which it merges, or holds nothing to merge and is skipped. So a cut
 * range keeps one or two roll-up runs, and the range's run count levels off (indexer-coarse-t1.test.ts).
 */
async function planRollUp(plan: Plan, t1: readonly PlanRun[], nowMs: number): Promise<void> {
	const rollable = t1.filter((run) => createdIn(run, Math.floor(nowMs / DAY_MS) * DAY_MS, Math.floor(nowMs / HOUR_MS) * HOUR_MS));
	for (const component of components(rollable, plan.cuts)) {
		for (const chunk of rollUpChunks(component.runs, plan.limits)) {
			if (overlapping(chunk)) plan.jobs.push(await makeJob(plan.generation, 1, chunk, component.cuts, plan.now));
		}
	}
}

/** T1 -> T2: the T1 runs of every UTC day that has ended, per day and key range. */
async function planT2(plan: Plan, t1: readonly PlanRun[], nowMs: number): Promise<void> {
	const dayEnd = Math.floor(nowMs / DAY_MS) * DAY_MS;
	const due = t1.filter((run) => Date.parse(run.created_at) < dayEnd);
	for (const runs of groupBy(due, (run) => run.created_at.slice(0, 10)).values()) {
		for (const component of components(runs, plan.cuts)) await planChunks(plan, 2, component.runs, component.cuts);
	}
}

/** T2 runs that straddle a cut are re-cut T2 -> T2; the rest merge into their range's T3 shards. */
async function planT3(plan: Plan, t2: readonly PlanRun[], t3: readonly PlanRun[]): Promise<void> {
	const straddling = t2.filter((run) => straddles(run, plan.cuts));
	for (const component of components(straddling, plan.cuts)) await planChunks(plan, 2, component.runs, component.cuts);
	const settled = t2.filter((run) => !straddles(run, plan.cuts));
	for (const component of components([...settled, ...t3], plan.cuts)) {
		const inputs = t3JobInputs(component.runs, plan.limits);
		if (inputs.length > 0) plan.jobs.push(await makeJob(plan.generation, 3, inputs, component.cuts, plan.now));
	}
}

/** Sends jobs in batches within the Queues per-call limits. */
export async function sendJobs(queue: Queue<CompactionJob>, jobs: readonly CompactionJob[]): Promise<void> {
	let chunk: CompactionJob[] = [];
	let bytes = 0;
	for (const job of jobs) {
		const size = JSON.stringify(job).length;
		if (chunk.length > 0 && (chunk.length === SEND_BATCH_MESSAGES || bytes + size > SEND_BATCH_BYTES)) {
			await queue.sendBatch(chunk.map((body) => ({ body })));
			chunk = [];
			bytes = 0;
		}
		chunk.push(job);
		bytes += size;
	}
	if (chunk.length > 0) await queue.sendBatch(chunk.map((body) => ({ body })));
}

export interface CronOutcome {
	killed: boolean;
	/** The new generation, when this run took the weekly snapshot. */
	snapshot: number | null;
	jobs: CompactionJob[];
}

/** The COMPACTION_CRON branch of `scheduled`; `nowMs` is the tick's scheduled time, whose minute says if it is full. */
export async function runCompactionCron(
	env: Env,
	nowMs: number,
	limits: PlanLimits = DEFAULT_PLAN_LIMITS,
	recoverT0 = false,
): Promise<CronOutcome> {
	if (await isKilled(env.CURSORS)) return { killed: true, snapshot: null, jobs: [] };
	const full = new Date(nowMs).getUTCMinutes() === FULL_PLAN_MINUTE;
	const snapshot = full ? await maybeSnapshot(env, nowMs) : null;
	const jobs = await planCompactions(env.CURSORS, nowMs, limits, full, recoverT0);
	await sendJobs(env.COMPACT, jobs);
	return { killed: false, snapshot, jobs };
}
