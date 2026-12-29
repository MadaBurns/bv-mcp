// SPDX-License-Identifier: BUSL-1.1
/**
 * The bv-ct-index tailer (US-12 contract v2, wave 2a). One run per `* * * * *` cron tick, either over every
 * log or, fanned out by fanout.ts, over one shard of them:
 *
 * 1. Stop at once if the ops ledger kill switch is set.
 * 2. Load the Chrome CT log list (memoized for at most an hour) and the per-log cursors.
 * 3. Fetch phase: LANES lanes visit the logs in an order that rotates every tick. A visit reads the log's
 *    head, then RFC 6962 get-entries pages or full static-ct data tiles from the cursor, WINDOW of them at
 *    once. The RFC 6962 visit cap scales with backlog before the log goes to the back of the queue. Every fetch
 *    waits for one of HEADER_SLOTS slots until its response headers arrive (the platform's own limit), and its
 *    timeout starts when it gets the slot. Only precert entries are parsed; x509 entries are skipped (contract
 *    v2). A log seen for the first time starts at its current tree size (forward-only). No new fetch starts
 *    after the fetch budget.
 * 4. Sends: a log's held rows are sent to ENTRIES as ObservationBatch messages once they reach FLUSH_ROWS,
 *    and the rest after the fetch phase, log by log in the same order. Rows already sent this tick by another
 *    log are dropped. A log's cursor advances only to the entry its last resolved send covered; the first
 *    failed send stops the tick, so the logs after it keep their cursors.
 * 5. One D1 batch writes the cursors (compare-and-set on the old next_index, so an overlapping tick cannot
 *    move one backwards) and the per-log errors, then the day's ops_ledger row is incremented.
 *
 * A fetch or parse error in one log is recorded in its last_error / last_error_at and never fails the other
 * logs. An entry whose leaf or certificate does not parse is skipped and counted, so it cannot wedge a log.
 *
 * Three answers are not errors but a deferral: the visit ends, progress so far stands, nothing goes to
 * last_error, and a later tick retries from the cursor after any explicit Retry-After. They are an empty
 * get-entries page (a log serves a range from a replica that does not hold it yet: Sectigo answers 200 with
 * no entries), a 404 for a data tile the checkpoint covers (a CDN serves a 404 it cached before the tile was
 * published: TrustAsia Luoshu, for about a minute), and an HTTP 429 (TrustAsia, with no Retry-After).
 *
 * Throughput (measured 2026-10-22): the logs grew by about 212k entries a minute while a
 * single six-lane tick read about 22k, so the 2027h1 shards fell 13M to 68M entries behind. Google's RFC 6962
 * logs serve 32 entries per get-entries page whatever is asked for, and a 20 s tick visited each hot log about
 * once. Windows, more lanes, the longer phase and the fan-out are the fix.
 */

import type { EntryProducerEnv, Env } from '../index';
import { limiter } from '../indexer/blocks';
import type { CtLeaf, ObservationBatch, RunRow } from '../types';
import { commitCursors, readCursors, rowsTouched, type CursorState } from './cursors';
import {
	LOG_LIST_URL,
	TILE_WIDTH,
	checkpointTreeSize,
	parseDataTile,
	precertTbsFromLeafInput,
	selectLogs,
	tilePath,
	type TailedLog,
} from './ct';
import { encodeMessageBody } from '../queue-envelope';
import { newObservationSet, newRows, observeCert, toBatches, type ObservationSet, type SkipCounts } from './observations';
import {
	RFC6962_PAGE,
	STEPPED_DOWN_PAGE,
	STEP_UP_AFTER_PAGES,
	MAX_STEP_UP_AFTER_PAGES,
	WINDOW,
	corroboratesCap,
	learnCap,
	pageInterrupted,
	pageRanges,
	pageServed,
	pageSizeOf,
	reconsiderCap,
	recoverWindow,
	reduceWindow,
	resetPaging,
	retryPending,
	stepDown,
	windowSizeOf,
} from './paging';
import { parseTbsCertificate } from './x509';

export { MAX_STEP_UP_AFTER_PAGES, RFC6962_PAGE, STEPPED_DOWN_PAGE, STEP_UP_AFTER_PAGES, WINDOW, pageSizeOf };

export const LOG_LIST_TTL_MS = 60 * 60 * 1000;
/** Logs visited at once. More than HEADER_SLOTS, so one log's slow body read does not hold a slot it no longer needs. */
export const LANES = 24;
/**
 * Fetches and queue sends waiting for response headers at once. Workers allow six per invocation; since 2026-04-09 a
 * connection stops counting once its headers arrive, so the body is read outside the slot.
 */
export const HEADER_SLOTS = 6;
/** No new fetch starts after this. Slow data reads also have a scheduled-minute completion deadline. */
export const FETCH_PHASE_MS = 35_000;
export const FETCH_TIMEOUT_MS = 5_000;
/** CT-log fetches per tick: inside the 10,000 subrequests per invocation, leaving room for queue sends and D1. */
export const MAX_LOG_FETCHES = 3_000;
/** The fetch phase stops early once this many observations are held: a guard, as FLUSH_ROWS keeps the heap far below it. */
export const MAX_TICK_OBSERVATIONS = 40_000;
/** Entries one visit may read before its log goes to the back of the queue, so one deep backlog cannot starve the rest. */
export const MAX_ENTRIES_PER_VISIT = 4_096;
/**
 * An RFC 6962 log far behind may read more per visit: its backlog divided by BACKLOG_VISITS, between MAX_ENTRIES_PER_VISIT
 * and this ceiling. A visit is still bounded by the fetch phase, MAX_LOG_FETCHES and the slots, so the ceiling shifts
 * slots toward the logs furthest behind; it does not raise the tick's total.
 */
export const MAX_ENTRIES_PER_VISIT_BEHIND = 32_768;
export const BACKLOG_VISITS = 8;
/** Timeouts one log may handle in one tick (the second ends its visits) before the next tick tries again. */
export const MAX_TIMEOUTS_PER_TICK = 2;
/** A log at least this many entries behind gets a latency line in the tick summary. */
export const LAG_REPORT_THRESHOLD = 100_000;
/**
 * A log's held rows are sent once they reach this many. A held row costs about 400 B of heap (measured in V8), and the
 * fan-out's shards may share one 128 MB isolate, so a shard keeps its rows and its dedup memory to about 12 MB.
 */
export const FLUSH_ROWS = 2_000;
/** Rows remembered for the cross-log dedup. Past this the memory is cleared: that sends more rows, never fewer. */
export const MAX_EMITTED = 15_000;
const MAX_ERROR_LENGTH = 500;
const USER_AGENT = 'bv-ct-index (+https://blackveilsecurity.com)';

const SELECT_KILLED = 'SELECT 1 AS killed FROM ops_ledger WHERE killed = 1 LIMIT 1';
const SELECT_BACKLOG = 'SELECT log_id, tree_size - next_index AS behind FROM log_cursors';
const ADD_TO_LEDGER = `INSERT INTO ops_ledger (day, r2_class_a, r2_class_b, d1_rows, killed) VALUES (?1, 0, ?2, ?3, 0)
ON CONFLICT (day) DO UPDATE SET r2_class_b = COALESCE(r2_class_b, 0) + excluded.r2_class_b, d1_rows = COALESCE(d1_rows, 0) + excluded.d1_rows`;

export interface TailerOptions {
	/** The cron controller's scheduledTime; picks this tick's rotation of the log order. */
	scheduledTime: number;
	/** Clock for the log-list filter, timestamps and the ledger day. Defaults to Date.now(). */
	now?: number;
	/** Outbound fetch. Defaults to the global fetch; tests inject a fake. */
	fetch?: typeof fetch;
	/** Overrides FETCH_PHASE_MS. */
	fetchPhaseMs?: number;
	/** Remaining time to finish slow reads, after queue latency and commit reserve. */
	readBudgetMs?: number;
	/** Overrides FETCH_TIMEOUT_MS. */
	fetchTimeoutMs?: number;
	/** Overrides FLUSH_ROWS. */
	flushRows?: number;
	/** Tail only these logs (one shard of a fan-out). Defaults to every tailed log. */
	logIds?: ReadonlySet<string>;
}

export interface TickSummary {
	killed: boolean;
	logs: number;
	/** Cursors written this tick (new logs included). */
	cursorsWritten: number;
	entries: number;
	precerts: number;
	/** Entries whose leaf or TBSCertificate did not parse. */
	badEntries: number;
	badNames: number;
	noApex: number;
	names: number;
	siblings: number;
	batches: number;
	/** Subrequests: CT-log and log-list fetches plus queue sends. */
	subrequests: number;
	d1Rows: number;
	/** logId -> error, for the logs that recorded one. */
	errors: Record<string, string>;
	/** logId -> why its visit ended early without an error (not served yet, rate limited). Only explicit cross-tick holds persist. */
	deferred: Record<string, string>;
	/** logId -> page latency, timeouts, short pages and 429s, for logs at least LAG_REPORT_THRESHOLD behind. */
	lagging: Record<string, LagReport>;
}

// Nimbus year shards on one origin return the same reset time. Keep a single
// request in flight and space starts across both, including head requests.
const NIMBUS_INTERVAL_MS = 200;
function quotaGroup(log: TailedLog): string | undefined {
	if (log.kind !== 'rfc6962' || !/\/logs\/nimbus\d{4}\/$/.test(log.url)) return undefined;
	return new URL(log.url).origin;
}

interface ProviderGate {
	slot: Tick['slot'];
	nextStart: number;
}

interface LogState extends CursorState {
	gate?: ProviderGate;
	slowAligned: boolean;
	/** The next leaf index to read; null until a new log's head is known. */
	next: number | null;
	observations: ObservationSet;
	deferred: string | null;
	/** Fetch measurements this tick (get-entries pages and data tiles). */
	stats: FetchStats;
	/** Timeouts this tick's visits stepped down for. */
	timeoutsHandled: number;
	/** Entries the head was ahead of the cursor when this tick read it. */
	startBehind: number;
}

interface FetchStats {
	/** Milliseconds from getting a slot to the end of the body, per successful request. */
	latencies: number[];
	timeouts: number;
	shortPages: number;
	rateLimited: number;
}

/** What the summary reports for a log that is far behind. */
export interface LagReport {
	behind: number;
	/** Contiguous entries consumed, and the prefix covered by completed sends before the cursor compare-and-swap. */
	entriesRead: number;
	entriesSent: number;
	pages: number;
	medianMs: number | null;
	maxMs: number | null;
	timeouts: number;
	shortPages: number;
	rateLimited: number;
	pageSize: number;
}

interface Tick {
	fetch: typeof fetch;
	now: () => number;
	queue: Pick<Env['ENTRIES'], 'send'>;
	compressEntries: boolean;
	slot: <T>(task: () => Promise<T>) => Promise<T>;
	fetchUntil: number;
	readUntil: number;
	fetchTimeoutMs: number;
	flushRows: number;
	/** CERT_DETAILS is 'on': name rows carry the certificate details (see the Env field). */
	certDetails: boolean;
	/** LAST_ISSUED is 'on': name rows carry their latest issue date (see the Env field). */
	lastIssued: boolean;
	states: LogState[];
	/** Rows sent this tick, by key: the cross-log dedup (observations.ts `newRows`). */
	emitted: Map<string, RunRow>;
	sendFailed: boolean;
	fetches: number;
	sends: number;
	d1Rows: number;
	entries: number;
	precerts: number;
	badEntries: number;
	names: number;
	siblings: number;
	batches: number;
	skips: SkipCounts;
}

/** A non-2xx answer other than 429. */
class HttpError extends Error {
	constructor(
		readonly status: number,
		url: string,
	) {
		super(`HTTP ${status} from ${url}`);
	}
}

/** A fetch or body read that hit the fetch timeout. */
class FetchTimeout extends Error {}

/** Ends a visit without an error: the log has not served the next entries yet, or asked us to slow down. */
class Deferral extends Error {}

/** Ends a visit after a failed send; the error is already on the log. */
class SendFailed extends Error {}

let logListMemo: { fetchedAt: number; logs: TailedLog[] } | undefined;
/** Forgets the memoized log list and the learned page sizes (tests). */
export function resetLogListMemo(): void {
	logListMemo = undefined;
	resetPaging();
}

function median(values: number[]): number | null {
	if (values.length === 0) return null;
	const sorted = [...values].sort((a, b) => a - b);
	return sorted[Math.floor((sorted.length - 1) / 2)]!;
}

function describe(error: unknown): string {
	return (error instanceof Error ? error.message : String(error)).slice(0, MAX_ERROR_LENGTH);
}

function held(state: LogState): number {
	return state.observations.names.size + state.observations.siblings.size;
}

function canFetch(tick: Tick): boolean {
	if (tick.sendFailed || Date.now() >= tick.fetchUntil || tick.fetches >= MAX_LOG_FETCHES) return false;
	let total = 0;
	for (const state of tick.states) total += held(state);
	return total < MAX_TICK_OBSERVATIONS;
}

/**
 * GETs `url` and reads its body with `read`. The request waits for a header slot; its timeout starts with the slot
 * and covers the body, and a request that gets its slot after the fetch phase ended is not sent (a Deferral), so
 * queued requests cannot run into the next tick. A 429 is a Deferral, any other non-2xx an HttpError; a network
 * failure or timeout names the URL (the bare abort message does not).
 */
async function get<T>(tick: Tick, url: string, read: (response: Response) => Promise<T>, state?: LogState, head = false): Promise<T> {
	const gate = state?.gate;
	if (!gate || !state) return request(tick, url, read, state, head);
	// Leave more slots for a sibling with a much larger backlog, while the smaller log still advances.
	if (!head && tick.states.some((s) => s.gate === gate && !s.deferred && s.startBehind > state.startBehind * 10 && s.next! < s.treeSize!)) {
		await new Promise((resolve) => setTimeout(resolve, NIMBUS_INTERVAL_MS * 4));
	}
	return gate.slot(async () => {
		const delay = gate.nextStart - Date.now();
		if (delay > 0) await new Promise((resolve) => setTimeout(resolve, delay));
		if (tick.states.some((s) => s.gate === gate && retryPending(s.log.logId, tick.now()))) {
			throw new Deferral('rate limited: shared Retry-After is still in effect');
		}
		return request(tick, url, read, state, head);
	});
}

async function request<T>(tick: Tick, url: string, read: (response: Response) => Promise<T>, state?: LogState, head = false): Promise<T> {
	let startedAt = 0;
	const named = (error: unknown) => {
		if (error instanceof Deferral) return error;
		const name = (error as { name?: unknown } | null)?.name;
		if (name === 'TimeoutError' || name === 'AbortError') {
			if (state && !head) state.stats.timeouts++;
			return new FetchTimeout(`${describe(error)} (${url})`);
		}
		return new Error(`${describe(error)} (${url})`);
	};
	let response: Response;
	try {
		response = await tick.slot(async () => {
			if (Date.now() >= tick.fetchUntil) throw new Deferral('fetch phase ended before this request had a slot');
			if (tick.sendFailed || tick.fetches >= MAX_LOG_FETCHES) throw new Deferral('fetch budget exhausted');
			if (state?.deferred) throw new Deferral(state.deferred);
			if (state && retryPending(state.log.logId, tick.now())) {
				throw new Deferral('rate limited: HTTP 429 Retry-After is still in effect');
			}
			tick.fetches++;
			startedAt = Date.now();
			if (state?.gate) state.gate.nextStart = startedAt + NIMBUS_INTERVAL_MS;
			// The last Hetu page used to get as little as five seconds despite idle time
			// before the next tick. Preserve explicit overrides and head timeouts.
			const timeout =
				state?.slowAligned && !head && tick.fetchTimeoutMs === FETCH_TIMEOUT_MS
					? Math.min(20_000, tick.readUntil - startedAt)
					: tick.fetchTimeoutMs;
			const reply = await tick.fetch(url, { headers: { 'user-agent': USER_AGENT }, signal: AbortSignal.timeout(timeout) });
			// A later page can be throttled before an earlier short page ends its window. Block even requests still
			// waiting for a slot, before this slot is handed on. Pages already fetched are consumed in order.
			if (state && (reply.status === 429 || reply.status >= 500)) {
				if (reply.status === 429) state.deferred = 'rate limited: HTTP 429 from ' + url;
				else {
					state.error = describe(new HttpError(reply.status, url));
					state.deferred ??= state.error;
				}
				state.retryAt = reduceWindow(state.log.logId, tick.now(), reply.headers.get('Retry-After'));
				if (reply.status === 429 && state.gate) {
					for (const sibling of tick.states) {
						if (sibling === state || sibling.gate !== state.gate) continue;
						sibling.deferred = 'rate limited: shared HTTP 429';
						sibling.retryAt = Math.max(sibling.retryAt, state.retryAt);
					}
				}
			}
			return reply;
		});
	} catch (error) {
		throw named(error);
	}
	if (!response.ok) {
		await response.body?.cancel();
		if (response.status === 429) {
			if (state) state.stats.rateLimited++;
			throw new Deferral(`rate limited: HTTP 429 from ${url}`);
		}
		throw new HttpError(response.status, url);
	}
	try {
		const value = await read(response);
		if (!head) state?.stats.latencies.push(Date.now() - startedAt);
		return value;
	} catch (error) {
		throw named(error);
	}
}

async function loadLogs(tick: Tick, now: number): Promise<TailedLog[]> {
	if (logListMemo && now - logListMemo.fetchedAt < LOG_LIST_TTL_MS) return logListMemo.logs;
	const logs = selectLogs(await get(tick, LOG_LIST_URL, (response) => response.json()), now);
	logListMemo = { fetchedAt: now, logs };
	return logs;
}

async function readHead(tick: Tick, state: LogState): Promise<number> {
	const { log } = state;
	if (log.kind === 'static') return checkpointTreeSize(await get(tick, `${log.url}checkpoint`, (response) => response.text(), state, true));
	const { tree_size: size } = await get(
		tick,
		`${log.url}ct/v1/get-sth`,
		(response) => response.json<{ tree_size?: unknown }>(),
		state,
		true,
	);
	if (typeof size !== 'number' || !Number.isSafeInteger(size) || size < 0)
		throw new Error(`get-sth: bad tree_size ${JSON.stringify(size)}`);
	return size;
}

/** Parses one entry; a precert's names go into the log's observations. Never throws. */
function observeEntry(tick: Tick, state: LogState, readLeaf: () => CtLeaf | null): void {
	tick.entries++;
	try {
		const leaf = readLeaf();
		if (!leaf) return;
		tick.precerts++;
		observeCert(parseTbsCertificate(leaf.tbs), state.observations, tick.skips, tick.certDetails, leaf.loggedAtMs, tick.lastIssued);
	} catch {
		tick.badEntries++;
	}
}

/** Starts every request at once; a rejection is still seen by whoever awaits it, but never goes unhandled. */
function together<T>(requests: Array<() => Promise<T>>): Array<Promise<T>> {
	const pending = requests.map((request) => request());
	for (const promise of pending) promise.catch(() => undefined);
	return pending;
}

function fetchesLeft(tick: Tick): number {
	return Math.max(1, MAX_LOG_FETCHES - tick.fetches);
}

async function getEntries(tick: Tick, state: LogState, start: number, end: number): Promise<unknown[]> {
	const url = `${state.log.url}ct/v1/get-entries?start=${start}&end=${end}`;
	const { entries } = await get(tick, url, (response) => response.json<{ entries?: unknown }>(), state);
	if (!Array.isArray(entries) || entries.length > end - start + 1) throw new Error(`get-entries ${start}-${end}: bad entries array`);
	return entries;
}

/**
 * Up to WINDOW get-entries pages from the cursor, requested together and read in order. The cursor moves past
 * whatever each page returned. A short page ends the window. Later pages start past a gap, but they still
 * carry evidence of pressure or a consistent page cap.
 *
 * A page that times out ends the window the same way: the pages before it stay observed (the cursor moves to the end
 * of the last good one), the pages after it start past a gap and are dropped, the timeout goes to last_error, and the
 * log steps down to STEPPED_DOWN_PAGE for the retry (see stepDown).
 */
async function readEntries(tick: Tick, state: LogState, visitEnd: number): Promise<void> {
	const logId = state.log.logId;
	const ranges = pageRanges(
		logId,
		state.next!,
		visitEnd,
		Math.min(state.gate ? 1 : state.slowAligned ? 2 : WINDOW, fetchesLeft(tick)),
		state.slowAligned,
	);
	const pages = together(
		ranges.map(
			([start, end]) =>
				() =>
					getEntries(tick, state, start, end),
		),
	);
	let largestServed = 0;
	for (const [i, [start, end]] of ranges.entries()) {
		let entries: unknown[];
		try {
			entries = await pages[i]!;
			observePage(tick, state, entries, start, end);
		} catch (error) {
			// A discarded page can still carry a longer Retry-After. Its entries cannot bridge the failed range.
			const later = await Promise.allSettled(pages.slice(i + 1));
			if (!(error instanceof FetchTimeout)) {
				recordDiscardedTimeout(tick, state, later);
				pageInterrupted(logId);
				throw error;
			}
			state.error = describe(error);
			state.timeoutsHandled++;
			// On a parallel recovery probe the first page already succeeded at this size.
			// Retry the gap alone before shrinking every subsequent request again.
			if (i === 0 || windowSizeOf(logId) === WINDOW) stepDown(logId);
			state.retryAt = reduceWindow(logId, tick.now());
			return;
		}
		pageServed(logId);
		if (entries.length < end - start + 1) {
			state.stats.shortPages++;
			const later = await Promise.allSettled(pages.slice(i + 1));
			recordDiscardedTimeout(tick, state, later);
			const offBoundary = start % STEPPED_DOWN_PAGE === 0 && start % RFC6962_PAGE !== 0;
			if (entries.length === STEPPED_DOWN_PAGE && offBoundary && end - start + 1 === RFC6962_PAGE) {
				// An off-boundary window can corroborate a false 32-entry cap on every lane.
				stepDown(logId);
			} else if (entries.length < STEPPED_DOWN_PAGE && (start + entries.length) % STEPPED_DOWN_PAGE === 0) stepDown(logId);
			else if (corroboratesCap(entries.length, later, ranges.slice(i + 1), largestServed)) learnCap(logId, entries.length);
			return;
		}
		largestServed = Math.max(largestServed, entries.length);
	}
}

/** One page's entries into the log's observations; the cursor moves past them. */
function observePage(tick: Tick, state: LogState, entries: unknown[], start: number, end: number): void {
	// Fewer entries than asked is normal (RFC 6962 section 4.6); none at all means the replica that answered
	// does not hold the range yet, although the tree head covers it.
	if (entries.length === 0) throw new Deferral(`get-entries ${start}-${end}: no entries served yet`);
	for (const entry of entries) {
		observeEntry(tick, state, () => {
			const leafInput = (entry as { leaf_input?: unknown } | null)?.leaf_input;
			if (typeof leafInput !== 'string') throw new TypeError('entry has no leaf_input');
			return precertTbsFromLeafInput(leafInput);
		});
	}
	state.next = start + entries.length;
}

/** Count pressure once per failed window. Only the prefix was consumed, so retry the gap alone at
 * the working page size. reduceWindow retains any longer Retry-After already observed by get(). */
function recordDiscardedTimeout(tick: Tick, state: LogState, later: PromiseSettledResult<unknown[]>[]): void {
	for (const page of later) {
		if (page.status !== 'rejected' || !(page.reason instanceof FetchTimeout)) continue;
		state.error = describe(page.reason);
		state.timeoutsHandled++;
		state.retryAt = reduceWindow(state.log.logId, tick.now());
		return;
	}
}

async function getTile(tick: Tick, state: LogState, tile: number): Promise<Array<CtLeaf | null>> {
	let body: ArrayBuffer;
	try {
		body = await get(tick, `${state.log.url}tile/data/${tilePath(tile)}`, (response) => response.arrayBuffer(), state);
	} catch (error) {
		// The checkpoint covers this tile, so a 404 is a CDN replaying one it cached before the tile was published.
		if (error instanceof HttpError && error.status === 404) throw new Deferral(`data tile ${tile}: HTTP 404, not served yet`);
		throw error;
	}
	const entries = parseDataTile(new Uint8Array(body));
	if (entries.length !== TILE_WIDTH) throw new Error(`data tile ${tile}: ${entries.length} entries, expected ${TILE_WIDTH}`);
	return entries;
}

/**
 * Up to WINDOW full data tiles from the one holding the cursor, requested together and read in order; entries
 * before the cursor (a new log's start) are skipped. `end` is tile-aligned.
 */
async function readTiles(tick: Tick, state: LogState, end: number): Promise<void> {
	const first = Math.floor(state.next! / TILE_WIDTH);
	const count = Math.min(windowSizeOf(state.log.logId), end / TILE_WIDTH - first, fetchesLeft(tick));
	const tiles = Array.from({ length: count }, (_, i) => first + i);
	const bodies = together(tiles.map((tile) => () => getTile(tick, state, tile)));
	for (const [i, tile] of tiles.entries()) {
		let entries: Array<CtLeaf | null>;
		try {
			entries = await bodies[i]!;
		} catch (error) {
			// A later tile may still carry Retry-After. Settle before committing the cursor at the gap.
			await Promise.allSettled(bodies.slice(i + 1));
			throw error;
		}
		for (let k = state.next! - tile * TILE_WIDTH; k < TILE_WIDTH; k++) observeEntry(tick, state, () => entries[k] ?? null);
		state.next = (tile + 1) * TILE_WIDTH;
	}
}

/**
 * The dedup memory one flush works against: reads see the rows already sent this tick, writes stay here until this
 * flush's own sends resolve. So a log never drops a row on the strength of another log's send that is still in flight
 * and may yet fail (two logs in flight may both send a row; the merge makes that harmless).
 */
class StagedRows extends Map<string, RunRow> {
	constructor(private readonly sent: ReadonlyMap<string, RunRow>) {
		super();
	}
	override get(key: string): RunRow | undefined {
		return super.get(key) ?? this.sent.get(key);
	}
}

/** Sends the batches together; a failure is recorded on the log and stops the tick. */
async function sendAll(tick: Tick, state: LogState, batches: readonly ObservationBatch[]): Promise<void> {
	try {
		await Promise.all(
			batches.map((batch) =>
				tick.slot(async () => {
					const body = await encodeMessageBody(batch, tick.compressEntries);
					tick.sends++;
					return tick.queue.send(body, { contentType: 'json' });
				}),
			),
		);
	} catch (error) {
		state.error = `queue send: ${describe(error)}`;
		tick.sendFailed = true;
		throw new SendFailed(state.error);
	}
}

/**
 * Sends a log's held rows, minus those another log's resolved sends already covered this tick, and moves its
 * sentThrough to the entry they cover. A failure is recorded on the log and stops the tick.
 */
async function flush(tick: Tick, state: LogState): Promise<void> {
	if (tick.sendFailed || state.next === state.sentThrough) return;
	if (tick.emitted.size > MAX_EMITTED) tick.emitted.clear();
	const through = state.next!;
	const staged = new StagedRows(tick.emitted);
	const rows = newRows(state.observations, staged);
	const batches = toBatches(state.log.logId, state.sentThrough!, through, rows);
	state.observations = newObservationSet();
	await sendAll(tick, state, batches);
	for (const [key, row] of staged) tick.emitted.set(key, row);
	tick.names += rows.names.length;
	tick.siblings += rows.siblings.length;
	tick.batches += batches.length;
	state.sentThrough = through;
}

/**
 * Reads a log's head on its first visit of the tick. Returns false for a log seen for the first time: it starts at
 * its current tree size (forward-only) and has nothing to read yet.
 */
async function readHeadOnce(tick: Tick, state: LogState): Promise<boolean> {
	if (state.treeSize !== null) return true;
	state.treeSize = await readHead(tick, state);
	if (state.next !== null) {
		state.startBehind = Math.max(0, state.treeSize - state.next);
		if (state.log.kind === 'rfc6962' && state.startBehind > 0) reconsiderCap(state.log.logId);
		return true;
	}
	state.next = state.sentThrough = state.treeSize;
	return false;
}

/** The entry a log can be read up to: a static-ct log in full tiles only, its partial tail waiting until the tile fills. */
function readableEnd(state: LogState): number {
	return state.log.kind === 'static' ? Math.floor(state.treeSize! / TILE_WIDTH) * TILE_WIDTH : state.treeSize!;
}

/** Entries a visit may read: MAX_ENTRIES_PER_VISIT, or for an RFC 6962 log far behind a share of its backlog, up to the ceiling. */
function visitCap(state: LogState, end: number): number {
	return state.log.kind === 'static' ? MAX_ENTRIES_PER_VISIT : entriesPerVisit(end - state.next!);
}

/** The per-visit entry cap of an RFC 6962 log `behind` entries from its head. */
export function entriesPerVisit(behind: number): number {
	return Math.min(MAX_ENTRIES_PER_VISIT_BEHIND, Math.max(MAX_ENTRIES_PER_VISIT, Math.floor(behind / BACKLOG_VISITS)));
}

/** One visit to a log. Returns true when entries remain and the log should be visited again this tick. */
async function visit(tick: Tick, state: LogState): Promise<boolean> {
	if (!(await readHeadOnce(tick, state))) return false;
	const end = readableEnd(state);
	const visitEnd = Math.min(end, state.next! + visitCap(state, end));
	while (state.next! < visitEnd) {
		if (!canFetch(tick)) return false;
		await (state.log.kind === 'static' ? readTiles(tick, state, end) : readEntries(tick, state, visitEnd));
		if (held(state) >= tick.flushRows) await flush(tick, state);
		if (state.deferred || state.timeoutsHandled >= MAX_TIMEOUTS_PER_TICK) return false;
	}
	return state.next! < end;
}

/** Why a visit ended early. Progress up to the last complete page or tile stands; the cursor still advances to it. */
function recordVisitFailure(state: LogState, error: unknown): void {
	if (error instanceof Deferral) state.deferred ??= error.message;
	else if (!(error instanceof SendFailed)) state.error = describe(error); // a failed send is already on the log
}

async function fetchPhase(tick: Tick, order: LogState[]): Promise<void> {
	const queue = [...order];
	const lane = async () => {
		while (canFetch(tick)) {
			const state = queue.shift();
			if (!state) return;
			try {
				if (await visit(tick, state)) queue.push(state);
			} catch (error) {
				recordVisitFailure(state, error);
			}
		}
	};
	await Promise.all(Array.from({ length: LANES }, lane));
	for (const state of order) {
		if (!state.error && !state.deferred && state.stats.latencies.length >= WINDOW) {
			recoverWindow(state.log.logId, tick.now());
		}
	}
}

/** Sends what each log still holds, log by log in the tick's order; the first failure stops it. */
async function sendPhase(tick: Tick, order: LogState[]): Promise<void> {
	for (const state of order) {
		if (state.treeSize === null) continue; // head never read: nothing to send
		try {
			await flush(tick, state);
		} catch {
			return;
		}
	}
}

function summarize(tick: Tick, killed: boolean, cursorsWritten: number): TickSummary {
	const errors: Record<string, string> = {};
	const deferred: Record<string, string> = {};
	const lagging: Record<string, LagReport> = {};
	for (const state of tick.states) {
		const behind = state.startBehind;
		if (behind >= LAG_REPORT_THRESHOLD) {
			const { latencies } = state.stats;
			lagging[state.log.logId] = {
				behind,
				entriesRead: state.next! - state.cursorAt!,
				entriesSent: state.sentThrough! - state.cursorAt!,
				pages: latencies.length,
				medianMs: median(latencies),
				maxMs: latencies.length > 0 ? Math.max(...latencies) : null,
				timeouts: state.stats.timeouts,
				shortPages: state.stats.shortPages,
				rateLimited: state.stats.rateLimited,
				pageSize: pageSizeOf(state.log.logId),
			};
		}
		if (state.error) errors[state.log.logId] = state.error;
		if (state.deferred) deferred[state.log.logId] = state.deferred;
	}
	return {
		killed,
		logs: tick.states.length,
		cursorsWritten,
		entries: tick.entries,
		precerts: tick.precerts,
		badEntries: tick.badEntries,
		badNames: tick.skips.badNames,
		noApex: tick.skips.noApex,
		names: tick.names,
		siblings: tick.siblings,
		batches: tick.batches,
		subrequests: tick.fetches + tick.sends,
		d1Rows: tick.d1Rows,
		errors,
		deferred,
		lagging,
	};
}

function newTick(env: EntryProducerEnv, options: Omit<TailerOptions, 'scheduledTime' | 'logIds'>): Tick {
	const start = Date.now();
	const fetchUntil = start + (options.fetchPhaseMs ?? FETCH_PHASE_MS);
	return {
		fetch: options.fetch ?? globalThis.fetch.bind(globalThis),
		now: () => options.now ?? Date.now(),
		queue: env.ENTRIES,
		compressEntries: env.QUEUE_COMPRESSION === 'on',
		slot: limiter(HEADER_SLOTS),
		fetchUntil,
		readUntil: options.readBudgetMs === undefined ? fetchUntil + FETCH_TIMEOUT_MS : start + options.readBudgetMs,
		fetchTimeoutMs: options.fetchTimeoutMs ?? FETCH_TIMEOUT_MS,
		flushRows: options.flushRows ?? FLUSH_ROWS,
		certDetails: env.CERT_DETAILS === 'on',
		lastIssued: env.LAST_ISSUED === 'on',
		states: [],
		emitted: new Map(),
		sendFailed: false,
		fetches: 0,
		sends: 0,
		d1Rows: 0,
		entries: 0,
		precerts: 0,
		badEntries: 0,
		names: 0,
		siblings: 0,
		batches: 0,
		skips: { badNames: 0, noApex: 0 },
	};
}

async function isKilled(tick: Tick, db: D1Database): Promise<boolean> {
	const killed = await db.prepare(SELECT_KILLED).all();
	tick.d1Rows += rowsTouched(killed.meta);
	return killed.results.length > 0;
}

async function addToLedger(db: D1Database, now: number, subrequests: number, d1Rows: number): Promise<void> {
	await db.prepare(ADD_TO_LEDGER).bind(new Date(now).toISOString().slice(0, 10), subrequests, d1Rows).run();
}

export async function runTailer(env: EntryProducerEnv & Pick<Env, 'CURSORS'>, options: TailerOptions): Promise<TickSummary> {
	const now = options.now ?? Date.now();
	const tick = newTick(env, options);
	const db = env.CURSORS;

	if (await isKilled(tick, db)) return summarize(tick, true, 0);

	const logs = (await loadLogs(tick, now)).filter((log) => !options.logIds || options.logIds.has(log.logId));
	const { cursorAt, rows } = await readCursors(db, logs, now);
	tick.d1Rows += rows;
	const offset = logs.length > 0 ? Math.floor(options.scheduledTime / 60_000) % logs.length : 0;
	const gates = new Map<string, ProviderGate>();
	tick.states = [...logs.slice(offset), ...logs.slice(0, offset)].map((log) => {
		const at = cursorAt.get(log.logId) ?? null;
		const group = quotaGroup(log);
		if (group && !gates.has(group)) gates.set(group, { slot: limiter(1), nextStart: 0 });
		return {
			log,
			gate: group ? gates.get(group) : undefined,
			// Hetu clips unaligned requests at 32, but can serve full aligned pages in 5–10s.
			slowAligned: log.kind === 'rfc6962' && /\/hetu2027\/$/.test(log.url),
			cursorAt: at,
			next: at,
			sentThrough: at,
			treeSize: null,
			observations: newObservationSet(),
			error: null,
			deferred: null,
			retryAt: 0,
			stats: { latencies: [], timeouts: 0, shortPages: 0, rateLimited: 0 },
			timeoutsHandled: 0,
			startBehind: 0,
		};
	});

	await fetchPhase(tick, tick.states);
	await sendPhase(tick, tick.states);

	const committed = await commitCursors(db, tick.states, now);
	tick.d1Rows += committed.rows;
	const summary = summarize(tick, false, committed.written);
	await addToLedger(db, now, summary.subrequests, summary.d1Rows);
	return summary;
}

export interface PlanInputs {
	groups?: Map<string, string>;
	killed: boolean;
	/** The tailed logs' ids, from the memoized log list. */
	logIds: string[];
	/** logId -> entries its head was ahead of its cursor at its last write (never negative); absent for a new log. */
	behind: Map<string, number>;
}

/**
 * What the fan-out (fanout.ts) plans a tick from: the kill switch, the tailed logs and how far each is behind. Its
 * log-list fetch and D1 reads go to the ops ledger like a tick's.
 */
export async function loadPlanInputs(
	env: EntryProducerEnv & Pick<Env, 'CURSORS'>,
	options: { now?: number; fetch?: typeof fetch } = {},
): Promise<PlanInputs> {
	const now = options.now ?? Date.now();
	const tick = newTick(env, options);
	const db = env.CURSORS;
	if (await isKilled(tick, db)) return { killed: true, logIds: [], behind: new Map() };

	const logs = await loadLogs(tick, now);
	const logIds = logs.map((log) => log.logId);
	const groups = new Map<string, string>();
	for (const log of logs) {
		const group = quotaGroup(log);
		if (group) groups.set(log.logId, group);
	}
	const tailed = new Set(logIds);
	const rows = await db.prepare(SELECT_BACKLOG).all<{ log_id: string; behind: number | null }>();
	tick.d1Rows += rowsTouched(rows.meta);
	const behind = new Map(rows.results.filter((row) => tailed.has(row.log_id)).map((row) => [row.log_id, Math.max(0, row.behind ?? 0)]));
	// Keep retired cursors for history, but measure coverage against this tick's selected logs only.
	const complete = behind.size > 0 && behind.size === tailed.size && !rows.results.some((r) => tailed.has(r.log_id) && r.behind == null);
	const lag = {
		asOf: new Date(now).toISOString(),
		entriesBehind: complete ? [...behind.values()].reduce((sum, n) => sum + n, 0) : null,
		maxEntriesBehind: complete ? Math.max(...behind.values()) : null,
	};
	try {
		const write = await db
			.prepare(
				"INSERT INTO meta(k,v) VALUES ('active_lag', ?1) ON CONFLICT(k) DO UPDATE SET v=excluded.v " +
					"WHERE CASE WHEN json_valid(meta.v) THEN COALESCE(json_extract(meta.v, '$.asOf'), '') ELSE '' END " +
					"<= json_extract(excluded.v, '$.asOf')",
			)
			.bind(JSON.stringify(lag))
			.run();
		tick.d1Rows += rowsTouched(write.meta);
	} catch {
		// A stale snapshot fails closed at the reader. Keep ingestion running.
		console.warn('CT active lag snapshot write failed');
	}
	await addToLedger(db, now, tick.fetches, tick.d1Rows);
	return { killed: false, logIds, behind, groups };
}

export { describe as describeError };
