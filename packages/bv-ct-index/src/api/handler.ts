// SPDX-License-Identifier: BUSL-1.1
/**
 * The query API: the three routes bv-mcp's BV_CERTSTREAM binding calls, answered from an IndexReader.
 *
 * Response shapes follow what bv-mcp parses (SQ-338):
 *   /enumerate  src/tools/discover-subdomains.ts:645  { domain, subdomains[], certificateCount, timedOut, cached }
 *   /sans       src/tools/discover-subdomains.ts:656  { domain, names[], certificateCount, timedOut, truncated, cached }
 *               src/tenants/discovery/san-correlator.ts:151 (the same fields, minus `truncated`)
 *   /cert-meta  src/tools/scan/post-processing.ts:203-233  an object with a non-empty string `issuer`, no truthy `error`
 * Every other field here is additive. Errors are `{ error: string }`, which bv-mcp reads as a failed source.
 *
 * /correlate supplies the signals read by src/tools/correlate-certificates.ts.
 *
 * Fault rule: bv-mcp treats ANY non-null certstream answer as final, so a fault must never look like an
 * empty answer. A reader fault, a blown hard budget and a never-populated index all answer 503. Only
 * input validation answers 400. A windowed 200 can be empty and resumable.
 */

import { apexOf, nameKey } from '../codec';
import { InvalidRequestError } from '../invalid-request';
import type { CertDetails, IndexReader, NameObservation, ScanPage, SiblingObservation } from '../types';
import { authenticate, type ApiKeys } from './auth';
import { correlateRows, parseCandidates, parseWindow, readCorrelationInputs } from './correlate';

/** Page size, matching the 500-name display cap bv-mcp already applies. */
export const PAGE_LIMIT = 500;
/** Internal deadline. bv-mcp gives each route 8000 ms (/cert-meta 5000 ms) and shares one 24 s budget across sources. */
export const API_BUDGET_MS = 1500;
const COVERAGE_SOURCE = 'bv-ct-index';

export interface ApiDeps {
	reader: IndexReader;
	/** Test seam; production uses API_BUDGET_MS. */
	budgetMs?: number;
	/** The catalog D1 (holds `ops_ledger`); the read-only /ops/ledger route answers 503 without it. */
	ledgerDb?: D1Database;
}

class BudgetExceededError extends Error {}
class IndexNotReadyError extends Error {}

/** Request-local progress only. Never log the domain, cursor, object keys or the storage error text. */
interface Enumeration {
	started: number;
	windowed: boolean;
	pages: number;
	metaMs: number | null;
	scanMs: number | null;
	stoppedEarly: boolean;
	controller: AbortController;
}

type ReaderMeta = Awaited<ReturnType<IndexReader['meta']>>;

/**
 * The additive `coverage` object (contract v2). `historyWindow: 'forward-from'` says the index only holds
 * certificates logged since `indexStartedAt`, which no existing bv-mcp historyWindow value expresses.
 */
function coverageOf(meta: ReaderMeta, truncated: boolean) {
	return {
		source: COVERAGE_SOURCE,
		indexStartedAt: meta.indexStartedAt,
		freshThrough: meta.freshThrough,
		// Entries the logs hold that the tailer has not read yet, summed over every log, as of each log's last cursor
		// write. freshThrough alone hides this: it moves with every write however far behind the tailer is. A caller
		// that needs recent issuance treats a large value as "the index may be missing recent names".
		entriesBehind: meta.entriesBehind,
		...(meta.activeLag === undefined ? {} : { activeLag: meta.activeLag }),
		historyWindow: 'forward-from' as const,
		truncated,
	};
}

/** The reader's meta, or a throw when nothing was ever indexed: a never-populated index has measured nothing. */
function populated(meta: ReaderMeta): ReaderMeta {
	if (meta.indexStartedAt === null) throw new IndexNotReadyError('nothing indexed yet');
	return meta;
}

function isoOf(epochSeconds: number): string | null {
	const date = new Date(epochSeconds * 1000);
	return Number.isNaN(date.getTime()) ? null : date.toISOString();
}

/**
 * A name's latest issue date (the latest notBefore seen for it), as a status. A row with none recorded (written before
 * the LAST_ISSUED switch was on, written while it was off, or holding a value the indexer refused) is 'not-assessed'
 * with a reason that claims only that: it is never reported as the first date, which would read as "issued once", and
 * never left out, which a caller could read the same way.
 *
 * An observed value is a LOWER BOUND, and says so in `coverage`: it is the latest of the certificates seen while
 * recording was on. A row that merged with one written before that may have had a later certificate the index never
 * recorded the date of. Per-row completeness is not knowable from the row, so the qualifier is the same on every row.
 */
export type LastIssuedReport =
	| { status: 'observed'; at: string | null; coverage: 'since-recording-began' }
	| { status: 'not-assessed'; at: null; reason: 'last-issued-not-recorded' };

function lastIssuedOf(row: NameObservation): LastIssuedReport {
	if (row.lastIssued === undefined) return { status: 'not-assessed', at: null, reason: 'last-issued-not-recorded' };
	return { status: 'observed', at: isoOf(row.lastIssued), coverage: 'since-recording-began' };
}

const LABEL = /^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?$/;

/** A lowercase hostname with no wildcard, no trailing dot, labels of at most 63 characters; null when it is not one. */
export function parseDomain(raw: string | null): string | null {
	if (raw === null) return null;
	const domain = raw.trim().toLowerCase().replace(/\.$/, '');
	if (domain.length === 0 || domain.length > 253) return null;
	if (!domain.split('.').every((label) => label.length <= 63 && LABEL.test(label))) return null;
	try {
		nameKey(domain); // the codec's own storability check, so a name that parses here always has a key
	} catch {
		return null;
	}
	return domain;
}

/** Raw index pages one windowed request may read before it hands back a cursor (each page is up to PAGE_LIMIT rows). */
export const WINDOW_MAX_RAW_PAGES = 8;
/** A windowed request stops reading once this much of its budget is spent, so it answers with a cursor rather than a 503. */
const WINDOW_READ_SHARE = 0.6;

/** A parsed since/until pair, as epoch seconds. `since` is inclusive and `until` exclusive. */
export interface IssuanceWindow {
	since: number | null;
	until: number | null;
}

const DATE_ONLY = /^\d{4}-\d{2}-\d{2}$/;
const DAY_SECONDS = 86_400;

function parseInstant(name: string, raw: string, endOfDay: boolean): number {
	const value = raw.trim();
	const ms = DATE_ONLY.test(value)
		? Date.parse(`${value}T00:00:00.000Z`)
		: /^\d{4}-\d{2}-\d{2}T/.test(value)
			? Date.parse(value)
			: Number.NaN;
	if (Number.isNaN(ms)) throw new InvalidRequestError(`${name} must be an ISO date (2026-11-01) or timestamp (2026-11-01T00:00:00Z)`);
	// A bare date names a whole UTC day, so as an upper bound it runs to the end of that day.
	return Math.floor(ms / 1000) + (endOfDay && DATE_ONLY.test(value) ? DAY_SECONDS : 0);
}

/** `since` and `until` from the query, validated before any read. Both absent means no window. */
export function parseIssuanceWindow(params: URLSearchParams): IssuanceWindow | null {
	const rawSince = params.get('since');
	const rawUntil = params.get('until');
	if (rawSince === null && rawUntil === null) return null;
	const since = rawSince === null ? null : parseInstant('since', rawSince, false);
	const until = rawUntil === null ? null : parseInstant('until', rawUntil, true);
	if (since !== null && until !== null && since >= until) throw new InvalidRequestError('since must be earlier than until');
	return { since, until };
}

const inWindow = (instant: number | undefined, window: IssuanceWindow): boolean =>
	instant !== undefined && (window.since === null || instant >= window.since) && (window.until === null || instant < window.until);

/**
 * Which of a row's two issuance times fall in the window. `firstSeen` is the EARLIEST notBefore the index holds for the
 * name; `latestCertificate` is the notBefore of the certificate the row's issuer and notAfter come from, which differs
 * after a renewal. `lastIssued` is the latest issue date seen while recording was on; it counts only when it is in the
 * window and is not the same instant as either of the other two. A row without it can never match on it.
 */
type MatchedOn = 'firstSeen' | 'latestCertificate' | 'lastIssued';

function issuedIn(row: NameObservation, window: IssuanceWindow): MatchedOn[] {
	const matched: MatchedOn[] = [];
	if (inWindow(row.firstSeen, window)) matched.push('firstSeen');
	if (row.details && row.details.notBefore !== row.firstSeen && inWindow(row.details.notBefore, window)) matched.push('latestCertificate');
	if (row.lastIssued !== undefined && row.lastIssued !== row.firstSeen && row.lastIssued !== row.details?.notBefore && inWindow(row.lastIssued, window)) {
		matched.push('lastIssued');
	}
	return matched;
}

/** Fixed statement on every windowed answer: a name with no recorded latest issue date cannot match on a re-issue. */
const REISSUE_CAVEAT =
	'A name with no recorded latest issue date can match this window on its first date or its certificate detail date, but not on any other re-issue. An empty or partial result therefore says nothing about re-issues of names with no recorded latest issue date.';

type WindowCoverage = 'covered' | 'partly-covered' | 'not-covered';

/**
 * Whether the index can answer for the window. It is forward-only: it holds certificates logged since
 * `indexStartedAt` and not yet expired, so a window before that start, or past `freshThrough`, is not covered and an
 * empty answer there means "not looked at", never "none issued". An unknown edge is treated as open, not as a gap.
 */
function windowCoverage(window: IssuanceWindow, meta: ReaderMeta): { status: WindowCoverage; note: string } {
	const from = meta.indexStartedAt === null ? null : Date.parse(meta.indexStartedAt) / 1000;
	const through = meta.freshThrough === null ? null : Date.parse(meta.freshThrough) / 1000;
	const startsAfter = window.until !== null && from !== null && window.until <= from;
	const endsBefore = window.since !== null && through !== null && window.since >= through;
	const reachesBefore = window.since === null || (from !== null && window.since < from);
	const reachesAfter = window.until === null || (through !== null && window.until > through);
	const status: WindowCoverage = startsAfter || endsBefore ? 'not-covered' : reachesBefore || reachesAfter ? 'partly-covered' : 'covered';
	const forwardOnly = `The index is forward-only: it holds certificates logged since ${meta.indexStartedAt} and not yet expired, with no backfill before that.`;
	const note =
		status === 'not-covered'
			? `${forwardOnly} This window lies outside what the index has read, so an empty result is NOT covered, not evidence that no certificate was issued.`
			: status === 'partly-covered'
				? `${forwardOnly} Part of this window lies outside what the index has read, so a missing certificate there is not covered.`
				: `${forwardOnly} This window lies inside it. A certificate already expired, or not yet read by the tailer (see coverage.entriesBehind), is not listed.`;
	return { status, note };
}

/**
 * The windowed read: pages through the domain's range, keeping rows issued in the window. Up to WINDOW_MAX_RAW_PAGES
 * raw pages (or the time share) per request; when the range holds more, `cursor` continues it and `truncated` says so,
 * so a window is never silently cut short. A page can come back empty with a cursor while later pages still match.
 */
async function windowedScan(
	reader: IndexReader,
	domain: string,
	cursor: string | null,
	window: IssuanceWindow,
	budgetMs: number,
	state: Enumeration,
) {
	const readUntil = state.started + Math.floor(budgetMs * WINDOW_READ_SHARE);
	const rows: Array<{ row: NameObservation; matchedOn: MatchedOn[] }> = [];
	let next = cursor;
	let more = false;
	for (let page = 0; page < WINDOW_MAX_RAW_PAGES; page++) {
		const remaining = readUntil - Date.now();
		if (page > 0 && remaining <= 0) {
			state.stoppedEarly = true;
			break;
		}
		// A completed raw page proves both progress and a safe continuation, even without matches.
		// The first page still has to succeed within the hard API budget.
		const pending = reader.scan(domain, { limit: PAGE_LIMIT - rows.length, cursor: next, signal: state.controller.signal });
		let read: ScanPage;
		try {
			read = page === 0 ? await pending : await withBudget(pending, remaining);
		} catch (error) {
			if (page === 0 || !(error instanceof BudgetExceededError)) throw error;
			state.controller.abort();
			state.stoppedEarly = true;
			break;
		}
		if (read.truncated && (!read.cursor || read.cursor === next)) throw new Error('Missing or repeated CT continuation');
		state.pages++;
		for (const row of read.names) {
			const matchedOn = issuedIn(row, window);
			if (matchedOn.length > 0) rows.push({ row, matchedOn });
		}
		next = read.cursor;
		more = read.truncated;
		if (!more || rows.length >= PAGE_LIMIT) break;
	}
	return { rows, cursor: more ? next : null, truncated: more };
}

async function enumerate(
	reader: IndexReader,
	domain: string,
	cursor: string | null,
	window: IssuanceWindow | null,
	budgetMs: number,
	state: Enumeration,
) {
	const scan =
		window === null
			? reader.scan(domain, { limit: PAGE_LIMIT, cursor, signal: state.controller.signal }).then((read) => {
					state.pages++;
					return { rows: read.names.map((row) => ({ row, matchedOn: undefined })), cursor: read.cursor, truncated: read.truncated };
				})
			: windowedScan(reader, domain, cursor, window, budgetMs, state);
	const [page, meta] = await Promise.all([
		scan.then((page) => {
			state.scanMs = Date.now() - state.started;
			return page;
		}),
		reader.meta().then((meta) => {
			state.metaMs = Date.now() - state.started;
			return meta;
		}),
	]);
	populated(meta);
	// The index folds `*.x` into x with wildcard: true. bv-mcp counts wildcards from the `*.` prefix, so each
	// wildcard row also lists `*.x`; x itself stays listed because a cert may carry both.
	const subdomains = page.rows.flatMap(({ row }) => (row.wildcard ? [row.name, `*.${row.name}`] : [row.name]));
	return {
		domain,
		subdomains,
		// Distinct names read, not certificates: the index keeps one row per name.
		certificateCount: page.rows.length,
		timedOut: false,
		cached: false,
		truncated: page.truncated,
		cursor: page.cursor,
		entries: page.rows.map(({ row, matchedOn }) => ({
			name: row.name,
			firstSeen: isoOf(row.firstSeen),
			notAfter: isoOf(row.notAfter),
			issuer: row.issuer,
			wildcard: row.wildcard,
			lastIssued: lastIssuedOf(row),
			// Present only on a windowed read: which issuance time put the name in the window.
			...(matchedOn ? { notBefore: row.details ? isoOf(row.details.notBefore) : null, matchedOn } : {}),
		})),
		...(window === null
			? {}
			: {
					window: {
						since: window.since === null ? null : isoOf(window.since),
						until: window.until === null ? null : isoOf(window.until),
						...windowCoverage(window, meta),
						reissueCaveat: REISSUE_CAVEAT,
					},
				}),
		coverage: coverageOf(meta, page.truncated),
	};
}

async function sans(reader: IndexReader, domain: string, signal: AbortSignal) {
	// A public suffix such as govt.nz has no registrable apex, so no certificate has siblings of it.
	const apex = apexOf(domain);
	const [page, meta] = await Promise.all([
		apex === null
			? Promise.resolve({ siblings: [] as SiblingObservation[], truncated: false })
			: reader.siblings(apex, { limit: PAGE_LIMIT, signal }),
		reader.meta(),
	]);
	populated(meta);
	return {
		domain,
		apex,
		names: page.siblings.map((row) => row.sibling),
		certificateCount: page.siblings.length,
		timedOut: false,
		cached: false,
		truncated: page.truncated,
		coverage: coverageOf(meta, page.truncated),
	};
}

/**
 * The /cert-meta detail fields. They belong to the same certificate as notAfter and issuer, and are all null when
 * the row predates them (or CERT_DETAILS was off when it was written), so a caller keeps its other source for those.
 */
function detailsOf(details: CertDetails | undefined) {
	if (!details) return { notBefore: null, serial: null, keyType: null, keyBits: null, sigAlg: null, sanCount: null };
	const { serial, keyType, keyBits, sigAlg, sanCount } = details;
	return { notBefore: isoOf(details.notBefore), serial, keyType, keyBits, sigAlg: sigAlg || null, sanCount };
}

async function certMeta(reader: IndexReader, domain: string, signal: AbortSignal) {
	const [page, meta] = await Promise.all([reader.scan(domain, { limit: 1, signal }), reader.meta()]);
	populated(meta);
	// The domain's own key sorts first in its range, so the first row is the exact name when it exists. It is
	// already merged across runs: the issuer is the one from the row with the largest notAfter.
	const exact = page.names.find((row) => row.name === domain);
	if (!exact)
		return {
			domain,
			issuer: null,
			firstSeen: null,
			lastIssued: null,
			notAfter: null,
			wildcard: false,
			...detailsOf(undefined),
			coverage: coverageOf(meta, false),
		};
	return {
		domain,
		issuer: exact.issuer || null,
		firstSeen: isoOf(exact.firstSeen),
		lastIssued: lastIssuedOf(exact),
		notAfter: isoOf(exact.notAfter),
		wildcard: exact.wildcard,
		...detailsOf(exact.details),
		coverage: coverageOf(meta, false),
	};
}

/**
 * /correlate?domain=&against=&window=. The candidates and the window are validated before any read, so a bad
 * request costs nothing and answers 400.
 */
async function correlate(reader: IndexReader, domain: string, params: URLSearchParams, signal: AbortSignal) {
	const candidates = parseCandidates(params.get('against'), domain, parseDomain);
	const windowSeconds = parseWindow(params.get('window'));
	const [inputs, meta] = await Promise.all([readCorrelationInputs(reader, domain, candidates, signal), reader.meta()]);
	populated(meta);
	const report = correlateRows(domain, inputs.subject, inputs.siblings, inputs.candidates, windowSeconds, inputs.siblingsTruncated);
	const truncated = inputs.siblingsTruncated || report.subject.truncated || report.candidates.some((candidate) => candidate.truncated);
	return {
		domain,
		window: windowSeconds,
		subject: report.subject,
		candidates: report.candidates,
		timedOut: false,
		cached: false,
		truncated,
		coverage: coverageOf(meta, truncated),
	};
}

function withBudget<T>(work: Promise<T>, ms: number): Promise<T> {
	let timer: ReturnType<typeof setTimeout>;
	const deadline = new Promise<never>((_, reject) => {
		timer = setTimeout(() => reject(new BudgetExceededError(`over ${ms} ms`)), ms);
	});
	work.catch(() => undefined); // the loser of the race must not surface as an unhandled rejection
	return Promise.race([work, deadline]).finally(() => clearTimeout(timer));
}

function failure(status: number, error: string): Response {
	return Response.json({ error }, { status });
}

function progressOf(reader: IndexReader, started: number, state?: Enumeration) {
	const timing = { elapsedMs: Date.now() - started, storage: reader.stats };
	if (!state) return timing;
	const { windowed, pages, metaMs, scanMs } = state;
	return { windowed, pages, metaMs, scanMs, ...timing };
}

function faultResponse(route: string, error: unknown, progress?: ReturnType<typeof progressOf>): Response {
	if (error instanceof InvalidRequestError) return failure(400, `invalid_request: ${error.message}`);
	const reason =
		error instanceof BudgetExceededError
			? 'ct_index_timeout'
			: error instanceof IndexNotReadyError
				? 'index_not_ready'
				: 'ct_index_unavailable';
	console.error(JSON.stringify({ event: 'ct_index_api_fault', route, reason, ...progress }));
	return failure(503, reason);
}

/** Days /ops/ledger returns when `days` is absent or not a number, and its inclusive bounds. */
export const LEDGER_DEFAULT_DAYS = 2;
export const LEDGER_MAX_DAYS = 14;

interface LedgerRow {
	day: string;
	r2_class_a: number | null;
	r2_class_b: number | null;
	d1_rows: number | null;
	killed: number | null;
}

/** The newest ledger days, read-only. NULL counts (an operator-inserted row) are reported as 0. */
async function opsLedger(db: D1Database, rawDays: string | null) {
	const parsed = Number.parseInt(rawDays ?? '', 10);
	const days = Number.isNaN(parsed) ? LEDGER_DEFAULT_DAYS : Math.min(LEDGER_MAX_DAYS, Math.max(1, parsed));
	const { results } = await db
		.prepare('SELECT day, r2_class_a, r2_class_b, d1_rows, killed FROM ops_ledger ORDER BY day DESC LIMIT ?')
		.bind(days)
		.all<LedgerRow>();
	return {
		days: results.map((row) => ({
			day: row.day,
			r2ClassA: Number(row.r2_class_a ?? 0),
			r2ClassB: Number(row.r2_class_b ?? 0),
			d1Rows: Number(row.d1_rows ?? 0),
			killed: Number(row.killed ?? 0) === 1,
		})),
	};
}

const ROUTES = new Set(['/enumerate', '/sans', '/cert-meta', '/correlate']);

/** Auth, routing and fault mapping for every path except /health (index.ts answers that one, unauthenticated). */
export async function handleApiRequest(request: Request, env: ApiKeys, deps: ApiDeps): Promise<Response> {
	const caller = await authenticate(request.headers, env);
	if (caller === null) {
		return Response.json({ error: 'unauthorized' }, { status: 401, headers: { 'www-authenticate': 'Bearer' } });
	}
	const url = new URL(request.url);
	const route = url.pathname;
	if (route === '/ops/ledger') {
		// Operational data: the admin caller and the main Worker's own read key (`bv-mcp`), which is what its daily
		// cost check holds. Every other read caller is refused exactly like an unknown caller.
		if (caller !== 'admin' && caller !== 'bv-mcp') {
			return Response.json({ error: 'unauthorized' }, { status: 401, headers: { 'www-authenticate': 'Bearer' } });
		}
		if (request.method !== 'GET') return failure(405, 'method_not_allowed');
		if (!deps.ledgerDb) return failure(503, 'ct_index_unavailable');
		try {
			return Response.json(await withBudget(opsLedger(deps.ledgerDb, url.searchParams.get('days')), deps.budgetMs ?? API_BUDGET_MS));
		} catch (error) {
			return faultResponse(route, error);
		}
	}
	if (!ROUTES.has(route)) return failure(404, 'not_found');
	if (request.method !== 'GET') return failure(405, 'method_not_allowed');
	const domain = parseDomain(url.searchParams.get('domain'));
	if (domain === null) return failure(400, 'invalid_request: domain must be a hostname');

	const { reader, budgetMs = API_BUDGET_MS } = deps;
	const controller = new AbortController();
	const started = Date.now();
	const state: Enumeration | undefined =
		route === '/enumerate'
			? {
					started,
					windowed: url.searchParams.has('since') || url.searchParams.has('until'),
					pages: 0,
					metaMs: null,
					scanMs: null,
					stoppedEarly: false,
					controller,
				}
			: undefined;
	try {
		const work: Promise<object> = state
			? enumerate(reader, domain, url.searchParams.get('cursor'), parseIssuanceWindow(url.searchParams), budgetMs, state)
			: route === '/sans'
				? sans(reader, domain, controller.signal)
				: route === '/correlate'
					? correlate(reader, domain, url.searchParams, controller.signal)
					: certMeta(reader, domain, controller.signal);
		const result = await withBudget(work, budgetMs);
		if (state?.stoppedEarly) console.log(JSON.stringify({ event: 'ct_index_page_budget', route, ...progressOf(reader, started, state) }));
		return Response.json(result);
	} catch (error) {
		return faultResponse(route, error, progressOf(reader, started, state));
	} finally {
		controller.abort();
	}
}
