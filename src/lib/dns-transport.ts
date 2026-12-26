// SPDX-License-Identifier: BUSL-1.1

/**
 * DoH transport: one primary resolver (Cloudflare) with an optional secondary
 * confirmation step.
 *
 * Secondary-resolver semantics (read before changing the failure paths):
 *  - Secondaries (bv-dns / Google) confirm EMPTY primary answers only. They are
 *    never consulted when the primary fails (HTTP >= 500, network error, timeout).
 *  - The scan path sets `skipSecondaryConfirmation: true` (scan-domain.ts), so a
 *    scan never reaches the secondary step at all; only direct `check_*` calls do.
 *  - A primary 5xx therefore abstains BY DESIGN: after the bounded retries the
 *    query throws `DnsQueryError` and the check records an inconclusive result
 *    rather than failing over to a second resolver (SQ-202 ruling 2026-09-24;
 *    revisit 30 days after the primary-failure counter below is live).
 *  - SQ-209 measures how often that single-resolver exposure actually bites:
 *    every failed primary attempt emits one structured log line, and each scan
 *    emits one `doh_primary` Analytics Engine summary row (see
 *    `AnalyticsClient.emitDohPrimarySummary`). Instrumentation only — it changes
 *    no query, retry, cache or scoring behaviour and adds no subrequests.
 *  - A primary HTTP 429 (too many requests) is a refusal, not an answer: the lookup
 *    waits, longer when `Retry-After` asks for it but never past a cap, and is asked
 *    again within the same retry count. `refusedLookups` in the tally says how many
 *    lookups never got an answer, so a scan can tell its caller. Every other status
 *    below 500 is still thrown at once.
 */

import { isInconclusiveRcode } from '@blackveil/dns-checks';
import {
	DNS_TIMEOUT_MS,
	DNS_RETRIES,
	DNS_CONFIRM_WITH_SECONDARY_ON_EMPTY,
	DNS_REFUSED_RETRY_DELAY_MS,
	DNS_REFUSED_RETRY_MAX_DELAY_MS,
	DOH_EDGE_CACHE_TTL,
	DNS_RETRY_BASE_DELAY_MS,
} from './config';
import {
	type DohResponse,
	type DohOutcome,
	type DohPrimaryFailureTally,
	type QueryDnsOptions,
	RecordType,
	type RecordTypeName,
} from './dns-types';
import { DohResponseSchema } from '../schemas/dns';
import { logError } from './log';
import type { Semaphore } from './semaphore';
import { CLOUDFLARE_DOH_ENDPOINT } from './dns-endpoints';
import { disposeUnreadResponseBody, readJsonResponseCapped } from './response-body';

const GOOGLE_DOH_ENDPOINT = 'https://dns.google/resolve';
const DOH_RESPONSE_MAX_BODY_BYTES = 512 * 1024;

function resolverLabel(url: string): 'cloudflare' | 'google' | 'configured_secondary' {
	try {
		const origin = new URL(url).origin;
		if (origin === new URL(CLOUDFLARE_DOH_ENDPOINT).origin) return 'cloudflare';
		if (origin === new URL(GOOGLE_DOH_ENDPOINT).origin) return 'google';
	} catch {
		// Invalid URLs are classified without reflecting their contents into logs.
	}
	return 'configured_secondary';
}

/**
 * Record one failed PRIMARY attempt: a structured log line (resolver, status
 * class, attempt, errorKind, record type only — no query name) and the scan's
 * tally. Never throws, so it cannot alter the retry path.
 */
function recordPrimaryFailure(
	tally: DohPrimaryFailureTally | undefined,
	errorKind: 'http_5xx' | 'http_429' | 'network' | 'timeout',
	attempt: number,
	url: string,
	type: RecordTypeName,
): void {
	try {
		if (tally) {
			if (errorKind === 'http_5xx') tally.http5xx++;
			else if (errorKind === 'http_429') tally.http429 = (tally.http429 ?? 0) + 1;
			else if (errorKind === 'timeout') tally.timeout++;
			else tally.network++;
		}
		logError('DNS primary resolver failure', {
			severity: 'warn',
			category: 'dns-transport',
			details: {
				resolver: resolverLabel(url),
				statusClass: errorKind === 'http_5xx' ? '5xx' : errorKind === 'http_429' ? '4xx' : 'none',
				attempt,
				errorKind,
				recordType: type,
			},
		});
	} catch {
		// Instrumentation must never affect the query path.
	}
}

function buildDohUrl(endpoint: string, domain: string, type: RecordTypeName, dnssecCheck: boolean, checkingDisabled = false): string {
	const params = new URLSearchParams({
		name: domain,
		type,
		// `cd=1` (Checking Disabled) suppresses DNSSEC validation and takes
		// precedence over `dnssecCheck`'s `cd=0` validate-on request.
		...(checkingDisabled ? { cd: '1' } : dnssecCheck ? { cd: '0' } : {}),
	});

	return `${endpoint}?${params.toString()}`;
}

function hasTypedAnswers(response: DohResponse, type: RecordTypeName): boolean {
	return (response.Answer ?? []).some((answer) => answer.type === RecordType[type]);
}

function retryDelay(attempt: number): Promise<void> {
	return new Promise((r) => setTimeout(r, DNS_RETRY_BASE_DELAY_MS * (attempt + 1) + Math.random() * 50));
}

/** Wait before asking again after HTTP 429: what `Retry-After` asks for (seconds or a date), within our own bounds. */
function refusedRetryDelayMs(retryAfter: string | null): number {
	const seconds = Number(retryAfter);
	const asked = Number.isFinite(seconds) ? seconds * 1000 : Date.parse(retryAfter ?? '') - Date.now();
	const wait = Number.isFinite(asked) ? asked : 0;
	return Math.min(Math.max(wait, DNS_REFUSED_RETRY_DELAY_MS), DNS_REFUSED_RETRY_MAX_DELAY_MS) + Math.random() * 50;
}

/** Resolves after `ms`, or as soon as `signal` aborts; the caller re-checks the signal. */
function waitUnlessAborted(ms: number, signal?: AbortSignal): Promise<void> {
	return new Promise((resolve) => {
		if (signal?.aborted) return resolve();
		const done = () => {
			clearTimeout(timer);
			signal?.removeEventListener('abort', done);
			resolve();
		};
		const timer = setTimeout(done, ms);
		signal?.addEventListener('abort', done, { once: true });
	});
}

function countRefusedLookup(tally: DohPrimaryFailureTally | undefined, change: 1 | -1): void {
	if (tally) tally.refusedLookups = (tally.refusedLookups ?? 0) + change;
}

function logSecondaryFailure(url: string, reason: 'network' | 'timeout' | 'parse', caller?: AbortSignal, fetchSignal?: AbortSignal): void {
	if (caller?.aborted) return;
	// The capped reader returns null for an interrupted body. The fetch signal
	// distinguishes a timed-out read from malformed JSON without changing the outcome.
	const errorType = fetchSignal?.aborted ? 'timeout' : reason;
	const messages = { timeout: 'DNS fetch timeout', network: 'DNS fetch failed', parse: 'DNS parse failure' };
	logError(messages[errorType], {
		severity: 'warn',
		category: 'dns-transport',
		details: { resolver: resolverLabel(url), ...(errorType === 'parse' ? {} : { errorType }) },
	});
}

/**
 * Fetch a DoH response and classify the outcome. The discriminated return
 * type lets callers distinguish transport-level failures (timeout, network,
 * parse, http) from "no records" results (a valid `ok` with empty Answer[]).
 *
 * @param token - Optional auth token sent as `X-BV-Token` (for custom secondary resolvers).
 * @param useEdgeCache - If true, attaches Cloudflare `cf` cache directive. Omit for external origins.
 * @param signal - Optional caller abort signal, composed with the per-fetch
 *   timeout exactly as `queryDns` composes it for the primary fetch, so a
 *   caller deadline bounds this fetch too. Absent → timeout alone (unchanged).
 */
export async function fetchDohOutcome(
	url: string,
	timeoutMs: number,
	opts?: { token?: string; useEdgeCache?: boolean; semaphore?: Semaphore; signal?: AbortSignal },
): Promise<DohOutcome> {
	let fetchSignal: AbortSignal | undefined;
	try {
		const headers: Record<string, string> = { Accept: 'application/dns-json' };
		if (opts?.token) headers['X-BV-Token'] = opts.token;
		const doFetch = () => {
			const timeoutSignal = AbortSignal.timeout(timeoutMs);
			fetchSignal = opts?.signal ? AbortSignal.any([timeoutSignal, opts.signal]) : timeoutSignal;
			return fetch(url, {
				method: 'GET',
				headers,
				signal: fetchSignal,
				redirect: 'manual',
				...(opts?.useEdgeCache ? { cf: { cacheTtl: DOH_EDGE_CACHE_TTL, cacheEverything: true } } : {}),
			});
		};
		const response = opts?.semaphore ? await opts.semaphore.run(doFetch, opts.signal) : await doFetch();
		if (!response.ok) {
			const status = response.status;
			await disposeUnreadResponseBody(response);
			logError('DNS fetch non-2xx', {
				severity: 'warn',
				category: 'dns-transport',
				details: { resolver: resolverLabel(url), status },
			});
			return { kind: 'error', reason: 'http' };
		}
		const data = await readJsonResponseCapped<unknown>(response, DOH_RESPONSE_MAX_BODY_BYTES);
		const parsed = DohResponseSchema.safeParse(data);
		if (!parsed.success) {
			logSecondaryFailure(url, 'parse', opts?.signal, fetchSignal);
			return { kind: 'error', reason: 'parse' };
		}
		return { kind: 'ok', response: parsed.data as DohResponse };
	} catch (err) {
		const isTimeout = err instanceof DOMException && err.name === 'TimeoutError';
		const reason = isTimeout ? 'timeout' : 'network';
		logSecondaryFailure(url, reason, opts?.signal, fetchSignal);
		return { kind: 'error', reason };
	}
}

/** Error thrown when a DNS query fails */
export class DnsQueryError extends Error {
	constructor(
		message: string,
		public readonly domain: string,
		public readonly recordType: string,
		public readonly status?: number,
	) {
		super(message);
		this.name = 'DnsQueryError';
	}
}

export function dnsQueryCacheKey(domain: string, type: RecordTypeName, dnssecCheck = false, checkingDisabled = false): string {
	// Include `checkingDisabled` in the key so a `cd=1` (validation-off) query
	// never returns a cached `cd=0`/default result for the same domain:type.
	// Suffix is OMITTED when checkingDisabled is falsy so the historical key
	// format (`domain:type:dnssecCheck`) is preserved for all existing callers.
	return `${domain}:${type}:${dnssecCheck}${checkingDisabled ? ':cd1' : ''}`;
}

/**
 * Query Cloudflare DoH for DNS records.
 *
 * When `opts.queryCache` is provided, deduplicates concurrent and sequential
 * identical queries within a single scan by caching the Promise keyed by
 * `domain:type:dnssecCheck`. Failed queries are evicted so retries can re-attempt.
 *
 * @param domain - The domain name to query
 * @param type - DNS record type name (e.g. "TXT", "MX", "A")
 * @param dnssecCheck - If true, sets the CD=0 flag to request DNSSEC validation
 * @returns The full DoH JSON response
 */
export async function queryDns(domain: string, type: RecordTypeName, dnssecCheck = false, opts?: QueryDnsOptions): Promise<DohResponse> {
	const cache = opts?.queryCache;
	if (!cache) {
		return queryDnsUncached(domain, type, dnssecCheck, opts);
	}

	const cacheKey = dnsQueryCacheKey(domain, type, dnssecCheck, opts?.checkingDisabled);
	const existing = cache.get(cacheKey);
	if (existing) {
		return existing;
	}

	const promise = queryDnsUncached(domain, type, dnssecCheck, opts);
	cache.set(cacheKey, promise);
	// A lookup that failed, or that the resolver did not answer (SERVFAIL, REFUSED), is not kept:
	// asking again must reach the resolver.
	promise.then(
		(response) => {
			if (isInconclusiveRcode(response.Status)) cache.delete(cacheKey);
		},
		() => cache.delete(cacheKey),
	);
	return promise;
}

async function queryDnsUncached(domain: string, type: RecordTypeName, dnssecCheck = false, opts?: QueryDnsOptions): Promise<DohResponse> {
	const timeoutMs = opts?.timeoutMs ?? DNS_TIMEOUT_MS;
	const retries = opts?.retries ?? DNS_RETRIES;
	const confirmWithSecondaryOnEmpty = opts?.confirmWithSecondaryOnEmpty ?? DNS_CONFIRM_WITH_SECONDARY_ON_EMPTY;
	const sem = opts?.dnsSemaphore;
	const callerSignal = opts?.signal;
	const url = buildDohUrl(CLOUDFLARE_DOH_ENDPOINT, domain, type, dnssecCheck, opts?.checkingDisabled);

	// Set by the first HTTP 429; the lookup counts as refused until an answer arrives.
	let refused = false;

	for (let attempt = 0; attempt <= retries; attempt++) {
		// Caller-abort short-circuits before each attempt — don't bother
		// kicking off a new fetch the caller has already cancelled.
		if (callerSignal?.aborted) {
			throw new DnsQueryError(`DNS query aborted by caller`, domain, type);
		}

		let response: Response;
		let fetchSignal: AbortSignal | undefined;
		try {
			// Queue wait is bounded by the caller, not by the resolver timeout.
			// Give every dispatched attempt its full allowance, including body reads.
			const dispatch = () => {
				if (opts?.primaryFailureTally) opts.primaryFailureTally.attempts++;
				const timeoutSignal = AbortSignal.timeout(timeoutMs);
				fetchSignal = callerSignal ? AbortSignal.any([timeoutSignal, callerSignal]) : timeoutSignal;
				return fetch(url, {
					method: 'GET',
					headers: { Accept: 'application/dns-json' },
					signal: fetchSignal,
					redirect: 'manual',
					// The refusal may be stored at the edge and would be handed back to the second try.
					...(opts?.skipEdgeCache || refused ? {} : { cf: { cacheTtl: DOH_EDGE_CACHE_TTL, cacheEverything: true } }),
				});
			};
			response = await (sem ? sem.run(dispatch, callerSignal) : dispatch());
		} catch (err) {
			// Caller-supplied abort: propagate immediately, do NOT retry. The
			// caller's intent is "stop now"; another attempt would defeat that.
			if (callerSignal?.aborted) {
				throw new DnsQueryError(`DNS query aborted by caller`, domain, type);
			}
			if (err instanceof Error && (err.name === 'AbortError' || err.name === 'TimeoutError')) {
				recordPrimaryFailure(opts?.primaryFailureTally, 'timeout', attempt, url, type);
				if (attempt < retries) {
					await retryDelay(attempt);
					continue;
				}
				throw new DnsQueryError(`DNS query timed out after ${timeoutMs}ms`, domain, type);
			}
			recordPrimaryFailure(opts?.primaryFailureTally, 'network', attempt, url, type);
			if (attempt < retries) {
				await retryDelay(attempt);
				continue;
			}
			throw new DnsQueryError(`DNS query failed: ${err instanceof Error ? err.message : String(err)}`, domain, type);
		}

		if (!response.ok) {
			const status = response.status;
			await disposeUnreadResponseBody(response);
			if (status === 429) {
				recordPrimaryFailure(opts?.primaryFailureTally, 'http_429', attempt, url, type);
				if (!refused) countRefusedLookup(opts?.primaryFailureTally, 1);
				refused = true;
				if (attempt < retries) {
					await waitUnlessAborted(refusedRetryDelayMs(response.headers.get('retry-after')), callerSignal);
					continue;
				}
			}
			if (status >= 500) recordPrimaryFailure(opts?.primaryFailureTally, 'http_5xx', attempt, url, type);
			if (attempt < retries && status >= 500) {
				await retryDelay(attempt);
				continue;
			}
			throw new DnsQueryError(`DoH returned HTTP ${status}`, domain, type, status);
		}

		const raw = await readJsonResponseCapped<unknown>(response, DOH_RESPONSE_MAX_BODY_BYTES);
		if (callerSignal?.aborted) {
			throw new DnsQueryError(`DNS query aborted by caller`, domain, type);
		}
		if (fetchSignal?.aborted) {
			recordPrimaryFailure(opts?.primaryFailureTally, 'timeout', attempt, url, type);
			throw new DnsQueryError(`DNS query timed out after ${timeoutMs}ms`, domain, type);
		}
		const validated = DohResponseSchema.safeParse(raw);
		if (!validated.success) {
			throw new DnsQueryError('Invalid DoH response format', domain, type);
		}
		const data = validated.data as DohResponse;
		if (refused) countRefusedLookup(opts?.primaryFailureTally, -1);

		if (confirmWithSecondaryOnEmpty && !opts?.skipSecondaryConfirmation && !hasTypedAnswers(data, type)) {
			// The caller's signal rides into the secondary fetches too (PR #903
			// review): without it, an empty primary answer let the confirmation
			// arm its own fresh timer and run up to `timeoutMs` PAST the caller's
			// deadline while holding a connection slot.
			const secondaryOpts = {
				...(opts?.secondaryDoh ? { secondaryDoh: { url: opts.secondaryDoh.endpoint, token: opts.secondaryDoh.token } } : {}),
				...(callerSignal ? { signal: callerSignal } : {}),
				// A cd=1 (validation-off) primary must be confirmed by cd=1 secondaries: a validating
				// secondary would otherwise "confirm" an answer the caller deliberately asked not to validate.
				...(opts?.checkingDisabled ? { checkingDisabled: true } : {}),
			};
			const secondaryResult = await confirmWithSecondaryResolvers(domain, type, dnssecCheck, timeoutMs, sem, secondaryOpts);
			// An aborted confirmation is NOT a confirmed-empty answer: the caller
			// stopped the measurement, so it must see the abort, never `data`.
			if (callerSignal?.aborted) {
				throw new DnsQueryError(`DNS query aborted by caller`, domain, type);
			}
			if ('kind' in secondaryResult && secondaryResult.kind === 'unconfirmed') {
				// Secondary confirmation unavailable — keep the primary result as-is.
				// (Do NOT change primary to empty; primary is authoritative when we can't verify.)
				return data;
			}
			// secondaryResult is DohResponse here
			const confirmedResponse = secondaryResult as DohResponse;
			// The confirmation REPLACES the primary response wholesale, rcode included. A
			// secondary that could not answer (SERVFAIL/REFUSED) must therefore not overwrite a
			// primary that DID conclude: both responses carry an empty answer set, so the swap is
			// invisible in the data and silently turns a real measurement into an abstention.
			// Conclusive-over-inconclusive only; the reverse swap — an inconclusive primary
			// corrected by a secondary that answered — is exactly what this path exists for.
			if (isInconclusiveRcode(confirmedResponse.Status) && !isInconclusiveRcode(data.Status)) {
				return data;
			}
			return confirmedResponse;
		}

		return data;
	}

	throw new DnsQueryError('DNS query failed after retries', domain, type);
}

/**
 * Confirm empty primary results with secondary resolvers.
 * Races bv-dns (when configured) and Google DoH in parallel — first responder
 * with a successful response wins. Returns `{ kind: 'unconfirmed' }` when all
 * secondaries fail, so callers can distinguish "both resolvers down" from
 * "confirmed absent."
 */
export async function confirmWithSecondaryResolvers(
	domain: string,
	type: RecordTypeName,
	dnssecCheck: boolean,
	timeoutMs: number,
	sem?: Semaphore,
	opts?: { secondaryDoh?: { url: string; token?: string }; signal?: AbortSignal; checkingDisabled?: boolean },
): Promise<DohResponse | { kind: 'unconfirmed' }> {
	const bvDnsUrl = opts?.secondaryDoh ? buildDohUrl(opts.secondaryDoh.url, domain, type, dnssecCheck, opts.checkingDisabled) : null;
	const googleUrl = buildDohUrl(GOOGLE_DOH_ENDPOINT, domain, type, dnssecCheck, opts?.checkingDisabled);
	const signal = opts?.signal;
	const candidates = [
		bvDnsUrl
			? fetchDohOutcome(bvDnsUrl, timeoutMs, { token: opts!.secondaryDoh!.token, semaphore: sem, signal })
			: Promise.resolve({ kind: 'error', reason: 'network' } as const),
		// No edge cache on the secondary: it's the rare fallback used precisely when
		// the primary missed, so caching its responses risks persisting a transient
		// empty at the edge for the cache TTL (#199).
		fetchDohOutcome(googleUrl, timeoutMs, { semaphore: sem, signal }),
	];
	const results = await Promise.allSettled(candidates);
	for (const r of results) {
		if (r.status === 'fulfilled' && r.value.kind === 'ok' && hasTypedAnswers(r.value.response, type)) return r.value.response;
	}
	// No secondary returned typed answers — return the first successful response if any,
	// so callers get a valid (possibly empty) DohResponse instead of unconfirmed. A
	// resolver that CONCLUDED (NOERROR/NXDOMAIN) outranks one that only returned HTTP 200
	// carrying SERVFAIL/REFUSED: both are `kind: 'ok'` with an empty answer set, and only
	// the rcode says which of them actually measured anything.
	for (const r of results) {
		if (r.status === 'fulfilled' && r.value.kind === 'ok' && !isInconclusiveRcode(r.value.response.Status)) return r.value.response;
	}
	for (const r of results) {
		if (r.status === 'fulfilled' && r.value.kind === 'ok') return r.value.response;
	}
	if (!signal?.aborted) {
		logError('All secondary resolvers failed', {
			severity: 'warn',
			category: 'dns-transport',
			details: { type },
		});
	}
	return { kind: 'unconfirmed' };
}
