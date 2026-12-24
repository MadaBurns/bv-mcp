// SPDX-License-Identifier: BUSL-1.1

/** Standard DNS record type codes */
export const RecordType = {
	A: 1,
	AAAA: 28,
	CNAME: 5,
	MX: 15,
	TXT: 16,
	NS: 2,
	SOA: 6,
	CAA: 257,
	TLSA: 52,
	DNSKEY: 48,
	DS: 43,
	RRSIG: 46,
	NSEC3PARAM: 51,
	PTR: 12,
	SRV: 33,
	SVCB: 64,
	HTTPS: 65,
} as const;

export type RecordTypeName = keyof typeof RecordType;

/** A single DNS answer record from the DoH JSON response */
export interface DnsAnswer {
	name: string;
	type: number;
	TTL: number;
	data: string;
}

/** A single DNS authority record */
export interface DnsAuthority {
	name: string;
	type: number;
	TTL: number;
	data: string;
}

/** Cloudflare DoH JSON wire-format response */
export interface DohResponse {
	Status: number;
	TC: boolean;
	RD: boolean;
	RA: boolean;
	AD: boolean;
	CD: boolean;
	Question: Array<{ name: string; type: number }>;
	Answer?: DnsAnswer[];
	Authority?: DnsAuthority[];
}

/** Configuration for a custom secondary DoH resolver (e.g., bv-dns on Oracle Cloud). */
export interface SecondaryDohConfig {
	/** DoH endpoint URL (e.g. https://doh.example.com/dns-query) */
	endpoint: string;
	/** Optional auth token sent as X-BV-Token header */
	token?: string;
}

export interface QueryDnsOptions {
	timeoutMs?: number;
	retries?: number;
	confirmWithSecondaryOnEmpty?: boolean;
	/** When true, skip secondary resolver confirmation on empty results. Used in scan context for speed. */
	skipSecondaryConfirmation?: boolean;
	/**
	 * When true, send the DoH `cd=1` flag (Checking Disabled) so the resolver
	 * returns the answer WITHOUT performing DNSSEC validation. Used to
	 * distinguish a DNSSEC-bogus zone (resolves only with validation off) from a
	 * genuinely broken/lame delegation. Independent of `dnssecCheck`; when set it
	 * takes precedence over `dnssecCheck`'s `cd=0`.
	 */
	checkingDisabled?: boolean;
	/** Scan-scoped DNS query cache. Stores Promises keyed by `domain:type:dnssecCheck` to deduplicate concurrent and sequential identical queries within a single scan. */
	queryCache?: Map<string, Promise<DohResponse>>;
	/** Custom secondary DoH resolver. When set, used instead of Google DoH for empty-result confirmation. Falls back to Google if this resolver fails. */
	secondaryDoh?: SecondaryDohConfig;
	/**
	 * Send the primary query without the edge cache. For a second try: the first reply, a SERVFAIL
	 * under HTTP 200, may be stored there and would be handed back.
	 */
	skipEdgeCache?: boolean;
	/** Semaphore for capping concurrent outbound DoH fetches per isolate. */
	dnsSemaphore?: import('./semaphore').Semaphore;
	/**
	 * Caller-supplied abort signal. Combined with the internal per-fetch timeout
	 * via `AbortSignal.any([...])` so either source can cancel the in-flight
	 * `fetch`. A caller-abort short-circuits the retry loop (the abort is
	 * authoritative — the caller doesn't want another attempt), while an
	 * internal timeout still flows through the existing retry path.
	 */
	signal?: AbortSignal;
	/**
	 * Optional scan-scoped tally of PRIMARY resolver failures (SQ-209). When set,
	 * `queryDns` increments it per primary attempt; the scan emits one summary row
	 * from it. Pure instrumentation — never alters the query path.
	 */
	primaryFailureTally?: DohPrimaryFailureTally;
}

/** Counts of primary DoH attempts and failures by class (caller aborts excluded). */
export interface DohPrimaryFailureTally {
	/** Primary fetch attempts dispatched (denominator for the incident rate). */
	attempts: number;
	/** Attempts answered with HTTP >= 500. */
	http5xx: number;
	/** Attempts that rejected with a non-timeout, non-caller-abort network error. */
	network: number;
	/** Attempts that hit the per-fetch timeout. */
	timeout: number;
	/** Attempts refused with HTTP 429 (too many requests). Absent reads as 0. */
	http429?: number;
	/**
	 * Lookups refused with HTTP 429 and not answered since: refused on every try, failed another way
	 * on the second, or stopped while waiting. A lookup answered on its second try does not count.
	 */
	refusedLookups?: number;
}

/**
 * Outcome of a single DoH fetch attempt. `ok` includes 200-OK responses with
 * empty `Answer[]` — a valid "no records" result. `error` is reserved for
 * failures that make the outcome ambiguous to the caller.
 */
export type DohOutcome =
	| { kind: 'ok'; response: DohResponse }
	| { kind: 'error'; reason: 'timeout' | 'network' | 'parse' | 'http' };

/**
 * Back-compat adapter: maps `DohOutcome` to the legacy `DohResponse | null`
 * return shape. `ok` → response, `error` → null.
 */
export function toNullable(outcome: DohOutcome): DohResponse | null {
	return outcome.kind === 'ok' ? outcome.response : null;
}