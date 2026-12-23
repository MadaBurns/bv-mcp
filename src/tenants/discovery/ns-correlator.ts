// SPDX-License-Identifier: BUSL-1.1

/**
 * NS-correlator (Phase-4 brand-discovery, tier-1 signal).
 *
 * Correlates a seed domain to a set of candidate domains by NS-record overlap.
 * Every match type here is a discovery lead, not ownership proof: it is read from
 * the candidate's own NS answers. The brand audit confirms it at the parent zone
 * and at the brand's nameservers (`src/lib/brand-nameserver-verification.ts`).
 * A perfect overlap (confidence 1.0) is a strong lead: two domains delegating to
 * the *exact* same nameserver hostnames are typically managed in the same DNS
 * account. Partial overlap (>=0.5) flags a shared
 * infrastructure cluster — could be same owner OR same managed DNS provider
 * (Cloudflare, Route 53, AWS, etc.) with different accounts; downstream code
 * should weigh accordingly.
 *
 * Failure modes follow the bv-mcp convention: this function MUST NOT throw on
 * DNS errors — only on programmer error (invalid input). Callers interrogate
 * `queryStatus` instead.
 */

import { queryDns } from '../../lib/dns-transport';
import type { DohResponse, RecordTypeName } from '../../lib/dns-types';
import { isInBailiwick, isProviderCustomerNsHost } from '../../lib/ownership-attribution';
import { getRegistrableDomain } from '../../lib/public-suffix';
import { mapConcurrent } from '../../lib/map-concurrent';
import { validateDomain } from '../../lib/sanitize';
import { isSharedNsHost } from './shared-ns-hosts';
import type { DiscoveryDnsContext } from './dns-context';

/** Function signature for an injectable DNS-over-HTTPS query. */
export type DnsQueryFn = (name: string, type: RecordTypeName) => Promise<DohResponse>;

export interface NsCorrelationOptions {
	/**
	 * Override the underlying DNS query implementation (used for testing).
	 * Defaults to the project's `queryDns` facade. Always called with type='NS'.
	 */
	dnsQuery?: DnsQueryFn;
	dnsContext?: DiscoveryDnsContext;
	/** Optional candidate domains to test for NS overlap with the seed. */
	candidateDomains?: string[];
}

export interface NsCoOwnedCandidate {
	/** Lowercase, trailing-dot-stripped candidate domain. */
	domain: string;
	/** Lowercase nameserver hostnames shared with the seed, or (for in-bailiwick matches) the candidate's own in-bailiwick NS hosts. */
	sharedNs: string[];
	/** |intersection| / |seed_NS_set|, rounded to 2 decimals. 1.0 = full overlap or a FULL in-bailiwick match. */
	confidence: number;
	/**
	 * `in_bailiwick` — EVERY one of the candidate's own NS is delegated under
	 * the seed apex (D6.1, tightened 2026-07-27 "full match only" ruling — a
	 * partial in-bailiwick subset no longer qualifies and instead falls
	 * through to `set_overlap`). `set_overlap` — shares NS hostnames with the
	 * seed (pre-existing logic).
	 */
	matchType: 'in_bailiwick' | 'set_overlap';
}

export interface NsCorrelationResult {
	seedDomain: string;
	/** Lowercase, deduped, sorted nameservers for the seed (trailing dot stripped). */
	seedNs: string[];
	/** Candidates with at least one NS in common with the seed. Sorted by domain. */
	coOwnedDomains: NsCoOwnedCandidate[];
	/**
	 * `ok` — seed and (if any) all candidates queried successfully.
	 * `partial` — seed succeeded but at least one candidate query failed.
	 * `failed` — seed query failed or returned no NS records.
	 */
	queryStatus: 'ok' | 'partial' | 'failed';
	/** Candidates this lookup got no answer for. One that is in neither list was looked up and has no match. */
	unansweredDomains?: string[];
}

/** Normalise a hostname: lowercase, strip trailing dot, trim. */
function normHost(h: string): string {
	return h.trim().toLowerCase().replace(/\.$/, '');
}

/**
 * Outcome of an NS lookup:
 *  - `ok` with a populated set when records exist
 *  - `ok` with an empty set when the response was clean but had no answers
 *  - `error` when the DNS query threw / failed
 */
type NsOutcome = { kind: 'ok'; set: Set<string> } | { kind: 'error' };

async function fetchNsSet(domain: string, dnsQuery: DnsQueryFn): Promise<NsOutcome> {
	try {
		const resp = await dnsQuery(domain, 'NS');
		const answers = resp.Answer ?? [];
		const set = new Set<string>();
		for (const a of answers) {
			const host = normHost(a.data ?? '');
			if (host) set.add(host);
		}
		return { kind: 'ok', set };
	} catch {
		return { kind: 'error' };
	}
}

/**
 * True when `nsHost` is one of the brand's own nameservers: under the brand's apex, and not a hostname a DNS
 * provider hands to its customers (#1040).
 */
export function isBrandNameserver(nsHost: string, brandApex: string): boolean {
	return isInBailiwick(nsHost, brandApex) && !isProviderCustomerNsHost(nsHost) && !isSharedNsHost(nsHost);
}

/** Round to 2 decimals (avoids float drift creeping into test assertions). */
function round2(n: number): number {
	return Math.round(n * 100) / 100;
}

/**
 * Correlate co-owned domains by NS-record overlap.
 *
 * @throws Error with the `'Domain validation failed:'` prefix when the seed
 *   does not pass `validateDomain`. All other failure modes (network error,
 *   empty NS, transient candidate failures) are returned via `queryStatus`.
 */
export async function correlateNs(seedDomain: string, options: NsCorrelationOptions = {}): Promise<NsCorrelationResult> {
	const validation = validateDomain(seedDomain);
	if (!validation.valid) {
		throw new Error(`Domain validation failed: ${validation.error ?? 'invalid domain'}`);
	}
	const seedLower = normHost(seedDomain);
	const dnsQuery = options.dnsContext?.query ?? options.dnsQuery ?? (queryDns as unknown as DnsQueryFn);

	const seedOutcome = await fetchNsSet(seedLower, dnsQuery);
	if (seedOutcome.kind === 'error' || seedOutcome.set.size === 0) {
		return { seedDomain: seedLower, seedNs: [], coOwnedDomains: [], queryStatus: 'failed' };
	}
	const seedNsSet = seedOutcome.set;
	const seedNs = Array.from(seedNsSet).sort();
	const seedApex = getRegistrableDomain(seedLower) ?? seedLower;

	const candidates = options.candidateDomains ?? [];
	if (candidates.length === 0) {
		return { seedDomain: seedLower, seedNs, coOwnedDomains: [], queryStatus: 'ok' };
	}

	const coOwned: NsCoOwnedCandidate[] = [];

	const probed = await mapConcurrent(candidates, 6, async (raw): Promise<{ candidate: NsCoOwnedCandidate | null; failed: boolean }> => {
		const v = validateDomain(raw ?? '');
		if (!v.valid) return { candidate: null, failed: false };
		const candidate = normHost(raw);
		if (candidate === seedLower) return { candidate: null, failed: false };
		const candidateOutcome = await fetchNsSet(candidate, dnsQuery);
		if (candidateOutcome.kind === 'error') {
			return { candidate: null, failed: true };
		}
		// D6.1 (2026-07-26 correctness-defects design §3.4) — in-bailiwick match.
		// A candidate whose OWN nameservers are delegated under the seed's apex
		// (e.g. ns2.bnz.co.nz under bnz.co.nz) is ownership-bearing regardless
		// of whether it shares any NS *hostname* with the seed — set
		// intersection alone misses this whenever the seed itself sits on
		// different (often shared-provider) infrastructure, as bnz.co.nz's
		// Akamai delegation does relative to its self-hosted NS variants.
		//
		// Ruling (2026-07-27, ownership-attribution followups, item 1 —
		// "full match only"): confidence 1 / matchType 'in_bailiwick' is a
		// lead that lists a candidate alone ONLY when EVERY nameserver in
		// the candidate's own set is in-bailiwick. A candidate with, say, 1
		// in-bailiwick NS and 4 external ones is NOT the same evidence as a
		// fully-migrated domain — downstream (`brand-evidence.ts`'s
		// `evidenceTier()`) lets matchType 'in_bailiwick' list a candidate
		// without a second signal, and the brand audit probes it, so a
		// partial match must never take this branch. It falls through to the
		// existing set_overlap ratio/count math below instead (which will
		// correctly score/drop it based on literal overlap with the seed's own
		// NS set — an in-bailiwick host is not automatically a member of that
		// set). Accepted cost: a legitimate mid-migration domain with one
		// stray external nameserver loses the auto-include bypass and must
		// clear set_overlap's bar instead.
		// (#1040) An in-bailiwick host counts here only when it is NOT a
		// provider-customer hostname: hosts inside a known provider customer-NS
		// namespace (`lara.ns.cloudflare.com` under seed `cloudflare.com`) or on
		// a shared-tenant apex (`ns01.one.com` under seed `one.com`) are what
		// EVERY customer of that provider carries — typosquats of the provider's
		// own brand included — so they must not grant the single-signal
		// in_bailiwick tier. Excluding them here breaks the full-match condition
		// below and the candidate falls through to set_overlap, which judges it
		// on literal overlap with the seed's own NS set.
		const candidateNsList = Array.from(candidateOutcome.set);
		const inBailiwick = candidateNsList
			.filter((ns) => isBrandNameserver(ns, seedApex))
			.sort();
		const isFullInBailiwickMatch = inBailiwick.length > 0 && inBailiwick.length === candidateNsList.length;
		if (isFullInBailiwickMatch) {
			return {
				candidate: { domain: candidate, sharedNs: inBailiwick, confidence: 1, matchType: 'in_bailiwick' },
				failed: false,
			};
		}

		const shared: string[] = [];
		for (const ns of candidateOutcome.set) {
			if (seedNsSet.has(ns)) shared.push(ns);
		}
		if (shared.length === 0) return { candidate: null, failed: false };

		// Slice 6 — multi-tenant NS filter (LR-2 defense in depth).
		// Parking services / shared-tenant DNS providers publish the same NS
		// hostnames across many unrelated customers. Their overlap is operational
		// plumbing, not ownership evidence — exclude them from the confidence
		// math. Providers NOT in `SHARED_NS_APEXES` remain ownership-bearing by
		// omission, not by proof. Route 53 and Cloudflare were re-measured for
		// #939 (2026-09-09) and stay ownership-bearing (per-zone / per-account
		// pools); Cloud DNS's five fixed `ns-cloud-*.googledomains.com` sets
		// are now listed as shared, with the other uniform-set platforms.
		const ownershipBearingShared = shared.filter((ns) => !isSharedNsHost(ns));
		if (ownershipBearingShared.length === 0) return { candidate: null, failed: false };

		return {
			candidate: {
				domain: candidate,
				sharedNs: shared.sort(),
				confidence: round2(ownershipBearingShared.length / seedNsSet.size),
				matchType: 'set_overlap',
			},
			failed: false,
		};
	});

	const anyFailure = probed.some((result) => result.failed);
	coOwned.push(...probed.flatMap((result) => (result.candidate ? [result.candidate] : [])));

	coOwned.sort((a, b) => a.domain.localeCompare(b.domain));

	return {
		seedDomain: seedLower,
		seedNs,
		coOwnedDomains: coOwned,
		queryStatus: anyFailure ? 'partial' : 'ok',
		unansweredDomains: candidates.filter((_, index) => probed[index].failed).map(normHost),
	};
}
