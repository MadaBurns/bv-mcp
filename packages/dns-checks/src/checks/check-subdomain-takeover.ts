// SPDX-License-Identifier: BUSL-1.1

/**
 * Subdomain Takeover / Dangling CNAME Detection check.
 * Scans known/active subdomains for orphaned CNAME records pointing to
 * deleted/unresolved third-party services.
 *
 * Copyright (c) 2023-2026 BLACKVEIL Security
 * Licensed under BUSL-1.1
 */

import type { CheckResult, DNSQueryFunction, FetchFunction, Finding, RawDNSQueryFunction } from '../types';
import { buildCheckResult, buildNotAssessedResult, createFinding } from '../check-utils';
import { createGate } from './query-gate';
import { KNOWN_SUBDOMAINS, getNoTakeoverFinding, scanSubdomainForTakeoverInternal } from './subdomain-takeover-analysis';
import type { SweepDescriptor } from './subdomain-takeover-analysis';

/** Cap on caller-supplied subdomain lists to bound per-call DNS+HTTP cost. */
const MAX_SUBDOMAINS = 1000;

/**
 * Max DNS lookups one sweep keeps in flight. A sweep of a hundred names issued all at once loses
 * lookups to queueing and resolver timeouts; 6 is the Workers per-request limit on connections
 * awaiting a response. Only lookups are gated, so a slow HTTP fingerprint probe holds no permit.
 */
const LOOKUP_CONCURRENCY = 6;

/** How many unchecked names the grouped note spells out; its metadata carries all of them. */
const UNCHECKED_NAMES_SHOWN = 20;

export interface SubdomainTakeoverOptions {
	timeout?: number;
	fetchFn?: FetchFunction;
	/**
	 * Optional explicit subdomain list (full FQDNs or short labels). When
	 * provided, this list is swept *instead of* the built-in 15-name
	 * `KNOWN_SUBDOMAINS`. Caller is expected to source these from a real
	 * enumeration (CT logs, brand-audit discovery, etc.). Deduped and capped
	 * at `MAX_SUBDOMAINS` per call. A list that is cut by the cap is reported
	 * (`truncatedTo`) and the result is `partial`; a non-empty list with no usable
	 * name abstains (`caller_list_unusable`) — the built-in names are never silently
	 * substituted for a caller's list (#1201). An empty array means "no list".
	 */
	subdomains?: readonly string[];
	/**
	 * Cap on how many swept subdomains (in sweep order) run the #973 A/AAAA-only
	 * takeover vector. Undefined (every direct `check_subdomain_takeover` call) means
	 * no cap — every swept subdomain gets the full CNAME + A/AAAA sweep, unchanged
	 * from before #973. `scan_domain` passes a small cap to stay inside its shared
	 * DNS-query ceiling (test/hot-path-concurrency.perf.spec.ts); subdomains past the
	 * cap still get the CNAME leg, just not the A/AAAA leg. When the cap actually
	 * truncates the sweep, the all-clear finding discloses the vector as sampled
	 * rather than claiming full coverage.
	 */
	aRecordVectorSampleCap?: number;
	/**
	 * Optional raw-DoH-response query function. When supplied, it REPLACES the plain
	 * `queryDNS` calls on the CNAME/A/AAAA lookups this check performs, so the dangling
	 * record's answer TTL can be captured as finding evidence metadata at zero extra
	 * subrequest cost (mirrors `check-caa.ts`'s `rawQueryDNS` option). Omitted entirely,
	 * behaviour is byte-identical to before this option existed — TTL is simply absent
	 * from findings. TTL is evidence only; it is never a score input.
	 */
	rawQueryDNS?: RawDNSQueryFunction;
	/**
	 * Names found by a discovery step (the owned certificate index), swept IN ADDITION to the
	 * built-in names when no explicit `subdomains` list is given. Deduped, and capped with the
	 * built-in names at `MAX_SUBDOMAINS`. The sweep is then reported as `ct-index`. An explicit
	 * `subdomains` list takes precedence and these are ignored.
	 */
	discoveredSubdomains?: readonly string[];
	/** Distinct eligible names the discovery step held before its own cap; stamped on the sweep. */
	discoveredAvailable?: number;
	/** Why discovery added no names (unbound, failed, empty); stamped on the sweep. */
	discoveryFallback?: 'unbound' | 'failed' | 'empty';
	/**
	 * The injected query functions already limit how many lookups run at once (a shared resolver
	 * pool), so the sweep adds no limit of its own. A second, narrower limit would only slow the
	 * sweep inside whatever time budget the caller runs it under.
	 */
	lookupsBoundedByCaller?: boolean;
}

/**
 * Check for dangling CNAME records and provider-deprovisioned takeover
 * fingerprints. Default surface: 15 hardcoded "known" subdomain names
 * (`www`, `app`, `api`, etc.). Pass `options.subdomains` to sweep a real
 * enumeration instead.
 *
 * Requires a fetch function for HTTP fingerprint probing.
 */
export async function checkSubdomainTakeover(
	domain: string,
	queryDNS: DNSQueryFunction,
	options?: SubdomainTakeoverOptions,
): Promise<CheckResult> {
	const timeout = options?.timeout ?? 5000;
	// Default to a no-op fetch that never matches fingerprints if no fetchFn provided
	const fetchFn: FetchFunction = options?.fetchFn ?? (async () => new Response('', { status: 200 }));
	const findings: Finding[] = [];

	// #1201 — which list is being swept. A non-empty caller list is the sweep; if it
	// collapses to nothing usable the check abstains, it never substitutes the built-in
	// names for the caller's (that would answer a question the caller did not ask).
	const callerList = options?.subdomains !== undefined && options.subdomains.length > 0 ? options.subdomains : null;
	const dedupedCaller = callerList ? Array.from(new Set(callerList.map((s) => s.trim()).filter(Boolean))) : [];
	const truncated = dedupedCaller.length > MAX_SUBDOMAINS;
	const explicit = dedupedCaller.slice(0, MAX_SUBDOMAINS);
	// A discovered `www.<domain>` is the built-in `www` under another spelling: sweep it once.
	const builtinFqdns = new Set(KNOWN_SUBDOMAINS.map((label) => `${label}.${domain}`.toLowerCase()));
	const discoveredNames =
		!callerList && options?.discoveredSubdomains
			? Array.from(new Set(options.discoveredSubdomains.map((s) => s.trim()).filter((s) => s !== '' && !builtinFqdns.has(s.toLowerCase()))))
			: [];
	const discovered = discoveredNames.length > 0 ? [...KNOWN_SUBDOMAINS, ...discoveredNames].slice(0, MAX_SUBDOMAINS) : null;
	const subdomainsToScan = callerList ? explicit : (discovered ?? KNOWN_SUBDOMAINS);

	const aRecordCap = options?.aRecordVectorSampleCap;
	// True only when the cap actually cuts the sweep short — a cap ≥ the sweep size
	// checks every subdomain anyway and is not a sample.
	const aRecordVectorSampled = aRecordCap !== undefined && subdomainsToScan.length > aRecordCap;

	// The sweep denominator, computed once and stamped on EVERY finding returned below.
	const sweep: SweepDescriptor = {
		sweptCount: subdomainsToScan.length,
		sweepSource: callerList ? 'caller' : discovered ? 'ct-index' : 'builtin',
		...(callerList ? { requestedCount: callerList.length } : {}),
		...(truncated ? { truncatedTo: MAX_SUBDOMAINS } : {}),
		...(aRecordVectorSampled ? { aRecordVectorSampledTo: aRecordCap } : {}),
		// Stamped whenever the index answered, including when every name it returned is a built-in one.
		...(!callerList && options?.discoveredAvailable !== undefined ? { ctIndexAvailable: options.discoveredAvailable } : {}),
		...(!callerList && !discovered && options?.discoveryFallback ? { ctIndexFallback: options.discoveryFallback } : {}),
	};
	// A caller list that was not fully swept is a partial answer: `partial: true` keeps it
	// out of both `!partial` cache predicates (#900 class).
	const finish = (found: Finding[]): CheckResult => {
		const result = buildCheckResult(
			'subdomain_takeover',
			found.map((f) => ({ ...f, metadata: { ...(f.metadata ?? {}), ...sweep } })),
		);
		return truncated ? { ...result, partial: true } : result;
	};

	if (callerList && explicit.length === 0) {
		return buildNotAssessedResult(
			'subdomain_takeover',
			createFinding(
				'subdomain_takeover',
				'Subdomain takeover not assessed — caller subdomain list unusable',
				'info',
				`The caller supplied ${callerList.length} subdomain entries for ${domain}, but none contained a usable name after trimming whitespace, so nothing was swept. The built-in ${KNOWN_SUBDOMAINS.length}-name list was deliberately not substituted for the caller's list. This is not evidence that the domain is free of dangling CNAMEs — the category is excluded from scoring rather than passed. Re-run with at least one non-blank subdomain, or omit the list to sweep the built-in names.`,
				{
					evidence: ['caller_list_unusable'],
					inconclusive: true,
					errorKind: 'invalid_input',
					reason: 'caller_list_unusable',
					...sweep,
				},
			),
			'error',
		);
	}

	const gate = options?.lookupsBoundedByCaller ? <T>(task: () => Promise<T>) => task() : createGate(LOOKUP_CONCURRENCY);
	const gatedQueryDNS: DNSQueryFunction = (name, type, opts) => gate(() => queryDNS(name, type, opts));
	const withRcode = queryDNS.withRcode;
	if (withRcode) gatedQueryDNS.withRcode = (name, type, opts) => gate(() => withRcode(name, type, opts));
	const rawQueryDNS = options?.rawQueryDNS;
	const gatedRawQueryDNS: RawDNSQueryFunction | undefined =
		rawQueryDNS && ((name, type, dnssecCheck, opts) => gate(() => rawQueryDNS(name, type, dnssecCheck, opts)));

	const outcomes = await Promise.all(
		subdomainsToScan.map(async (subdomain, index) => ({
			subdomain,
			...(await scanSubdomainForTakeoverInternal(
				domain,
				subdomain,
				gatedQueryDNS,
				fetchFn,
				timeout,
				aRecordCap === undefined || index < aRecordCap,
				gatedRawQueryDNS,
			)),
		})),
	);

	for (const outcome of outcomes) {
		findings.push(...outcome.findings);
	}

	// A subdomain counts as measured only when its takeover question was actually answered.
	// Two ways it is not: the CNAME query threw (#948), or a third-party CNAME target's own
	// A query threw (#983) — the latter leaves us knowing the subdomain points at a
	// takeover-prone service and nothing about whether that service still holds the name.
	const unmeasured = outcomes.filter((o) => o.cnameQueryFailed || o.targetResolutionFailed).map((o) => o.subdomain);
	const answeredCount = outcomes.length - unmeasured.length;

	// Names whose lookup failed (a wildcard-suffix target is disclosed separately: a re-run cannot
	// answer it). They make the sweep partial, whatever else it found, and get one grouped note.
	const unchecked = outcomes
		.filter((o) => o.cnameQueryFailed || o.findings.some((f) => f.metadata?.errorKind === 'dns_error'))
		.map((o) => o.subdomain);
	const finishSweep = (found: Finding[]): CheckResult => {
		if (unchecked.length === 0) return finish(found);
		const more = unchecked.length > UNCHECKED_NAMES_SHOWN ? ` and ${unchecked.length - UNCHECKED_NAMES_SHOWN} more` : '';
		const note = createFinding(
			'subdomain_takeover',
			`${unchecked.length} of ${outcomes.length} names were not checked`,
			'info',
			`A DNS lookup failed for ${unchecked.length} of the ${outcomes.length} names swept for ${domain}, so nothing is concluded about them: ${unchecked.slice(0, UNCHECKED_NAMES_SHOWN).join(', ')}${more}. Re-run the check to cover them.`,
			{ inconclusive: true, errorKind: 'dns_error', reason: 'names_not_checked', uncheckedNames: unchecked },
		);
		return { ...finish([...found, note]), partial: true };
	};

	// Any non-`info` finding is real, DNS-derived evidence of a dangling record. It stands
	// on its own regardless of how many sibling probes failed — positive evidence is
	// monotone, so an unmeasured neighbour cannot invalidate it. The one finding that used
	// to reach this guard without being evidence (the thrown CNAME-target path) is now an
	// `info` abstention, so the comment is true as written (#983).
	if (findings.some((f) => f.severity !== 'info')) {
		return finishSweep(findings);
	}

	// Issue #948 — abstain when ZERO swept subdomains answered.
	//
	// Every CNAME query threw, so `getNoTakeoverFinding` below would assert "no subdomain
	// takeover vectors detected" — score 100, passed, and written to the 5-minute cache —
	// for a sweep that never reached a resolver. `checkStatus: 'error'` is what makes the
	// scoring engine EXCLUDE the category (`isCheckMeasured`, scoring/evidence.ts) and what
	// arms scan_domain's transient-zero retry (`shouldRetry` requires `'error'`; a
	// `'timeout'` status is never retried); `partial: true` keeps the non-answer out of the
	// cache. The finding carries `inconclusive` + `errorKind` and deliberately NOT
	// `missingControl` — nothing was measured, so nothing can be claimed absent (#638 law).
	if (answeredCount === 0) {
		// When no lookup failed and every disclosure is a wildcard-suffix one, the targets sit on
		// platforms whose DNS answer cannot show a dangling name; "name resolution" is not the cause.
		const allWildcard =
			!outcomes.some((o) => o.cnameQueryFailed) &&
			findings.length > 0 &&
			findings.every((f) => (f.metadata as { errorKind?: string } | undefined)?.errorKind === 'wildcard_suffix');
		return buildNotAssessedResult(
			'subdomain_takeover',
			createFinding(
				'subdomain_takeover',
				allWildcard
					? 'Subdomain takeover not assessed — every target is on a platform DNS cannot assess'
					: 'Subdomain takeover not assessed — every subdomain probe failed',
				'info',
				allWildcard
					? `No subdomain in the sweep for ${domain} could be assessed by DNS: all ${outcomes.length} point at platforms whose suffix answers made-up names or returns empty answers for live ones, so an absent answer shows nothing. This is not evidence that the domain is free of dangling CNAMEs — the category is excluded from scoring rather than passed. Checking these needs a request to each service itself.`
					: `No subdomain in the sweep for ${domain} was examined: all ${outcomes.length} probes failed, either because the CNAME lookup threw or because a third-party CNAME target could not be resolved. This is not evidence that the domain is free of dangling CNAMEs — the category is excluded from scoring rather than passed. Re-run the check once name resolution is working.`,
				{
					// No `verificationStatus`: the TakeoverVerificationStatus union describes
					// outcomes of a completed probe, and nothing was probed. Matches the Worker
					// wrapper's cut-probe note, which omits it for the same reason.
					evidence: [allWildcard ? 'cname_targets_wildcard_platforms' : 'cname_sweep_failed'],
					inconclusive: true,
					errorKind: allWildcard ? 'wildcard_suffix' : 'dns_error',
					subdomainsUnmeasured: unmeasured,
					...sweep,
				},
			),
			'error',
		);
	}

	// Some probes answered: the clean verdict stands, narrowed to the subdomains that were
	// actually swept so the scope of the claim stays auditable. An inconclusive finding does
	// not suppress it — a subdomain whose target could not be resolved (#983) is disclosed
	// through `subdomainsUnmeasured` exactly like a subdomain whose CNAME query threw, and
	// without this the result would carry only an "it failed" note and no verdict at all.
	if (findings.every((f) => (f.metadata as { inconclusive?: boolean } | undefined)?.inconclusive === true)) {
		const clean = getNoTakeoverFinding(domain, { aRecordVectorSampled, sweep, assessedCount: answeredCount });
		findings.push(
			unmeasured.length > 0
				? { ...clean, metadata: { ...(clean.metadata ?? {}), subdomainsUnmeasured: unmeasured } }
				: clean,
		);
	}

	return finishSweep(findings);
}
