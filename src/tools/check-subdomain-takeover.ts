// SPDX-License-Identifier: BUSL-1.1

/**
 * Subdomain Takeover / Dangling CNAME Detection Tool.
 * Thin wrapper around @blackveil/dns-checks — delegates all logic to the shared package.
 *
 * Post-augments the package result with fetch-budget awareness (issue #674). The
 * package's HTTP fingerprint probe SWALLOWS every transport failure by design — a
 * timeout is not deprovision evidence — so a probe cut short by the per-check fetch
 * budget would silently collapse into the package's clean verdict, "No dangling CNAME
 * records found" (an `info` finding, category → 100, passed). That verdict is a claim
 * of fact about a subdomain we did not finish looking at, which is exactly the
 * "slow became absent" failure the budget must not introduce. When a probe was cut and
 * nothing else was found, the category is EXCLUDED instead (`checkStatus: 'error'` plus
 * an `inconclusive` finding — never `missingControl`).
 */

import { checkSubdomainTakeover as checkSubdomainTakeoverPkg, withRobotsGate } from '@blackveil/dns-checks';
import type { FetchFunction } from '@blackveil/dns-checks';
import { makeQueryDNS } from '../lib/dns-query-adapter';
import type { QueryDnsOptions } from '../lib/dns-types';
import type { CheckResult } from '../lib/scoring';
import { buildCheckResult, createFinding, withVerdict } from '../lib/scoring';
import { HTTPS_TIMEOUT_MS } from '../lib/config';
import { createFetchBudget, type FetchBudget } from '../lib/fetch-budget';
import { getRegistrableDomain } from '../lib/public-suffix';
import { withholdCleanVerdict } from '../lib/unmeasured-result';
import { fetchTakeoverNamesFromCtIndex } from '../lib/takeover-names';

export interface SubdomainTakeoverWrapperOptions {
	/**
	 * Optional explicit subdomain list — passed through to the shared-package
	 * sweeper. When provided, this list (deduped, capped at 1000) is swept
	 * instead of the built-in 15-name KNOWN_SUBDOMAINS. Caller is expected to
	 * source these from a real enumeration (CT logs, brand-audit discovery,
	 * etc.). Only valid hostnames of the checked organisation are swept, see
	 * {@link scopeCallerNames}.
	 */
	subdomains?: readonly string[];
	/**
	 * Wall-clock this check's fetches may collectively spend (issue #674).
	 *
	 * The sweep is DNS-first, but each CNAME that points at a known takeover service
	 * and still resolves costs a further `https://<fqdn>` fingerprint probe carrying the
	 * package's own fixed 4s timeout — issued AFTER two sequential DNS lookups and behind
	 * a robots.txt gate worth up to another 3s on a host nothing else in the scan visits.
	 * Those sum past `scan_domain`'s 8s per-check budget, and when they do `safeCheck`
	 * discards the DNS-derived dangling-CNAME findings that had already been produced —
	 * the ones that carry this category's whole score.
	 *
	 * With a budget the probe is bounded by what the earlier legs left, so the check
	 * returns and reports its dangling CNAMEs. The cost is a fingerprint it could not
	 * confirm, which is recorded rather than silently absorbed — see the module note.
	 *
	 * Absent (every direct `check_subdomain_takeover` call) → unchanged behaviour.
	 */
	budgetMs?: number;
	/**
	 * The BV_CERTSTREAM binding (the owned certificate index). With it, and no explicit
	 * `subdomains`, the sweep also covers up to 100 names the index holds for the domain, in
	 * addition to the 15 built-in ones. Unbound or unanswered → the built-in names alone, and the
	 * headline says so.
	 */
	certstream?: { fetch: typeof fetch };
	certstreamAuthToken?: string;
}

/** True for the robots.txt fetch the gate issues itself, as opposed to a fingerprint probe. */
function isRobotsFetch(url: string): boolean {
	return url.endsWith('/robots.txt');
}

/**
 * The gated fetch handed to the package, plus the flag recording whether a
 * fingerprint probe was cut short by the budget.
 *
 * No budget → literally the expression that shipped before #674, so every direct call
 * and every BSL self-host is unchanged and `cut` can never be set.
 *
 * Budgeted → gate OUTSIDE, observation in the middle, budget INNERMOST: the gate's own
 * `https://<fqdn>/robots.txt` fetch delegates down through the wrapped fetch and is
 * therefore metered too (hoisting the budget outside the gate would leave the 3s leg
 * unbounded — the specific mistake #641 called out on the sibling checks).
 */
function resolveProbeFetch(budget: FetchBudget, budgeted: boolean): { fetchFn: FetchFunction; wasCut: () => boolean } {
	if (!budgeted) return { fetchFn: withRobotsGate(fetch), wasCut: () => false };

	let cut = false;
	const budgetedFetch = budget.wrap((url: string, init?: RequestInit) => fetch(url, init));
	const observingFetch: FetchFunction = async (url, init) => {
		try {
			return await budgetedFetch(url, init);
		} catch (err) {
			// Attribute the failure to the budget by reading the budget's own state rather
			// than the error: `wrap` rejects with a plain `Error` when the deadline has already
			// passed and with an `AbortError` when it passes mid-flight, and the sentinel message
			// is deliberately not exported. `canIssueRequest()` is the same predicate `wrap`
			// applies, so the two can never disagree about where the line sits.
			//
			// Conservative in the right direction: a genuine network error that happens to land
			// with the budget spent is recorded as a cut probe (we exclude rather than claim
			// clean), while a failure with budget remaining is left exactly as the package has
			// always treated it — silent, because a plain timeout is not deprovision evidence.
			if (!isRobotsFetch(url) && !budget.canIssueRequest()) cut = true;
			throw err;
		}
	};
	return { fetchFn: withRobotsGate(observingFetch), wasCut: () => cut };
}

/** The #1201 sweep-descriptor keys the package stamps on every finding it returns. */
const SWEEP_DESCRIPTOR_KEYS = ['sweptCount', 'sweepSource', 'requestedCount', 'truncatedTo', 'aRecordVectorSampledTo', 'ctIndexAvailable', 'ctIndexFallback'] as const;

/**
 * Read the sweep descriptor off the package result's first finding (every finding carries
 * the same one), so the cut-probe note states the denominator too. Absent keys stay absent.
 */
function readSweepDescriptor(result: CheckResult): Record<string, unknown> {
	const meta = (result.findings[0]?.metadata ?? {}) as Record<string, unknown>;
	return Object.fromEntries(SWEEP_DESCRIPTOR_KEYS.filter((key) => meta[key] !== undefined).map((key) => [key, meta[key]]));
}

/**
 * A fingerprint probe was cut short. Record the gap honestly.
 *
 * Two outcomes, because they are two different claims:
 *  - Evidence survived (a dangling CNAME is DNS-derived and untouched by a cut HTTP
 *    probe): keep the result and its score, and append a NON-SCORING `info` note. An
 *    `info` finding carries a 0 penalty, so this can never move a grade.
 *  - Nothing was found: the package's clean verdict would assert an absence drawn from a
 *    measurement that never completed. Exclude the category instead — `checkStatus:
 *    'error'` is what excludes it; the finding carries `inconclusive` + `errorKind` and
 *    deliberately NOT `missingControl`, the contradiction pinned by
 *    test/audits/measured-vs-unmeasured-metadata.audit.test.ts.
 */
function markProbeInconclusive(result: CheckResult, domain: string): CheckResult {
	const sweep = readSweepDescriptor(result);
	const note = createFinding(
		'subdomain_takeover',
		'Takeover fingerprint probe did not complete',
		'info',
		`At least one HTTP fingerprint probe for ${domain} was cut short by this check's time budget, so the CNAME target it addressed was verified as neither deprovisioned nor healthy. ` +
			`Re-run check_subdomain_takeover directly (no scan-level per-check budget) to complete the probe.`,
		{ inconclusive: true, errorKind: 'timeout', ...sweep },
	);

	// Any non-`info` finding is real, measured evidence (the package only emits
	// medium/high for dangling or fingerprinted CNAMEs), so the result stands.
	if (result.findings.some((f) => f.severity !== 'info')) {
		return { ...result, findings: [...result.findings, note] };
	}
	const unchecked = result.findings.filter((f) => f.metadata?.reason === 'names_not_checked');

	// All-`info` means the sweep found nothing, i.e. the only finding is the package's
	// clean "No dangling CNAME records found". Dropping it is the point: keeping it would
	// re-assert the very claim the cut probe cannot support.
	//
	// `partial: true`: a budget cut is transient by definition (the note above tells the
	// caller to re-run), so the non-answer must not be served from the 5-minute per-check
	// cache — both cache predicates are `!partial` (#900 class).
	return withVerdict({ ...buildCheckResult('subdomain_takeover', [...unchecked, note]), score: 0, passed: false, checkStatus: 'error', partial: true });
}

/**
 * Cap on how many swept subdomains carry the #973 A/AAAA-only takeover vector when this
 * check runs INSIDE `scan_domain` (identified by `options.budgetMs` being set — see
 * below). Each vector-checked host adds at least one DNS query (A, plus AAAA only when
 * A comes back empty — see the package). The default 15-name `KNOWN_SUBDOMAINS` sweep
 * has no CNAME on any host in `test/hot-path-concurrency.perf.spec.ts`'s fixture, so
 * checking the vector on all 15 pushed the scan's total DoH fetch count from 121 to 151
 * — over the shared `<125` dedup-guard ceiling that bounds the whole scan, not just this
 * check. Capping the vector to the first N swept subdomains keeps the addition small and
 * bounded regardless of how many hosts in the sweep lack a CNAME.
 *
 * A direct `check_subdomain_takeover` call (no `budgetMs`) is NOT capped: the shared
 * scan-level ceiling does not apply outside `scan_domain`, so the full sweep stands.
 */
const SCAN_A_RECORD_VECTOR_SAMPLE_CAP = 2;

/** One DNS label as used in host and service names (underscore allowed: `_dmarc`, `_domainkey`). */
const NAME_LABEL = /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/i;

/** ASCII form of an internationalised name, or `null` when it has none. */
function toAsciiName(name: string): string | null {
	return URL.parse(`https://${name}`)?.hostname ?? null;
}

/**
 * The hostname a caller's entry stands for, or `null` when it is not one. The package turns each entry
 * into `https://<entry>/`, so a port, path, query, credential or address must never get through.
 */
function callerHostname(domain: string, entry: string): string | null {
	const bare = entry.replace(/^\*\./, '').replace(/\.$/, '');
	if (/[\u0000-\u0020/\\:?#@%]/.test(bare)) return null;
	const ascii = /^[\u0021-\u007e]+$/.test(bare) ? bare : toAsciiName(bare);
	if (!ascii) return null;
	const fqdn = ascii.includes('.') ? ascii : `${ascii}.${domain}`;
	return fqdn.length <= 253 && fqdn.split('.').every((label) => NAME_LABEL.test(label)) ? fqdn : null;
}

/**
 * Split a caller's list into the names to sweep and a count of the ones refused.
 *
 * A name is swept only when it is a valid hostname with the same registrable domain as `domain`. The
 * result is a verdict about `domain`, and the limit on distinct domains counts `domain` alone, so a list
 * of unrelated hosts would both misattribute findings and sweep hosts nobody was counted for. Comparing
 * registrable domains (not "ends with `domain`") also refuses everything when `domain` is a public suffix.
 */
function scopeCallerNames(domain: string, entries: readonly string[]): { names: string[]; refused: number } {
	const owner = getRegistrableDomain(domain);
	const names: string[] = [];
	let refused = 0;
	for (const entry of entries) {
		const trimmed = entry.trim();
		if (trimmed === '') continue;
		const fqdn = callerHostname(domain, trimmed);
		if (owner !== null && fqdn !== null && getRegistrableDomain(fqdn) === owner) names.push(fqdn);
		else refused++;
	}
	return { names, refused };
}

const refusedNamesText = (domain: string, refused: number): string =>
	`${refused} of the supplied names ${refused === 1 ? 'was' : 'were'} not swept because ${refused === 1 ? 'it is' : 'they are'} not a hostname under the same registered domain as ${domain}. Nothing is concluded about ${refused === 1 ? 'it' : 'them'}. Check names of another domain in a separate call with that domain.`;

/** No supplied name could be swept. The built-in names are not substituted: that would answer a different question. */
function callerListOutOfScope(domain: string, requestedCount: number, refused: number): CheckResult {
	return withVerdict({
		...buildCheckResult('subdomain_takeover', [
			createFinding('subdomain_takeover', 'Subdomain takeover not assessed: no supplied name belongs to this domain', 'info', refusedNamesText(domain, refused), {
				inconclusive: true,
				errorKind: 'invalid_input',
				reason: 'caller_list_out_of_scope',
				sweptCount: 0,
				sweepSource: 'caller',
				requestedCount,
				refusedCount: refused,
			}),
		]),
		score: 0,
		passed: false,
		checkStatus: 'error',
		partial: true,
	});
}

/** State on every finding how many names were refused, and mark the sweep as partial. */
function discloseRefusedNames(result: CheckResult, domain: string, requestedCount: number, refused: number): CheckResult {
	if (refused === 0) return result;
	const note = createFinding('subdomain_takeover', 'Some supplied names were not swept', 'info', refusedNamesText(domain, refused), readSweepDescriptor(result));
	const findings = [...result.findings, note].map((finding) => ({
		...finding,
		metadata: { ...finding.metadata, requestedCount, refusedCount: refused },
	}));
	return { ...result, findings, partial: true };
}

/**
 * Check for dangling CNAME records and provider-deprovisioned takeover
 * fingerprints. Default surface: 15 hardcoded "known" subdomain names. Pass
 * `subdomains` to sweep a real enumeration instead.
 */
export async function checkSubdomainTakeover(
	domain: string,
	dnsOptions?: QueryDnsOptions,
	options?: SubdomainTakeoverWrapperOptions,
): Promise<CheckResult> {
	// The clock starts before the DNS sweep on purpose: the deadline being enforced is
	// "return before `safeCheck` kills this check", which is absolute, not a per-fetch
	// allowance. Whatever the DNS legs spend is what the fingerprint probes do not get.
	const budget = createFetchBudget(options?.budgetMs);
	const budgeted = options?.budgetMs !== undefined;
	const { fetchFn, wasCut } = resolveProbeFetch(budget, budgeted);

	// An explicit list is the caller's own question; discovery only widens the default sweep.
	const requested = options?.subdomains ?? [];
	const hasExplicit = requested.length > 0;
	const { names, refused } = scopeCallerNames(domain, requested);
	if (refused > 0 && names.length === 0) return callerListOutOfScope(domain, requested.length, refused);
	const lookup = hasExplicit ? null : await fetchTakeoverNamesFromCtIndex(domain, options?.certstream, options?.certstreamAuthToken);

	const result = (await checkSubdomainTakeoverPkg(domain, makeQueryDNS(dnsOptions), {
		timeout: dnsOptions?.timeoutMs ?? HTTPS_TIMEOUT_MS,
		fetchFn,
		// Inside a scan the shared DNS pool already limits lookups, and the check runs against a time budget.
		lookupsBoundedByCaller: budgeted || dnsOptions?.dnsSemaphore !== undefined,
		// All-blank lists go through unchanged: the package reports them as unusable.
		...(hasExplicit ? { subdomains: names.length > 0 ? names : requested } : {}),
		...(lookup?.sample ? { discoveredSubdomains: lookup.sample.names, discoveredAvailable: lookup.sample.available } : {}),
		...(lookup?.fallback ? { discoveryFallback: lookup.fallback } : {}),
		...(budgeted ? { aRecordVectorSampleCap: SCAN_A_RECORD_VECTOR_SAMPLE_CAP } : {}),
	})) as CheckResult;

	const disclosed = discloseRefusedNames(wasCut() ? markProbeInconclusive(result, domain) : result, domain, requested.length, refused);
	// A direct sweep that missed names is not clean. The scan path keeps its verdict: the scan
	// reports partial categories itself.
	return !budgeted && disclosed.partial ? withholdCleanVerdict(disclosed) : disclosed;
}
