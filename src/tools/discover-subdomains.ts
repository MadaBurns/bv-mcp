// SPDX-License-Identifier: BUSL-1.1
// bv-oversize-ok: single-tool file — CT enumeration + multi-source failover +
// last-known-good resilience + output formatting for discover_subdomains are
// one cohesive responsibility; the pure helpers already sit below the exports.

/**
 * Subdomain Discovery tool.
 * Queries Certificate Transparency logs to discover subdomains that have had
 * certificates issued. Reveals shadow IT, forgotten services, and unauthorized
 * certificate issuance.
 *
 * Source resilience (a CT outage must not read as "no subdomains"):
 *   0. fresh KV cache hit, returned marked `cached` — no upstream call at all,
 *      because a recent enumeration is the answer rather than a fallback and
 *      re-querying only spends scarce provider quota, then
 *   1. bv-certstream-worker binding (fast, cached) when present, then
 *   2. direct public sources in order — CertSpotter → crt.sh — each with a
 *      bounded retry and a per-source `ct_source` health log (a public-suffix
 *      apex such as `govt.nz` skips Certspotter entirely — it refuses that
 *      input class categorically — and gives crt.sh the full budget, #1004),
 *      then
 *   3. last-known-good KV cache, returned marked `stale` with its age.
 * Only when all of the above are exhausted do we report `sourceUnavailable`.
 * Steps 0 and 3 read the SAME entry; only its age decides which job it does.
 *
 * COMPLETENESS HONESTY (this is a SAMPLE, never an inventory):
 * The result carries a `coverage` record whose `basis` is the literal
 * `'ct-sample'` — there is no value meaning "complete inventory", by design.
 * The former `enumerationComplete` boolean is GONE: its narrow per-source truth
 * now lives on as `sourceIndexExhausted`, a name that cannot be misread. See
 * `src/lib/ct-coverage.ts` for the measured evidence (bnz.co.nz, 2026-07-27:
 * 165 names + `enumerationComplete: true` against 420 in crt.sh's unfiltered
 * history, four of the missing ones resolving to live production IPs).
 */

import type { OutputFormat } from '../handlers/tool-args';
import { cacheGet, cacheSet } from '../lib/cache';
import type { CtCoverage, CtSourceAttempt, CtSourceOutcome, OwnedIndexCoverage } from '../lib/ct-coverage';
import { buildCtCoverage, formatCoverageLine, isoOrUndefined, ownedIndexIsPartial, parseOwnedIndexCoverage } from '../lib/ct-coverage';
import { logEvent } from '../lib/log';
import { sanitizeOutputText } from '../lib/output-sanitize';
import { isPublicSuffixApex } from '../lib/public-suffix';
import { disposeUnreadResponseBody, readTextResponseCappedDetailed, readJsonResponseCapped } from '../lib/response-body';
import { certstreamHeaders } from '../lib/certstream-headers';
import { readCtIndexFault } from '../lib/ct-index-fault';

/**
 * Synchronous handler budget for `discover_subdomains` (ms).
 *
 * The MCP handler enforces a hard 28s wall-clock guillotine on each tool call
 * (`TOOL_CALL_TIMEOUT_MS`). A cold request can paginate the owned index,
 * paginate CertSpotter and still need crt.sh. The handler passes this budget as `deadlineMs` so
 * the orchestrator can short-circuit between stages and return the best
 * partial result before the outer race kills it.
 *
 * Sized at 24_000 to leave ~4s of headroom under the 28s guillotine for
 * formatting / log emission / handler overhead.
 *
 * Mirror of the fix shipped for `discover_brand_domains` (PR #236).
 */
export const DISCOVER_SUBDOMAINS_SYNC_BUDGET_MS = 24_000;

/**
 * Per-ATTEMPT timeout for the Certspotter fallback (ms) — this bounds the whole
 * paginated run, not one page: `queryDirectSources` composes ONE abort signal per
 * source attempt and threads it through every page fetch.
 *
 * Sized against {@link MAX_CT_PAGES}: 8 pages at the measured ~1.5s/page is ~12s,
 * so 8s (the pre-pagination value, set when this was a single request) would have
 * aborted mid-run around page 5 and silently capped recall — the exact under-
 * delivery this pagination work exists to remove. 14s fits the full 8 pages with
 * headroom.
 *
 * This does NOT risk the ~24s handler budget: {@link CERTSPOTTER_PAGE_BUDGET_MS}
 * is re-checked against the caller's real deadline before every page after the
 * first, so a slow owned index request still clamps pagination — the
 * caller's budget stays authoritative and the stop is non-fatal (pages already
 * read are kept, `enumerationComplete: false`).
 */
export const CERTSPOTTER_TIMEOUT_MS = 14_000;

/**
 * Slack left over after crt.sh and a FULL Certspotter attempt have both been
 * budgeted for, covering the work that is not a CT fetch: the fresh-cache read,
 * the certstream fast-path check, JSON parsing of a multi-MB crt.sh body, and
 * the ~500ms retry backoff.
 *
 * Without it the two per-source timeouts sum to exactly the handler budget, and
 * `hasBudgetFor(CERTSPOTTER_TIMEOUT_MS)` — an all-or-nothing gate — is then false
 * for ANY non-zero elapsed time, which is every real call.
 */
export const CT_FAILOVER_HEADROOM_MS = 2_000;

/**
 * Per-attempt timeout for the crt.sh CT source (ms).
 *
 * ⚠️ DERIVED, not chosen: it is whatever the handler budget has left once a full
 * Certspotter attempt and {@link CT_FAILOVER_HEADROOM_MS} are reserved. This is
 * the fix for #738 item 3. It was a hardcoded 10_000, which made the Certspotter
 * fallback STRUCTURALLY UNREACHABLE whenever crt.sh consumed its whole timeout:
 * `queryDirectSources` refuses to start a source it cannot finish
 * (`hasBudgetFor(options, source.timeoutMs)`), and 24_000 − 10_000 = 14_000 is
 * exactly `CERTSPOTTER_TIMEOUT_MS`, so the gate failed on every real call.
 * Measured live on v3.58.0: `crtsh=timeout, certspotter=not-consulted` for both
 * `meta.com` and `anthropic.com` — while Certspotter answered `anthropic.com`
 * directly in HTTP 200 / 43 KB. The multi-source failover built in #573 was inert
 * in exactly the scenario it exists for.
 *
 * The trade is deliberate: a cold crt.sh query that would have landed between 8s
 * and 10s is now abandoned in favour of actually asking the second source. Nothing
 * here is scored — `discover_subdomains` is not a `scan_domain` category and emits
 * no `CheckResult`/findings — so this moves recall, never a grade.
 *
 * Pinned by `test/discover-subdomains-failover-budget.spec.ts`.
 */
export const CT_SOURCE_TIMEOUT_MS = DISCOVER_SUBDOMAINS_SYNC_BUDGET_MS - CERTSPOTTER_TIMEOUT_MS - CT_FAILOVER_HEADROOM_MS;

/**
 * Per-attempt timeout for crt.sh when the requested apex is itself a public
 * suffix (an ICANN eTLD such as `govt.nz`, `co.nz` — see
 * {@link isPublicSuffixApex}), #1004.
 *
 * CertSpotter refuses EVERY query for this input class with a categorical,
 * deterministic `not_allowed_by_plan` 403 (measured 2026-09-14, 0.65s) — so
 * `queryDirectSources` never spends a fetch on it for a PSL apex, and none of
 * {@link CERTSPOTTER_TIMEOUT_MS}'s reservation is needed. crt.sh gets the
 * whole synchronous budget instead, minus only {@link CT_FAILOVER_HEADROOM_MS}
 * for the non-CT work described there.
 *
 * Without this, {@link CT_SOURCE_TIMEOUT_MS} (8s) reserves 16s for a provider
 * that will refuse the query in under a second — and a warm crt.sh query for a
 * large PSL apex (measured ~8.3s for `govt.nz`) misses its own slot, producing
 * a false `sourceUnavailable` while crt.sh was in fact up and answering.
 */
export const CT_SOURCE_TIMEOUT_MS_PSL_APEX = DISCOVER_SUBDOMAINS_SYNC_BUDGET_MS - CT_FAILOVER_HEADROOM_MS;

/**
 * Retry PASSES over the whole source list on a transient outcome (timeout / 5xx
 * / network). A pass retries sources only after every source has been tried once.
 * One retry is enough to ride out a single cold-query blip on crt.sh (Postgres-
 * backed, frequently slow) without blowing the synchronous budget — every
 * attempt is still gated by the caller's `deadlineMs`.
 */
const CT_SOURCE_MAX_RETRIES = 1;

/** Backoff before a same-source retry (ms). */
const CT_SOURCE_RETRY_BACKOFF_MS = 500;

/** Maximum bytes accepted from a direct public CT source response. */
const CT_SOURCE_MAX_BODY_BYTES = 5 * 1024 * 1024;

/**
 * Maximum bytes read from a REFUSAL body (HTTP 403) to look for the provider's
 * own restriction code. Deliberately tiny and separate from
 * {@link CT_SOURCE_MAX_BODY_BYTES}: the measured body is ~230 bytes of JSON, and
 * the only thing wanted from it is a short `code`. An over-cap body fails closed
 * to `access_denied` — a refusal we cannot read is a refusal whose reason we did
 * not establish, never a licence to assume one.
 */
const CT_REFUSAL_BODY_MAX_BYTES = 4 * 1024;

/**
 * Machine-readable restriction codes a CT provider may declare in a 403 body.
 *
 * MEASURED ONLY — extend this when a provider's code has actually been observed,
 * never on a guess. Anything outside this set (or any body we cannot parse
 * inside {@link CT_REFUSAL_BODY_MAX_BYTES}) stays `access_denied`, which claims
 * nothing about why. Measured 2026-09-14: CertSpotter returns
 * `not_allowed_by_plan` when the queried name is one its plan will not search.
 */
const CT_DECLARED_RESTRICTION_CODES: ReadonlySet<string> = new Set(['not_allowed_by_plan']);

/**
 * Last-known-good cache key prefix + TTL for the resilience fallback.
 *
 * A successful enumeration is written here; when EVERY live CT source fails we
 * re-serve it (marked `stale`) rather than returning nothing. TTL is a week so
 * the net survives a multi-hour (or multi-day) upstream outage — a week-old
 * subdomain list flagged stale is far more useful to a security caller than an
 * empty "source unavailable". Distinct from the certstream worker's own short
 * fast-path cache: this layer exists precisely for when that worker (or its
 * sources) is unreachable.
 */
const SUBDOMAIN_LKG_KEY_PREFIX = 'cache:subdomains-lkg:';
const SUBDOMAIN_LKG_TTL_SECONDS = 7 * 24 * 60 * 60;

/**
 * Shared Certspotter cooldown. The unauthenticated quota is shared across every
 * domain scanned by this Worker, so a 429 is source state rather than a property
 * of the current domain. Persisting the deadline in the existing resilience KV
 * prevents the next request from extending the same lockout. Retry-After remains
 * authoritative; the fallback covers providers that omit it.
 */
const CT_SOURCE_COOLDOWN_KEY_PREFIX = 'cooldown:ct-source:';
const CT_SOURCE_DEFAULT_COOLDOWN_SECONDS = 5 * 60;
const CT_SOURCE_MAX_COOLDOWN_SECONDS = 60 * 60;

/**
 * Fresh-read window: how long a cached enumeration is served DIRECTLY, with no
 * live CT query at all.
 *
 * The same KV entry backs two different jobs. Beyond this window it is only an
 * outage net (served `stale`, above). Inside it, a result covering the
 * configured index saves a repeat query against the same providers.
 *
 * Why this matters more than it looks: CertSpotter's free "Small" tier meters
 * full-domain queries (`include_subdomains=true`) at **10 per HOUR per account**,
 * and that account is shared with bv2-certstream, which already consumes ~6/hr
 * on its 10-minute cron. Before this window existed, every repeat scan of the
 * same domain spent one of the remaining ~4 — so a handful of re-scans could
 * exhaust discovery for the whole estate while returning identical data.
 *
 * The window was one hour until an hourly sweep of about twenty domains was seen
 * (2026-12) to arrive just as each entry expired, sending every sweep to the live
 * sources, where one timed out and the other rate-limited. Six hours cuts those
 * live reads about sixfold. CT logs lag issuance by minutes to hours (a CA's SCT
 * merge delay), so the cost is an answer that can be a few hours older. `force_refresh`
 * bypasses this entirely for a caller that needs a guaranteed-live read, and the
 * outage fallback is unaffected.
 */
const SUBDOMAIN_FRESH_TTL_SECONDS = 6 * 60 * 60;

/**
 * Maximum subdomains carried in the STRUCTURED result (CT logs can contain
 * thousands).
 *
 * Raised 100 → 500 for issue #573. The list is sorted `lastSeen` DESCENDING
 * before the cap is applied, so a 100-name cap does not truncate randomly — it
 * truncates the long-lived production hosts that renew infrequently while
 * keeping recently-issued throwaways. On a real bank's estate that dropped
 * `internetbanking`, `payonline`, `mybnz` and kept `test-fc1` / `m.www.sandbox`.
 * 500 covers the overwhelming majority of real estates; whatever it still cuts
 * is now reported explicitly via {@link SubdomainDiscoveryResult.truncated}.
 */
const MAX_SUBDOMAINS = 500;

/**
 * Maximum subdomains RENDERED into the human/LLM-readable text.
 *
 * Deliberately far below {@link MAX_SUBDOMAINS}: `formatFull` emits ~4 lines per
 * host, so 500 hosts is ~100KB of prose that would swamp an LLM context window
 * for no analytical gain. The full list stays available in `structuredContent`;
 * the text says honestly how many it is not showing.
 */
const MAX_RENDERED_SUBDOMAINS = 100;

/**
 * Cap on per-NAME issue rows emitted for a single issue type.
 *
 * The derived COUNTS (`wildcardCerts` / `expiredCerts`) are always whole-set —
 * only the enumerated rows are bounded, with a roll-up row naming the
 * remainder. Without this a 500-name estate could emit 500 issue rows.
 */
const MAX_PER_NAME_ISSUES = 25;

/**
 * Maximum Certspotter pages followed per attempt.
 *
 * Certspotter paginates at 100 issuances and ignores `&limit=` without an API
 * key, so following `Link: <…>; rel="next"` via `&after=<last id>` is the only
 * lever on recall. Measured ~1.5s/page unauthenticated; 8 pages is ~800
 * issuances, more than any realistic estate.
 *
 * TWO INDEPENDENT BOUNDS apply, and the page counter is NOT the binding one in
 * practice — {@link CERTSPOTTER_TIMEOUT_MS} is a single abort signal composed
 * ONCE per source attempt (see `queryDirectSources`), so it caps the WHOLE
 * paginated run, not each page. It is sized to fit `MAX_CT_PAGES` at the
 * measured per-page cost with headroom; if either constant moves, re-check that
 * `MAX_CT_PAGES * ~1.5s` still fits inside it, or pagination will silently stop
 * early. The per-page {@link CERTSPOTTER_PAGE_BUDGET_MS} check additionally
 * yields to the caller's synchronous deadline. Both stop paths are non-fatal:
 * pages already read are kept and `enumerationComplete: false` is reported.
 */
const MAX_CT_PAGES = 8;

/**
 * Budget an additional Certspotter page must fit inside before it is started.
 * Measured page cost is ~1.5s; 2s carries headroom without letting the page
 * loop erode the ~24s handler budget. The caller's `deadlineMs` stays
 * authoritative — see {@link hasBudgetFor}.
 */
const CERTSPOTTER_PAGE_BUDGET_MS = 2_000;

/** Common subdomain prefixes that are expected infrastructure. */
const COMMON_SUBDOMAINS = new Set([
	'www',
	'api',
	'mail',
	'smtp',
	'imap',
	'pop',
	'pop3',
	'ftp',
	'ns',
	'ns1',
	'ns2',
	'ns3',
	'ns4',
	'dns',
	'mx',
	'mx1',
	'mx2',
	'webmail',
	'vpn',
	'remote',
	'cdn',
	'static',
	'assets',
	'img',
	'images',
	'media',
	'docs',
	'help',
	'support',
	'admin',
	'portal',
	'login',
	'sso',
	'auth',
	'app',
	'dashboard',
	'status',
	'blog',
	'shop',
	'store',
	'dev',
	'staging',
	'test',
	'beta',
]);

/** Threshold for flagging many issuers. */
const MANY_ISSUERS_THRESHOLD = 3;

/** A single crt.sh JSON response entry. */
interface CrtShEntry {
	/** Optional full-name issuance data retained for SAN discovery; never an ownership verdict. */
	sanIssuance?: { tbsSha256: unknown; dnsNames: unknown };
	name_value: string;
	issuer_name: string;
	not_before: string;
	not_after: string;
}

/** A discovered subdomain with certificate metadata. */
export interface DiscoveredSubdomain {
	/** Folded wildcard base. The index cannot prove a separate exact SAN. */
	wildcardBase?: boolean;
	notAfter?: string;
	subdomain: string;
	firstSeen: string;
	lastSeen: string;
	issuer: string;
	certCount: number;
	isWildcard: boolean;
	isExpired: boolean;
}

/** An issue detected during subdomain discovery. */
export interface SubdomainIssue {
	type:
		| 'expired_subdomain'
		| 'wildcard_exposure'
		| 'many_issuers'
		| 'recent_issuance'
		| 'shadow_subdomain'
		| 'unconfirmed_zero'
		/**
		 * Always emitted on a non-empty result. Structured consumers that read
		 * ONLY `issues[]` — the same class the `unconfirmed_zero` issue was added
		 * for — would otherwise see a clean list of hosts with nothing telling
		 * them it is a floor, not an inventory.
		 */
		| 'ct_sample_not_inventory';
	severity: 'high' | 'medium' | 'low' | 'info';
	detail: string;
}

/** Full subdomain discovery result. */
export interface SubdomainDiscoveryResult {
	domain: string;
	totalSubdomains: number;
	totalCertificates: number;
	subdomains: DiscoveredSubdomain[];
	wildcardCerts: number;
	expiredCerts: number;
	uniqueIssuers: string[];
	issues: SubdomainIssue[];
	/**
	 * True when the Certificate Transparency source could not be queried (e.g.
	 * crt.sh returned a non-OK status or the request failed). Distinguishes a
	 * lookup failure from a successful query that genuinely found no subdomains.
	 */
	sourceUnavailable?: boolean;
	/**
	 * True when the synchronous budget tripped mid-pipeline and one or more
	 * downstream stages were skipped. Earlier stages that succeeded are kept.
	 */
	partial?: boolean;
	/**
	 * True when this result was served from the last-known-good cache because
	 * every live CT source was unreachable. The data is a prior successful
	 * enumeration, NOT a fresh answer — pair with {@link cacheAgeMinutes} to
	 * judge freshness. `sourceUnavailable` stays false here (we DO have data).
	 */
	stale?: boolean;
	/**
	 * True when this result was served from a cache entry that is still inside the
	 * fresh-read window ({@link SUBDOMAIN_FRESH_TTL_SECONDS}) — no live CT source
	 * was consulted on this call, and none needed to be.
	 *
	 * DISTINCT from {@link stale} on purpose. `stale` means "every live source was
	 * unreachable and this is the best we have", i.e. a degraded answer a consumer
	 * may want to warn about. `cached` is a healthy hit on current data. Folding
	 * the two into one boolean would make every quota-saving hit read as an
	 * outage — the same class of mistake as reporting an unmeasured signal as a
	 * measured `false`. Pair with {@link cacheAgeMinutes} to judge freshness, and
	 * note {@link coverage} describes the call that CACHED the data, not this one.
	 */
	cached?: boolean;
	/** Age of a `stale` or `cached` result in whole minutes since it was cached. */
	cacheAgeMinutes?: number;
	/**
	 * True when this result is NOT the whole story — either the returned
	 * {@link subdomains} array is a strict subset of what was enumerated
	 * (`returned < totalSubdomains`, the {@link MAX_SUBDOMAINS} cap), or the
	 * source's own index was not read to the end ({@link sourceIndexExhausted}
	 * false). A security caller that sweeps only `subdomains` MUST branch on
	 * this: before #573 the cap was silent and the tool read as authoritative.
	 *
	 * NOTE the asymmetry, and it is deliberate: `truncated: false` does NOT mean
	 * "you have the estate". It means nothing was dropped BETWEEN the source and
	 * you. What the source itself could never see is {@link coverage}'s job.
	 */
	truncated?: boolean;
	/** How many entries the {@link subdomains} array actually carries. */
	returned?: number;
	/** Which CT source(s) contributed names, e.g. `['crtsh']`, `['certspotter']`. */
	sources?: string[];
	/**
	 * True when we read the contributing source's index to the end: every page
	 * followed, no upstream truncation flag, no entry-cap applied. False means
	 * `totalSubdomains` is a FLOOR even relative to that ONE source.
	 *
	 * REPLACES the former `enumerationComplete`. Same narrow truth, a name that
	 * cannot be misread: exhausting one source's index is not enumerating an
	 * estate. Measured 2026-07-27, bnz.co.nz returned `enumerationComplete: true`
	 * on 165 names while crt.sh's unfiltered history held 420, four of the
	 * missing ones resolving to live production IPs. See {@link coverage} and
	 * `src/lib/ct-coverage.ts` for the full rationale.
	 */
	sourceIndexExhausted?: boolean;
	/**
	 * What was actually looked at, and what that could possibly have seen. Always
	 * populated by every production path in this module; optional only so that
	 * hand-built fixtures in unrelated suites still typecheck.
	 *
	 * Its `basis` is the literal `'ct-sample'` — a one-member union, so there is
	 * no value a consumer can read as "complete inventory".
	 */
	coverage?: CtCoverage;
	/**
	 * Whether {@link totalSubdomains} is what this tool can normally see, or a
	 * FLOOR from a run whose recall was cut (#866).
	 *
	 *  - `'sample'` — every source consulted on this call answered and was read
	 *    to the end of its index. Still a CT sample (see {@link coverage}), never
	 *    an inventory — but it is the tool's normal reach.
	 *  - `'floor'`  — recall on THIS call fell below that: a source was asked and
	 *    failed, a contributing index was not read to the end, the budget
	 *    tripped, or the data is a stale re-serve. `totalSubdomains` is then a
	 *    floor even of what this tool normally sees, and
	 *    {@link minSubdomainsObserved} is present.
	 *
	 * Deliberately NOT derived from `coverage.degraded`, which is true on every
	 * run (the direct ladder is CertSpotter → crt.sh-as-fallback, so a healthy
	 * CertSpotter answer leaves crt.sh `notConsulted`) and therefore
	 * cannot discriminate. Measured 2026-08-31 (anthropic.com): crt.sh
	 * `http_error`, Certspotter the only contributor with its recent-window index
	 * exhausted — and `totalSubdomains: 107` shipped shaped exactly like a
	 * complete count, the caveat living only in `coverage.caveat` and an `info`
	 * issue.
	 *
	 * Optional only so hand-built fixtures typecheck; every production path sets
	 * it, and the formatter derives it when absent.
	 */
	countBasis?: SubdomainCountBasis;
	/**
	 * Present ONLY when {@link countBasis} is `'floor'` — its PRESENCE is the
	 * shape signal a consumer keys on. Numerically equal to
	 * {@link totalSubdomains}, which is kept so no existing reader breaks.
	 */
	minSubdomainsObserved?: number;
	/**
	 * {@link totalSubdomains} minus wildcard patterns and inferred bases: names that can resolve
	 * to a host. A wildcard (`*.example.com`) is a PATTERN — a certificate
	 * observation, not a subdomain — and a prior sweep measured wildcards plus
	 * dead-but-certificated hosts inflating CT counts ~1.6× over live estate.
	 */
	concreteSubdomains?: number;
	/** Folded wildcard bases without independent evidence of a concrete name. */
	wildcardBases?: number;
}

/** See {@link SubdomainDiscoveryResult.countBasis}. */
export type SubdomainCountBasis = 'sample' | 'floor';

/** The members {@link countBasisFor} reads. */
type CountBasisInputs = Pick<SubdomainDiscoveryResult, 'coverage' | 'sourceIndexExhausted' | 'partial' | 'stale' | 'sourceUnavailable'>;

/** A per-source outcome meaning the source was asked and did NOT answer. */
function sourceFailed(outcome: CtSourceOutcome): boolean {
	return outcome !== 'ok' && outcome !== 'empty';
}

/**
 * Decide whether a result's count is the tool's normal reach or a floor. Pure;
 * exported so a renderer of an older payload (no `countBasis`) can derive it.
 *
 * `empty` is NOT a failure: a source that answered "nothing" was read, so its
 * silence does not cut recall the way an `http_error`/`timeout`/`rate_limited`
 * does.
 */
export function countBasisFor(r: CountBasisInputs): SubdomainCountBasis {
	if (r.partial || r.stale || r.sourceUnavailable) return 'floor';
	if (r.sourceIndexExhausted === false) return 'floor';
	if (r.coverage?.perSource.some((s) => sourceFailed(s.outcome))) return 'floor';
	return 'sample';
}

/** The count-contract members (#866) for a result being built. */
function countContract(
	total: number,
	wildcardCerts: number,
	basis: SubdomainCountBasis,
	wildcardBases = 0,
): { countBasis: SubdomainCountBasis; wildcardBases?: number; concreteSubdomains: number; minSubdomainsObserved?: number } {
	return {
		countBasis: basis,
		concreteSubdomains: Math.max(0, total - wildcardCerts - wildcardBases),
		...(wildcardBases ? { wildcardBases } : {}),
		...(basis === 'floor' ? { minSubdomainsObserved: total } : {}),
	};
}

/**
 * Re-derive the count contract on a finished result. Used by the cache
 * re-serve paths, where the stored contract described the CACHING call: a
 * healthy enumeration re-served `stale` is a floor NOW, and an entry written
 * before this contract existed has no contract at all. Also lifts the stored
 * sample caveat to `low` when the re-serve is a floor.
 */
function withCountContract(result: SubdomainDiscoveryResult): SubdomainDiscoveryResult {
	const { minSubdomainsObserved: _min, ...rest } = result;
	const basis = countBasisFor(result);
	const issues = basis === 'floor' ? refloorCaveat(rest, basis) : rest.issues;
	return { ...rest, issues, ...countContract(result.totalSubdomains, result.wildcardCerts, basis, result.wildcardBases) };
}

/**
 * Regenerate the standing caveat for a result that has BECOME a floor after it
 * was built (the stale re-serve). Only flipping `severity` would re-serve the
 * healthy sample wording under a `[LOW]` tag — the #866 shape (degraded count,
 * healthy prose) reintroduced on a different path. The text is rebuilt from the
 * stored coverage and names staleness as the reason when that is what forced
 * the floor; without a coverage record (a pre-contract entry) the caveat is
 * rebuilt with a synthetic one so the wording is still honest.
 */
function refloorCaveat(result: Omit<SubdomainDiscoveryResult, 'minSubdomainsObserved'>, basis: SubdomainCountBasis): SubdomainIssue[] {
	if (result.totalSubdomains === 0) return result.issues;
	const coverage = result.coverage ?? buildCtCoverage(attemptsFromSources(result.sources, result.sourceIndexExhausted ?? true));
	// Short on purpose: it must fit beside the lead under the 200-char compact cap.
	const why = result.stale ? ' Served STALE from cache: no live CT source answered this call.' : undefined;
	const caveat = sampleCaveatIssue(coverage, result.totalSubdomains, result.wildcardCerts, basis, why, result.wildcardBases);
	const others = result.issues.filter((i) => i.type !== 'ct_sample_not_inventory');
	return [caveat, ...others];
}

/** Provenance/completeness metadata threaded from a source into the result builders. */
interface EnumerationMeta {
	sources?: string[];
	sourceIndexExhausted?: boolean;
	/** Per-source attempt log; folded into {@link SubdomainDiscoveryResult.coverage}. */
	attempts?: CtSourceAttempt[];
	/**
	 * Names from a source that carries no per-certificate records (the owned CT
	 * index's name list, a last-known-good cache). Merged into the entry-derived
	 * set under the same domain filter; a name already seen with certificate data
	 * keeps that data. Any timing metadata the source did give rides along, so the
	 * display sort, the return cap and the shadow-subdomain check treat these names
	 * like any other instead of sorting them last.
	 */
	extraNames?: ExtraName[];
}

/** One name from a metadata-poor source; see {@link EnumerationMeta.extraNames}. */
interface ExtraName {
	wildcardBase?: boolean;
	name: string;
	firstSeen?: string;
	lastSeen?: string;
	/** Latest certificate expiry the source knows; a past instant makes the name expired. */
	notAfter?: string;
	issuer?: string;
	/** Already-derived expiry, for sources (the cache) that stored the verdict not the date. */
	expired?: boolean;
	certCount?: number;
}

/**
 * Optional caller-supplied deadline / cancellation controls.
 *
 * `deadlineMs` is an absolute `Date.now()` epoch — stages compare against it
 * synchronously between fetches and short-circuit if exceeded.
 *
 * `signal` is composed (via `AbortSignal.any` when available) with each
 * stage's inner timeout so that an outer cancellation aborts in-flight fetches.
 */
export interface DiscoverSubdomainsOptions {
	/** Current invocation only. A cooldown can explain a failure without spending a request. Never persisted with cached coverage. */
	onSourceOutcome?: (source: string, outcome: CtSourceOutcome, attempted: boolean) => void;
	signal?: AbortSignal;
	deadlineMs?: number;
	/**
	 * When true, ask the certstream worker to bypass its cache (`force_refresh=true`) so a
	 * stale cached result — e.g. an empty snapshot captured during a prior CT-source outage —
	 * is not re-served. The direct-source path is uncached upstream, so this only affects the
	 * fast path. It does NOT suppress the last-known-good stale fallback on a total outage:
	 * a stale list beats an empty result.
	 */
	forceRefresh?: boolean;
	/**
	 * Optional KV namespace backing the last-known-good resilience cache. A
	 * clean successful enumeration is written here (best-effort); on a total
	 * live-source outage it is read back and returned marked `stale`. Absent →
	 * no resilience cache (behaviour reverts to the pre-cache path). Never read
	 * on the happy path — the live sources stay authoritative.
	 */
	cacheKv?: KVNamespace;
	/**
	 * Defers the best-effort LKG cache write off the response path when provided
	 * (`ctx.waitUntil`). Absent → the write is awaited inline (still best-effort).
	 */
	waitUntil?: (promise: Promise<unknown>) => void;
	/**
	 * SSLMate Cert Spotter API token, sent as `Authorization: Bearer` on the
	 * Certspotter source. Absent → unauthenticated (functional, but on a per-IP
	 * per-hour quota a batch sweep exhausts). Raises rate limits only; the free
	 * tier's 15s per-query timeout is unchanged, so large estates still 504.
	 */
	certspotterToken?: string;
	/**
	 * Fetch implementation for the Certspotter source only. Absent → global `fetch`
	 * (unchanged behaviour). The SAN correlator injects its own so one mock/SSRF
	 * wrapper covers every CT backend it consults.
	 */
	fetchFn?: typeof fetch;
}

/** Extract CN= value from an issuer_name string (e.g. "C=US, O=Let's Encrypt, CN=R3" -> "R3"). */
function extractIssuerCN(issuerName: string): string {
	const match = issuerName.match(/CN=([^,]+)/i);
	return match ? match[1].trim() : issuerName.trim();
}

/** Internal tracking state for a subdomain across multiple certificates. */
interface SubdomainTracker {
	wildcardBase?: boolean;
	subdomain: string;
	firstSeen: string;
	lastSeen: string;
	latestNotAfter: string;
	latestIssuer: string;
	certCount: number;
	isWildcard: boolean;
	allExpired: boolean;
}

/** Response shape from bv-certstream-worker /enumerate endpoint. */
interface CertstreamEnumerateResponse {
	domain: string;
	subdomains: string[];
	certificateCount: number;
	timedOut: boolean;
	cached: boolean;
	cacheAgeMinutes?: number;
	error?: string;
	/** Owned CT index only: this page is not the whole set (`cursor` would continue it). */
	truncated?: boolean;
	cursor?: string | null;
	/** Owned CT index only: per-name `{name, firstSeen, notAfter, issuer, wildcard}`; read by {@link parseOwnedEntries}. */
	entries?: unknown;
	/** Owned CT index only (`bv-ct-index`); absent from a legacy certstream upstream. Parsed by {@link parseOwnedIndexCoverage}. */
	coverage?: unknown;
}

/** Response shape from bv-certstream-worker /sans endpoint. */
interface CertstreamSansResponse {
	domain: string;
	names: string[];
	certificateCount: number;
	timedOut: boolean;
	truncated: boolean;
	cached: boolean;
	cacheAgeMinutes?: number;
	error?: string;
	/** Owned CT index only (`bv-ct-index`); see {@link CertstreamEnumerateResponse.coverage}. */
	coverage?: unknown;
}

/**
 * Discover subdomains for a domain by querying Certificate Transparency logs.
 * Uses bv-certstream-worker service binding (fast, cached) when available,
 * falls back to direct crt.sh query otherwise.
 *
 * @param domain - Validated, sanitized domain
 * @param certstream - Optional bv-certstream-worker service binding
 * @returns Subdomain discovery result with metadata and issues
 */
export async function discoverSubdomains(
	domain: string,
	certstream?: { fetch: typeof fetch },
	certstreamAuthToken?: string,
	options?: DiscoverSubdomainsOptions,
): Promise<SubdomainDiscoveryResult> {
	// Attempts made by the fast path before it gave up. Threaded into every
	// downstream path so a certstream FAILURE is reported as a failure — without
	// this the orchestrator forgets the fast path ran at all, and `buildCtCoverage`
	// reports the dead binding as "not consulted on this call" (#738).
	const certstreamAttempts: CtSourceAttempt[] = [];

	// Fresh-read cache, BEFORE any upstream call — including the certstream
	// binding. A recent enumeration is the answer, not a fallback, so re-querying
	// spends scarce CertSpotter full-domain quota (10/hr/account, shared with
	// bv2-certstream) for data we already hold. `force_refresh` opts out.
	if (!options?.forceRefresh) {
		const cached = await readFreshCache(domain, Boolean(certstream), options);
		if (cached) return cached;
	}

	// Fast path: the BV_CERTSTREAM service binding reads the owned CT index.
	// On a clean result, prime the LKG cache.
	// A young or truncated owned-index answer (US-12) is held here instead of returned:
	// it contributes, but it is not exhaustive, so crt.sh / CertSpotter are still consulted.
	let ownedSupplement: OwnedIndexSupplement | undefined;
	if (certstream) {
		const fastPath = await queryCertstream(domain, certstream, certstreamAuthToken, options);
		if (fastPath.attempt) {
			certstreamAttempts.push(fastPath.attempt);
			logCtSource(domain, fastPath.attempt.source, fastPath.attempt.outcome, fastPath.attempt);
			options?.onSourceOutcome?.(fastPath.attempt.source, fastPath.attempt.outcome, true);
		}
		if (fastPath.result && !fastPath.supplement) {
			await cacheSuccess(domain, fastPath.result, options);
			return fastPath.result;
		}
		ownedSupplement = fastPath.supplement;
		// Fall through to the direct public sources if the binding failed (or answered partially).
	}

	// Budget gone with an owned-index answer in hand: serve it (a floor, with the direct
	// sources reported as not consulted) rather than discarding live names for a stale read.
	if (ownedSupplement && ownedSupplement.names.length > 0 && deadlineExceeded(options)) {
		const floor = await ownedIndexFloor(domain, ownedSupplement, certstreamAttempts, NO_DIRECT_ANSWER, options);
		if (floor) return floor;
	}

	// Deadline gate before the (slowest) direct-source stage. A budget trip after
	// the fast path already failed is still "no live source answered" from the
	// caller's side, so consult last-known-good before giving up — a KV read costs
	// milliseconds, unlike the 10s fetch we no longer have budget for.
	if (deadlineExceeded(options)) {
		const staleOnDeadline = await readLastKnownGood(domain, options);
		// A stale result keeps the coverage of the call that CACHED it — that record
		// describes its own provenance and would be a lie about this call. Staleness
		// is signalled by `stale`/`partial` instead.
		return staleOnDeadline ? { ...staleOnDeadline, partial: true } : emptyResult(domain, true, true, { attempts: certstreamAttempts });
	}

	// Direct public CT sources, tried in order with per-source health logging
	// and a bounded retry: CertSpotter (unexpired issuances) then crt.sh.
	const direct = await queryDirectSources(domain, options);
	if (ownedSupplement && (direct.available || ownedSupplement.names.length > 0)) {
		// Both direct sources failed. The production budget never reaches the deadline branch above,
		// so the last-known-good union has to happen here too.
		if (!direct.available) {
			const floor = await ownedIndexFloor(domain, ownedSupplement, certstreamAttempts, direct, options);
			if (floor) return floor;
		}
		const merged = mergeOwnedIndexWithDirect(domain, ownedSupplement, certstreamAttempts, direct);
		// Only an answer a direct source POSITIVELY gave (`sources` is set on an `ok` outcome only) may
		// be served back as fresh for the fresh window. An index-only floor cached here would be returned by
		// `readFreshCache` before ANY upstream call, so a young index would suppress the very fallbacks
		// it exists to supplement until the entry aged out. That includes crt.sh answering `[]` while
		// Certspotter failed or was skipped: `available` is true, but nothing corroborated the floor.
		if ((direct.sources?.length ?? 0) > 0) await cacheSuccess(domain, merged, options);
		return merged;
	}
	if (direct.available) {
		const meta: EnumerationMeta = {
			sources: direct.sources,
			sourceIndexExhausted: direct.sourceIndexExhausted,
			// Attempt order: the fast path ran first.
			attempts: [...certstreamAttempts, ...direct.attempts],
		};
		const result =
			direct.entries.length > 0 ? buildResultFromEntries(domain, direct.entries, meta) : emptyResult(domain, false, false, meta);
		await cacheSuccess(domain, result, options);
		return result;
	}

	// Total live-source outage. Serve last-known-good (stale) if we have it — a
	// stale list with an age beats an empty "source unavailable". force_refresh
	// intentionally does NOT suppress this; it only bypasses the live-fetch cache.
	const stale = await readLastKnownGood(domain, options);
	if (stale) return stale;

	return emptyResult(domain, true, false, { attempts: [...certstreamAttempts, ...direct.attempts] });
}

/** What {@link queryDirectSources} returned. */
type DirectSourcesResult = Awaited<ReturnType<typeof queryDirectSources>>;

/** Stand-in for "the direct sources were never asked" (budget gone): no entries, no attempts, so they read as `notConsulted`. */
const NO_DIRECT_ANSWER: DirectSourcesResult = { available: false, entries: [], attempts: [] };

/**
 * The owned index's names as a floor when no direct source answered (budget spent, or crt.sh and
 * Certspotter both down), or null when that floor would be empty.
 *
 * The index only holds names observed since it started, so the 7-day last-known-good cache is
 * unioned in rather than discarded, and the result is `partial`: never a clean answer, and
 * `cacheSuccess` refuses to store it, so it cannot become a fresh cache hit either.
 */
async function ownedIndexFloor(
	domain: string,
	index: OwnedIndexSupplement,
	certstreamAttempts: CtSourceAttempt[],
	direct: DirectSourcesResult,
	options?: DiscoverSubdomainsOptions,
): Promise<SubdomainDiscoveryResult | null> {
	const lastKnownGood = await readLastKnownGood(domain, options);
	const floor = mergeOwnedIndexWithDirect(domain, index, certstreamAttempts, direct, lastKnownGood);
	return floor.totalSubdomains > 0 ? { ...floor, partial: true } : null;
}

/**
 * Merge a young or truncated owned-index (`bv-ct-index`) answer with whatever the
 * direct sources (CertSpotter → crt.sh) produced on this call.
 *
 * The index keeps source label `certstream` (it names the binding, not the vendor)
 * and is reported as contributing but NOT index-exhausted. The merged count is
 * exhaustive only when the index page was complete AND a direct source answered and
 * read its own index to the end — otherwise it is a floor. `perSource` lists the
 * certstream attempt first, then each direct attempt, so both are on the record.
 * Names keep crt.sh / Certspotter's per-certificate metadata where they have it.
 *
 * `lastKnownGood` (the no-direct-answer floor only, see {@link ownedIndexFloor}) adds the 7-day cached enumeration's names
 * UNDER the index's: the index is forward-only, so the cache is usually the richer
 * list. Its provenance stays that of the call that cached it, so it contributes names
 * only, never coverage.
 */
function mergeOwnedIndexWithDirect(
	domain: string,
	index: OwnedIndexSupplement,
	certstreamAttempts: CtSourceAttempt[],
	direct: DirectSourcesResult,
	lastKnownGood?: SubdomainDiscoveryResult | null,
): SubdomainDiscoveryResult {
	const directSources = direct.sources ?? [];
	const attempts = [...certstreamAttempts, ...direct.attempts];
	const indexContributed = certstreamAttempts.some((a) => a.source === 'certstream' && a.contributed);
	const meta: EnumerationMeta = {
		sources: [...(indexContributed ? ['certstream'] : []), ...directSources],
		sourceIndexExhausted: !index.truncated && directSources.length > 0 && (direct.sourceIndexExhausted ?? true),
		attempts,
		extraNames: [...ownedExtraNames(index), ...(lastKnownGood ? lastKnownGood.subdomains.map(cachedExtraName) : [])],
	};
	const merged = buildResultFromEntries(domain, direct.entries, meta);
	if (merged.totalSubdomains === 0) {
		// Nothing from the index and nothing from the direct sources: an unconfirmed zero, never a confident one.
		return emptyResult(domain, false, false, meta);
	}
	// The index reports distinct names read; crt.sh counts certificates. They overlap by an
	// unknown amount, so the larger of the two is the only count that is not an overstatement.
	return { ...merged, totalCertificates: Math.max(merged.totalCertificates, index.certificateCount ?? 0) };
}

/** The index's names, each carrying its `/enumerate` `entries[]` timing when the index sent one. */
function ownedExtraNames(index: OwnedIndexSupplement): ExtraName[] {
	return index.names.map((name) => {
		// A `*.x` row is the wildcard form of the entry listed as `x`.
		const key = name.trim().toLowerCase().replace(/\.$/, '').replace(/^\*\./, '');
		return { name, ...index.entries.get(key) };
	});
}

/** A cached subdomain row as an {@link ExtraName}. */
function cachedExtraName(sd: DiscoveredSubdomain): ExtraName {
	return {
		name: sd.subdomain,
		firstSeen: sd.firstSeen,
		lastSeen: sd.lastSeen,
		issuer: sd.issuer,
		certCount: sd.certCount,
		expired: sd.isExpired,
		wildcardBase: sd.wildcardBase,
		notAfter: sd.notAfter,
	};
}

/**
 * Read `/enumerate` `entries[]` ({name, firstSeen, notAfter, issuer, wildcard}; see
 * docs/design/bv-ct-index-query-api.md) into per-name timing. Everything is optional
 * and re-validated: dates are re-serialised, never echoed, and a row of the wrong shape
 * is skipped rather than trusted. Absent or malformed `entries` yield an empty map, so
 * the names then carry no timing, exactly as before.
 */
function parseOwnedEntries(raw: unknown): Map<string, Omit<ExtraName, 'name'>> {
	const out = new Map<string, Omit<ExtraName, 'name'>>();
	if (!Array.isArray(raw)) return out;
	for (const row of raw) {
		if (typeof row !== 'object' || row === null) continue;
		const r = row as Record<string, unknown>;
		if (typeof r.name !== 'string') continue;
		const firstSeen = isoOrUndefined(r.firstSeen);
		const issued = r.lastIssued as { status?: string; at?: unknown } | undefined;
		const lastSeen = isoOrUndefined(r.lastSeen) ?? isoOrUndefined(issued?.status === 'observed' ? issued.at : r.notBefore);
		const notAfter = isoOrUndefined(r.notAfter);
		const issuer = typeof r.issuer === 'string' && r.issuer.trim() ? extractIssuerCN(r.issuer).slice(0, 128) : undefined;
		out.set(r.name.trim().toLowerCase().replace(/\.$/, ''), {
			...(r.wildcard === true ? { wildcardBase: true } : {}),
			...(firstSeen ? { firstSeen } : {}),
			...(lastSeen ? { lastSeen } : {}),
			...(notAfter ? { notAfter } : {}),
			...(issuer ? { issuer } : {}),
		});
	}
	return out;
}

/**
 * Aggregate raw CT log entries (crt.sh / Certspotter, normalized to
 * {@link CrtShEntry}) into a full {@link SubdomainDiscoveryResult}: dedupe by
 * subdomain, track first/last-seen + issuer per name, and derive the wildcard /
 * expired / many-issuers / shadow-subdomain issues. Pure — no I/O.
 */
export function buildResultFromEntries(domain: string, rawEntries: CrtShEntry[], meta?: EnumerationMeta): SubdomainDiscoveryResult {
	const now = new Date();

	// Cap entries to prevent memory exhaustion on domains with huge CT histories.
	// Hitting this cap makes the enumeration incomplete regardless of what the
	// source reported — the discarded certs may carry names nothing else covers.
	const entryCapHit = rawEntries.length > 5000;
	const entries = entryCapHit ? rawEntries.slice(0, 5000) : rawEntries;

	// Parse and aggregate subdomain data
	const trackers = new Map<string, SubdomainTracker>();
	const domainSuffix = `.${domain.toLowerCase()}`;
	let totalCertificates = 0;

	for (const entry of entries) {
		if (!entry.name_value) continue;

		// Split name_value on newlines — one cert can cover multiple names
		const names = entry.name_value
			.split('\n')
			.map((n) => n.trim().toLowerCase())
			.filter(Boolean);
		const issuer = extractIssuerCN(entry.issuer_name ?? '');
		const notBefore = entry.not_before ?? '';
		const notAfter = entry.not_after ?? '';
		const isExpired = notAfter ? new Date(notAfter) < now : false;

		totalCertificates++;

		for (const name of names) {
			// Filter: must be a subdomain of the target domain, not the bare domain itself
			if (name === domain.toLowerCase()) continue;
			if (!name.endsWith(domainSuffix)) continue;

			const isWildcard = name.startsWith('*.');

			const existing = trackers.get(name);
			if (existing) {
				existing.certCount++;
				if (notBefore && notBefore < existing.firstSeen) {
					existing.firstSeen = notBefore;
				}
				if (notBefore && notBefore > existing.lastSeen) {
					existing.lastSeen = notBefore;
					existing.latestNotAfter = notAfter;
					existing.latestIssuer = issuer;
				}
				if (!isExpired) {
					existing.allExpired = false;
				}
			} else {
				trackers.set(name, {
					subdomain: name,
					firstSeen: notBefore,
					lastSeen: notBefore,
					latestNotAfter: notAfter,
					latestIssuer: issuer,
					certCount: 1,
					isWildcard,
					allExpired: isExpired,
				});
			}
		}
	}

	// Names with no certificate metadata (the owned CT index). Same domain filter as
	// above; a name crt.sh/Certspotter already described keeps its richer record.
	const domainLower = domain.toLowerCase();
	for (const extra of meta?.extraNames ?? []) {
		const name = extra.name.trim().toLowerCase().replace(/\.$/, '');
		if (!name || name === domainLower || !name.endsWith(domainSuffix) || trackers.has(name)) continue;
		const firstSeen = extra.firstSeen ?? '';
		trackers.set(name, {
			subdomain: name,
			firstSeen,
			// A source that never says when it last saw a name is dated by when it first did — the
			// only real instant it gave. An empty string would sort these names last and cut them first.
			lastSeen: extra.lastSeen ?? firstSeen,
			latestNotAfter: extra.notAfter ?? '',
			latestIssuer: extra.issuer ?? '',
			certCount: extra.certCount ?? 1,
			...(extra.wildcardBase && !name.startsWith('*.') ? { wildcardBase: true } : {}),
			isWildcard: name.startsWith('*.'),
			allExpired: extra.expired ?? (extra.notAfter ? new Date(extra.notAfter) < now : false),
		});
	}

	// Build subdomain list from trackers
	const allSubdomains: DiscoveredSubdomain[] = [];
	for (const tracker of trackers.values()) {
		allSubdomains.push({
			subdomain: tracker.subdomain,
			...(tracker.wildcardBase ? { wildcardBase: true } : {}),
			...(tracker.latestNotAfter ? { notAfter: tracker.latestNotAfter } : {}),
			firstSeen: tracker.firstSeen,
			lastSeen: tracker.lastSeen,
			issuer: tracker.latestIssuer,
			certCount: tracker.certCount,
			isWildcard: tracker.isWildcard,
			isExpired: tracker.allExpired,
		});
	}

	// Sort by lastSeen descending (most recent first)
	allSubdomains.sort((a, b) => (b.lastSeen > a.lastSeen ? 1 : b.lastSeen < a.lastSeen ? -1 : 0));

	// Limit to MAX_SUBDOMAINS. NOTE: every derived statistic below is computed
	// over `allSubdomains`, NOT this slice — the counts describe the ESTATE, and
	// a count taken after the display cut is a silently wrong security answer
	// (issue #573 defect C: 3 wildcards on the wire were reported as 2).
	const subdomains = allSubdomains.slice(0, MAX_SUBDOMAINS);

	// Collect unique issuers
	const issuerSet = new Set<string>();
	for (const sd of allSubdomains) {
		if (sd.issuer) issuerSet.add(sd.issuer);
	}
	const uniqueIssuers = Array.from(issuerSet);

	// Count wildcards and expired — whole set, never the returned slice.
	const wildcardCerts = allSubdomains.filter((s) => s.isWildcard).length;
	const expiredCerts = allSubdomains.filter((s) => s.isExpired).length;

	// Detect issues
	const issues: SubdomainIssue[] = [];

	// Expired subdomains — only certs expired. Rows are bounded (a 500-name
	// estate must not emit 500 rows) but the roll-up keeps the total honest.
	let expiredRows = 0;
	for (const sd of allSubdomains) {
		if (!sd.isExpired) continue;
		if (expiredRows >= MAX_PER_NAME_ISSUES) break;
		expiredRows++;
		issues.push({
			type: 'expired_subdomain',
			severity: 'medium',
			detail: `${sd.subdomain} has only expired certificates — may be abandoned`,
		});
	}
	if (expiredCerts > expiredRows) {
		issues.push({
			type: 'expired_subdomain',
			severity: 'medium',
			detail: `…and ${expiredCerts - expiredRows} further subdomains have only expired certificates (rows capped at ${MAX_PER_NAME_ISSUES} for readability; see the full list in the structured result)`,
		});
	}

	// Wildcard exposure
	if (wildcardCerts > 0) {
		issues.push({
			type: 'wildcard_exposure',
			severity: 'info',
			detail: `${wildcardCerts} wildcard certificate${wildcardCerts > 1 ? 's' : ''} found — covers all subdomains under the wildcard pattern`,
		});
	}

	// Many issuers
	if (uniqueIssuers.length > MANY_ISSUERS_THRESHOLD) {
		issues.push({
			type: 'many_issuers',
			severity: 'low',
			detail: `${uniqueIssuers.length} unique certificate authorities detected (${uniqueIssuers.join(', ')}). Multiple CAs may indicate decentralized certificate management or shadow IT.`,
		});
	}

	// Shadow subdomains — not matching common patterns, with recent certs.
	// Swept over the whole set (a shadow host that fell past the return cap is
	// exactly the one worth naming), with the same bounded-rows discipline.
	const thirtyDaysAgo = new Date(now.getTime() - 30 * 24 * 60 * 60 * 1000).toISOString();
	let shadowRows = 0;
	let shadowTotal = 0;
	for (const sd of allSubdomains) {
		if (sd.isWildcard || sd.isExpired) continue;
		const label = sd.subdomain.replace(domainSuffix, '').replace(/\.$/, '');
		// Only consider single-label subdomains for shadow detection
		if (label.includes('.')) continue;
		if (!COMMON_SUBDOMAINS.has(label) && sd.lastSeen >= thirtyDaysAgo) {
			shadowTotal++;
			if (shadowRows >= MAX_PER_NAME_ISSUES) continue;
			shadowRows++;
			issues.push({
				type: 'shadow_subdomain',
				severity: 'info',
				detail: `${sd.subdomain} has recent certificate activity but is not a common service name — verify it is authorized`,
			});
		}
	}
	if (shadowTotal > shadowRows) {
		issues.push({
			type: 'shadow_subdomain',
			severity: 'info',
			detail: `…and ${shadowTotal - shadowRows} further subdomains with recent certificate activity are not common service names (rows capped at ${MAX_PER_NAME_ISSUES} for readability; see the full list in the structured result)`,
		});
	}

	const sourceIndexExhausted = (meta?.sourceIndexExhausted ?? true) && !entryCapHit;
	const flags = enumerationFlags(allSubdomains.length, subdomains.length, meta?.sources, sourceIndexExhausted, meta?.attempts);
	const count = countContract(allSubdomains.length, wildcardCerts, countBasisFor(flags), allSubdomains.filter((s) => s.wildcardBase).length);
	// Prepended, not appended: a caller that truncates the issue list for display
	// must not lose the one line saying the list itself is a floor.
	if (flags.coverage) issues.unshift(sampleCaveatIssue(flags.coverage, allSubdomains.length, wildcardCerts, count.countBasis, undefined, count.wildcardBases));

	return {
		domain,
		totalSubdomains: allSubdomains.length,
		totalCertificates,
		subdomains,
		wildcardCerts,
		expiredCerts,
		uniqueIssuers,
		issues,
		...flags,
		...count,
	};
}

/**
 * Build the {@link SubdomainDiscoveryResult} completeness contract from a
 * (total, returned) pair plus the per-source attempt log.
 *
 * `truncated` stays the UNION of the two ways data can be lost BETWEEN the
 * source and the caller — the return cap, or the source's index not being read
 * to the end. `coverage` answers the different and larger question the old
 * `enumerationComplete` flag pretended to: what was consulted, and what could
 * that possibly have seen. Both are always emitted; neither can be `true` in a
 * way that means "this is the estate".
 */
function enumerationFlags(
	total: number,
	returned: number,
	sources: string[] | undefined,
	sourceIndexExhausted: boolean,
	attempts: CtSourceAttempt[] | undefined,
): Pick<SubdomainDiscoveryResult, 'truncated' | 'returned' | 'sources' | 'sourceIndexExhausted' | 'coverage'> {
	return {
		returned,
		truncated: returned < total || !sourceIndexExhausted,
		sourceIndexExhausted,
		coverage: buildCtCoverage(attempts ?? attemptsFromSources(sources, sourceIndexExhausted)),
		...(sources && sources.length > 0 ? { sources } : {}),
	};
}

/**
 * Fallback attempt log for paths that know WHICH source answered but kept no
 * per-source failure record (the certstream fast path, and cached results
 * rebuilt from an older payload). Everything not named is reported as
 * `notConsulted` rather than silently assumed healthy.
 */
function attemptsFromSources(sources: string[] | undefined, sourceIndexExhausted: boolean): CtSourceAttempt[] {
	if (!sources || sources.length === 0) return [];
	return sources.map((source) => ({ source, outcome: 'ok' as CtSourceOutcome, contributed: true, indexExhausted: sourceIndexExhausted }));
}

/**
 * The always-present sample caveat on `issues[]`.
 *
 * `unconfirmed_zero` already covers the empty case, so this one rides on
 * non-empty results — the shape that looked healthy and therefore did the
 * damage. Severity `info` on a healthy run: it is a standing property of
 * CT-derived evidence, not a finding about the domain. Severity `low` under a
 * `'floor'` basis (#866): a count derived from one exhausted index after the
 * other source failed is a scan-QUALITY finding, and it names why.
 */
function sampleCaveatIssue(
	coverage: CtCoverage,
	total: number,
	wildcardCerts: number,
	basis: SubdomainCountBasis,
	/** Overrides the derived "why" clause under a floor — e.g. a stale re-serve, where no source on THIS call failed. */
	whyOverride?: string,
	wildcardBases = 0,
): SubdomainIssue {
	// Kept SHORT deliberately, and BOUNDED: `formatCompact`/`formatFull` push issue
	// details through `sanitizeOutputText(…, 200|300)`, so a detail that carried the
	// full `coverage.caveat` prose was truncated mid-sentence — losing the clause
	// that matters. The long form still rides on the banner and `coverage.caveat`.
	//
	// The lead sentence is the non-negotiable part and is built first; the source
	// summary is appended only while it still fits under the tightest cap, so a
	// long source list can never push the meaning off the end.
	const answered = coverage.contributing.length > 0 ? coverage.contributing.join(', ') : 'no source';
	if (basis === 'floor') {
		const failed = coverage.perSource.filter((s) => sourceFailed(s.outcome)).map((s) => s.source);
		const lead = `At least ${total} subdomains observed (${concreteWildcardSplit(total, wildcardCerts, wildcardBases)}) — a FLOOR, not a count: recall was cut on this call.`;
		const why =
			whyOverride ??
			(failed.length > 0 ? ` Failed: ${failed.join(', ')}; answered: ${answered}.` : ` Answered: ${answered}; index not read to the end.`);
		return {
			type: 'ct_sample_not_inventory',
			severity: 'low',
			detail: lead.length + why.length <= COMPACT_ISSUE_DETAIL_CAP ? `${lead}${why}` : lead,
		};
	}
	const lead = `${total} subdomains is a LOWER BOUND from a CT sample, not an inventory — hosts with no logged certificate never appear.`;
	const missing = [...coverage.unavailable, ...coverage.notConsulted];
	const suffix = ` Answered: ${answered}${missing.length > 0 ? `; no data from ${missing.join(', ')}` : ''}.`;
	return {
		type: 'ct_sample_not_inventory',
		severity: 'info',
		detail: lead.length + suffix.length <= COMPACT_ISSUE_DETAIL_CAP ? `${lead}${suffix}` : lead,
	};
}

/** `"97 concrete, 10 wildcard patterns"` — the split every headline carries (#866). */
function concreteWildcardSplit(total: number, wildcardCerts: number, wildcardBases = 0): string {
	const concrete = Math.max(0, total - wildcardCerts - wildcardBases);
	return `${concrete} concrete, ${wildcardCerts} wildcard pattern${wildcardCerts === 1 ? '' : 's'}` + (wildcardBases ? `, ${wildcardBases} inferred from wildcards` : '');
}

/**
 * The tightest cap any renderer applies to `SubdomainIssue.detail`
 * (`formatCompact` → `sanitizeOutputText(detail, 200)`). Kept next to the caveat
 * builder so the two cannot drift apart silently.
 */
const COMPACT_ISSUE_DETAIL_CAP = 200;

// `CtSourceOutcome` (the per-source health outcome emitted to the `ct_source`
// log) now lives in `../lib/ct-coverage` — the coverage record reports the same
// values, so one definition serves both.

/** Normalized result of one direct-source attempt. */
export interface SourceResult {
	httpStatus?: number;
	apiErrorCode?: 'timeout' | 'not_allowed_by_plan';
	failurePhase?: 'response_size_cap' | 'response_parse' | 'response_timeout' | 'response_transport';
	outcome: CtSourceOutcome;
	entries: CrtShEntry[];
	/** Retry delay advertised by an upstream 429, clamped before persistence. */
	retryAfterSeconds?: number;
	/**
	 * False when the source's index was NOT read exhaustively (pagination cut
	 * short by {@link MAX_CT_PAGES}, the budget, or a mid-pagination failure).
	 * Defaults to true for single-shot sources.
	 */
	enumerationComplete?: boolean;
}

interface CtSourceCooldown {
	until: number;
}

function ctSourceCooldownKey(source: string, options: DiscoverSubdomainsOptions): string {
	// A previous unauthenticated request used a different quota. Keep its old key
	// and separate the configured account without persisting any token material.
	const scope = source === 'certspotter' && options.certspotterToken ? ':authenticated' : '';
	return `${CT_SOURCE_COOLDOWN_KEY_PREFIX}${source}${scope}`;
}

function parseRetryAfterSeconds(value: string | null): number | undefined {
	if (!value) return undefined;
	const numeric = Number(value);
	if (Number.isFinite(numeric) && numeric > 0) return Math.ceil(numeric);
	const at = Date.parse(value);
	if (!Number.isFinite(at)) return undefined;
	return Math.max(1, Math.ceil((at - Date.now()) / 1000));
}

export async function sourceCooldownActive(source: string, options?: DiscoverSubdomainsOptions): Promise<boolean> {
	if (!options?.cacheKv || source !== 'certspotter') return false;
	try {
		const marker = await cacheGet<CtSourceCooldown>(ctSourceCooldownKey(source, options), options.cacheKv);
		return typeof marker?.until === 'number' && marker.until > Date.now();
	} catch {
		return false;
	}
}

export async function rememberSourceCooldown(
	source: string,
	retryAfterSeconds: number | undefined,
	options?: DiscoverSubdomainsOptions,
): Promise<void> {
	if (!options?.cacheKv || source !== 'certspotter') return;
	const ttl = Math.max(1, Math.min(retryAfterSeconds ?? CT_SOURCE_DEFAULT_COOLDOWN_SECONDS, CT_SOURCE_MAX_COOLDOWN_SECONDS));
	// KV requires 60s of physical retention. The embedded deadline controls when
	// callers may resume, even for a shorter Retry-After.
	const marker = { until: Date.now() + ttl * 1000 };
	const write = cacheSet(ctSourceCooldownKey(source, options), marker, options.cacheKv, Math.max(60, ttl)).catch(() => {
		/* best-effort resilience state; a failed write must not break discovery */
	});
	if (options.waitUntil) options.waitUntil(write);
	else await write;
}

/**
 * A single Certspotter issuance (with `expand=dns_names&expand=issuer`).
 * `id` is the pagination cursor — `&after=<id>` fetches the next page.
 */
interface CertspotterIssuance {
	tbs_sha256?: unknown;
	id?: string | number;
	dns_names?: string[];
	not_before?: string;
	not_after?: string;
	issuer?: { name?: string };
}

/** Persisted last-known-good cache envelope. */
interface SubdomainLkgEntry {
	cachedAt: number;
	result: SubdomainDiscoveryResult;
}

/** Classify a thrown fetch error as an inner-timeout abort vs a generic error. */
function classifyFetchError(err: unknown): 'timeout' | 'error' {
	const name = (err as { name?: string } | null)?.name;
	return name === 'AbortError' || name === 'TimeoutError' ? 'timeout' : 'error';
}

/**
 * Emit a per-source CT health line so upstream outages are observable/alertable
 * rather than silently degrading the tool. Fail-open — logging never throws.
 */
function logCtSource(
	domain: string,
	source: string,
	outcome: CtSourceOutcome,
	attempt: Pick<SourceResult, 'httpStatus' | 'failurePhase'> | 'public_suffix' | 'cooldown',
): void {
	try {
		// A cached cooldown is not another upstream 429. Only allow bounded
		// diagnostics here, never the entries or the provider response body.
		const details =
			typeof attempt === 'string'
				? { source, attempted: false, skipReason: attempt }
				: { source, attempted: true, httpStatus: attempt.httpStatus, failurePhase: attempt.failurePhase };
		logEvent({
			timestamp: new Date().toISOString(),
			tool: 'discover_subdomains',
			domain,
			category: 'ct_source',
			severity: outcome === 'ok' || outcome === 'empty' ? 'info' : 'warn',
			result: outcome,
			details,
		});
	} catch {
		/* logging must never break discovery */
	}
}

/**
 * Classify a non-OK HTTP status from a CT source (#735, SQ-2). Pure.
 *
 * 429 is separated from the generic `http_error` because it inverts the correct
 * caller response. Every other upstream failure is worth retrying; a 429 means
 * the unauthenticated quota is already spent, and retrying extends the lockout
 * on a quota SHARED with whatever domain is scanned next. Measured 2026-08-21:
 * once Certspotter 504s on a large estate it 429s the same caller, and the
 * lockout survived a 75-second wait — so an eager retry loop converts one slow
 * domain into a sweep-wide outage.
 *
 * 403 is separated for the mirror-image reason: the source was REACHED and
 * refused the request, so "may be transient — a retry is worthwhile" is simply
 * false. `restrictionDeclared` decides which 403 member applies, and it is the
 * provider's own claim (a recognized code in its error body), never an inference
 * from the status alone — see {@link CT_DECLARED_RESTRICTION_CODES}.
 *
 * Every other status keeps `http_error`, retry guidance included: 5xx really is
 * the transient case, and #735's discriminating half depends on it staying so.
 */
function httpFailureOutcome(status: number, restrictionDeclared = false): CtSourceOutcome {
	if (status === 429) return 'rate_limited';
	if (status === 403) return restrictionDeclared ? 'provider_restricted' : 'access_denied';
	return 'http_error';
}

/**
 * Classify an HTTP failure using the status and recognized JSON error codes.
 *
 * Consumes or cancels the body on every path, so no caller needs to dispose of
 * it afterwards. The parsed body never escapes this function: the upstream
 * message (which in the measured case names the refused domain and a vendor
 * contact address) must never reach a caller, a log line, or the cache.
 */
async function classifyHttpFailure(response: Response, signal: AbortSignal): Promise<Omit<SourceResult, 'entries'>> {
	const httpStatus = response.status;
	// HTML gateway errors carry no API code. Don't spend the fallback window draining them.
	if (httpStatus >= 500 && /^text\/html(?:\s*;|$)/i.test(response.headers.get('content-type') ?? '')) {
		void disposeUnreadResponseBody(response);
		return { outcome: httpFailureOutcome(httpStatus), httpStatus };
	}
	// Only recognized machine codes escape this small, bounded read. Upstream text is discarded.
	const body = await readJsonResponseCapped<{ code?: unknown }>(response, CT_REFUSAL_BODY_MAX_BYTES, signal);
	const apiErrorCode = body?.code === 'timeout' || body?.code === 'not_allowed_by_plan' ? body.code : undefined;
	return {
		outcome: httpFailureOutcome(httpStatus, apiErrorCode !== undefined && CT_DECLARED_RESTRICTION_CODES.has(apiErrorCode)),
		httpStatus,
		...(apiErrorCode ? { apiErrorCode } : {}),
	};
}

/** Fetch + parse crt.sh into normalized entries. Bounded body, no throw. */
async function fetchCrtShEntries(domain: string, signal: AbortSignal): Promise<SourceResult> {
	try {
		const response = await fetch(`https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json&exclude=expired`, {
			signal,
			redirect: 'manual',
		});
		if (!response.ok) return { ...(await classifyHttpFailure(response, signal)), entries: [] };
		const body = await readTextResponseCappedDetailed(response, CT_SOURCE_MAX_BODY_BYTES, signal);
		if (body.text === null)
			return {
				outcome: signal.aborted ? 'timeout' : body.overflowed ? 'http_error' : 'error',
				entries: [],
				httpStatus: response.status,
				failurePhase: body.overflowed
					? ('response_size_cap' as const)
					: signal.aborted
						? ('response_timeout' as const)
						: ('response_transport' as const),
			};
		let parsed: unknown;
		try {
			parsed = JSON.parse(body.text);
		} catch {
			return { outcome: 'error', entries: [], httpStatus: response.status, failurePhase: 'response_parse' };
		}
		if (!Array.isArray(parsed)) return { outcome: 'error', entries: [], httpStatus: response.status, failurePhase: 'response_parse' };
		const entries = parsed as CrtShEntry[];
		// crt.sh answers the whole query in one response — no pagination to miss.
		return { outcome: entries.length === 0 ? 'empty' : 'ok', entries, enumerationComplete: true };
	} catch (err) {
		return { outcome: classifyFetchError(err), entries: [] };
	}
}

/**
 * Fetch + parse Certspotter issuances into normalized {@link CrtShEntry}s so the
 * shared aggregation applies unchanged. `not_before`/`not_after` are best-effort.
 *
 * AUTHENTICATION is optional and fail-soft: with `options.certspotterToken` the
 * request carries `Authorization: Bearer`, without it the source still works on
 * the unauthenticated per-IP, per-hour quota. That quota is what a batch sweep
 * exhausts (measured 2026-08-21: HTTP 429 `rate_limited`). ⚠️ A token raises rate
 * limits ONLY — the free tier keeps a 15s per-query timeout, so a large estate
 * still returns HTTP 504 (#735) whether authenticated or not.
 *
 * PAGINATION (issue #573): Certspotter serves 100 issuances per page and
 * **silently ignores `&limit=` without an API key**, so a single request is
 * page 1 of N — for bnz.co.nz that was 140 names reported out of 165 the index
 * actually holds. We follow `Link: <…>; rel="next"` by re-requesting with
 * `&after=<last issuance id>` until an empty page, a missing or repeated cursor,
 * {@link MAX_CT_PAGES}, or the caller's budget stops us.
 *
 * Failure posture is asymmetric on purpose: a failure on page 1 is a SOURCE
 * failure (failover to the next source), while a failure mid-pagination keeps
 * the pages already read and marks the enumeration incomplete — partial real
 * data beats discarding it and reporting an outage.
 */
export async function fetchCertspotterEntries(
	domain: string,
	signal: AbortSignal,
	options?: DiscoverSubdomainsOptions,
): Promise<SourceResult> {
	const base = `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(domain)}&include_subdomains=true&expand=dns_names&expand=issuer`;
	const entries: CrtShEntry[] = [];
	// Authenticated when a token is provisioned, unauthenticated otherwise — the
	// source must degrade, never fail, when the secret is absent.
	const certspotterHeaders = options?.certspotterToken ? { Authorization: `Bearer ${options.certspotterToken}` } : undefined;
	const seenIds = new Set<string>();
	let after: string | undefined;
	let pagesRead = 0;
	let enumerationComplete = true;
	let diagnostics: Pick<SourceResult, 'httpStatus' | 'apiErrorCode' | 'failurePhase' | 'retryAfterSeconds'> = {};

	/** A mid-pagination stop: keep what we have, flag the gap. */
	const stopIncomplete = (): boolean => {
		enumerationComplete = false;
		return true;
	};

	try {
		while (pagesRead < MAX_CT_PAGES) {
			// The caller's synchronous budget stays authoritative over the page
			// loop — an extra page is never worth tripping the 28s guillotine.
			if (pagesRead > 0 && (deadlineExceeded(options) || !hasBudgetFor(options, CERTSPOTTER_PAGE_BUDGET_MS))) {
				stopIncomplete();
				break;
			}

			const url = after ? `${base}&after=${encodeURIComponent(after)}` : base;
			const init: RequestInit = { signal, redirect: 'manual', ...(certspotterHeaders && { headers: certspotterHeaders }) };
			// Fixed first-party host (see safe-fetch-required audit ALLOWLIST); a caller-injected fetch wins.
			const response = options?.fetchFn ? await options.fetchFn(url, init) : await fetch(url, init);

			if (!response.ok) {
				const retryAfterSeconds = response.status === 429 ? parseRetryAfterSeconds(response.headers.get('retry-after')) : undefined;
				const failure = await classifyHttpFailure(response, signal);
				if (pagesRead === 0) return { ...failure, entries: [], retryAfterSeconds };
				diagnostics = { httpStatus: failure.httpStatus, apiErrorCode: failure.apiErrorCode, retryAfterSeconds };
				stopIncomplete();
				break;
			}
			const body = await readTextResponseCappedDetailed(response, CT_SOURCE_MAX_BODY_BYTES, signal);
			if (body.text === null) {
				diagnostics = {
					httpStatus: response.status,
					failurePhase: body.overflowed
						? ('response_size_cap' as const)
						: signal.aborted
							? ('response_timeout' as const)
							: ('response_transport' as const),
				};
				if (pagesRead === 0)
					return {
						outcome: signal.aborted ? 'timeout' : body.overflowed ? 'http_error' : 'error',
						entries: [],
						...diagnostics,
					};
				stopIncomplete();
				break;
			}
			let parsed: unknown;
			try {
				parsed = JSON.parse(body.text);
			} catch {
				parsed = null;
			}
			if (!Array.isArray(parsed)) {
				diagnostics = { httpStatus: response.status, failurePhase: 'response_parse' };
				if (pagesRead === 0) return { outcome: 'error', entries: [], ...diagnostics };
				stopIncomplete();
				break;
			}

			const page = parsed as CertspotterIssuance[];
			if (page.some((item) => !Array.isArray(item?.dns_names) || !item.dns_names.length || item.dns_names.some((n) => typeof n !== 'string'))) {
				if (!entries.length) return { entries: [], outcome: 'error', failurePhase: 'response_parse' };
				diagnostics.failurePhase = 'response_parse';
				stopIncomplete();
				break;
			}
			pagesRead++;
			const cursor = page.at(-1)?.id;
			const lastId = typeof cursor === 'string' || typeof cursor === 'number' ? String(cursor) : undefined;
			const repeatedCursor = lastId !== undefined && seenIds.has(lastId);
			for (const item of page) {
				if (item && (typeof item.id === 'string' || typeof item.id === 'number')) {
					const id = String(item.id);
					if (seenIds.has(id)) continue;
					seenIds.add(id);
				}
				if (!item || !Array.isArray(item.dns_names) || item.dns_names.length === 0) continue;
				entries.push({
					sanIssuance: { tbsSha256: item.tbs_sha256, dnsNames: item.dns_names },
					name_value: item.dns_names.join('\n'),
					issuer_name: item.issuer?.name ?? '',
					not_before: item.not_before ?? '',
					not_after: item.not_after ?? '',
				});
			}

			// SSLMate specifies an empty terminal page. Link is optional and does not prove exhaustion.
			if (page.length === 0) break;
			// A next page exists but we cannot address it (no usable cursor) or we
			// have spent the page budget — either way the enumeration is partial.
			if (!lastId || repeatedCursor || pagesRead >= MAX_CT_PAGES) {
				stopIncomplete();
				break;
			}
			after = lastId;
		}

		return { outcome: entries.length === 0 ? 'empty' : 'ok', entries, enumerationComplete, ...diagnostics };
	} catch (err) {
		// An abort/network error AFTER a successful page is still usable data.
		if (entries.length > 0)
			return {
				outcome: 'ok',
				entries,
				enumerationComplete: false,
				failurePhase: signal.aborted || classifyFetchError(err) === 'timeout' ? 'response_timeout' : 'response_transport',
			};
		return { outcome: classifyFetchError(err), entries: [] };
	}
}

/** True when the remaining deadline budget can fit another `ms` attempt. */
function hasBudgetFor(options: DiscoverSubdomainsOptions | undefined, ms: number): boolean {
	if (typeof options?.deadlineMs !== 'number') return true;
	return options.deadlineMs - Date.now() >= ms;
}

/** Signal-aware delay used for same-source retry backoff. Resolves on abort. */
function delayWithSignal(ms: number, signal?: AbortSignal): Promise<void> {
	return new Promise((resolve) => {
		if (signal?.aborted) {
			resolve();
			return;
		}
		const id = setTimeout(resolve, ms);
		signal?.addEventListener(
			'abort',
			() => {
				clearTimeout(id);
				resolve();
			},
			{ once: true },
		);
	});
}

/**
 * Query the direct public CT sources with per-source health logging and deadline
 * gating.
 *
 *   - `ok`    → real data; return it immediately (a later empty answer never
 *               overrides real data already in hand).
 *   - `empty` → NOT authoritative on its own. crt.sh (or Certspotter) can be
 *               behind on indexing a domain even when it is up, so a single
 *               source's "nothing here" is corroborated by trying the next
 *               source before it is trusted — an uncorroborated single-source
 *               empty is exactly the success-shaped-zero this tool must not
 *               produce. Only once a full pass over every source completes
 *               without any `ok` do we report `available:true` with an empty
 *               set (the caller routes this through `emptyResult()`, which
 *               always carries the `unconfirmed_zero` issue regardless of how
 *               many sources agreed — CT-log absence is never positive proof).
 *
 * Ordering is **failover-first, retry-second**: pass 1 tries every source once
 * (CertSpotter → crt.sh) before any source is retried. Re-asking a source that
 * just timed out is the worst use of a tight budget — it costs another full
 * timeout and delays the source that would actually rescue the caller. A pass
 * that ends with at least one authoritative `empty` and no `ok` stops there
 * (that is real information, not a gap to paper over with a retry pass); a
 * pass that ends with ONLY failures (http_error / timeout / error — no source
 * answered at all) spends a retry pass chasing what is presumed transient.
 *
 * `available:false` means no source ever answered authoritatively — the
 * caller then decides between last-known-good and an explicit outage error.
 *
 * NOTE: sequential first-authoritative-wins on `ok`, not a fan-out+merge.
 * Under the ~24s synchronous budget, querying every source to merge results
 * on every call would blow the deadline; failing over to the first
 * `ok` responder is what the budget allows. `empty` is the one outcome that
 * deliberately keeps trying rather than winning immediately.
 */
async function queryDirectSources(
	domain: string,
	options?: DiscoverSubdomainsOptions,
): Promise<{ available: boolean; entries: CrtShEntry[]; sources?: string[]; sourceIndexExhausted?: boolean; attempts: CtSourceAttempt[] }> {
	// #1004: a public-suffix apex (govt.nz, co.nz, …) gets crt.sh only, with the
	// whole budget — see CT_SOURCE_TIMEOUT_MS_PSL_APEX. Every other apex keeps
	// the exact ladder and timeouts below, unchanged.
	const pslApex = isPublicSuffixApex(domain);

	// Per-source timeouts differ by backend: crt.sh is Postgres-backed and often
	// slow on a cold query, while Certspotter is a fast JSON API — giving the
	// fallback a tighter bound keeps both inside one budget.
	const sources: Array<{
		name: string;
		timeoutMs: number;
		fetch: (d: string, signal: AbortSignal, options?: DiscoverSubdomainsOptions) => Promise<SourceResult>;
	}> = [
		{ name: 'certspotter', timeoutMs: CERTSPOTTER_TIMEOUT_MS, fetch: fetchCertspotterEntries },
		{ name: 'crtsh', timeoutMs: pslApex ? CT_SOURCE_TIMEOUT_MS_PSL_APEX : CT_SOURCE_TIMEOUT_MS, fetch: fetchCrtShEntries },
	];

	// True once ANY source has returned an authoritative "no subdomains"
	// answer. Tracked across sources (and, if reached, retry passes) so a
	// first-source empty is never reported until at least one other source
	// has had a chance to corroborate it or supersede it with real data.
	let sawEmpty = false;
	let partial: CrtShEntry[] | undefined;

	// Per-source attempt log for the coverage record. Last outcome per source
	// wins across retry passes; a source never reached stays out entirely so
	// `buildCtCoverage` reports it as `notConsulted` rather than as healthy.
	const attemptLog = new Map<string, CtSourceAttempt>();
	const recordAttempt = (
		source: string,
		outcome: CtSourceOutcome,
		contributed: boolean,
		indexExhausted?: boolean,
		diagnostics?: SourceResult,
	): void => {
		attemptLog.set(source, {
			source,
			outcome,
			contributed,
			...(indexExhausted === undefined ? {} : { indexExhausted }),
			...(diagnostics?.httpStatus === undefined ? {} : { httpStatus: diagnostics.httpStatus }),
			...(diagnostics?.apiErrorCode ? { apiErrorCode: diagnostics.apiErrorCode } : {}),
			...(diagnostics?.failurePhase ? { failurePhase: diagnostics.failurePhase } : {}),
		});
	};
	const attempts = (): CtSourceAttempt[] =>
		sources.filter((s) => attemptLog.has(s.name)).map((s) => attemptLog.get(s.name) as CtSourceAttempt);

	// #1004: CertSpotter refuses EVERY query for a public-suffix apex with a
	// categorical, deterministic `not_allowed_by_plan` 403 (measured
	// 2026-09-14) — record that known reason UP FRONT, not inside the
	// per-source loop below, so it is always present in the coverage record
	// even when crt.sh answers first and the loop returns before CertSpotter's
	// turn is ever reached. This is a record only: no fetch is spent re-
	// observing the identical refusal, and the source does not fall out as a
	// bare "not consulted" with no explanation.
	if (pslApex) {
		logCtSource(domain, 'certspotter', 'provider_restricted', 'public_suffix');
		recordAttempt('certspotter', 'provider_restricted', false);
	}

	for (let pass = 0; pass <= CT_SOURCE_MAX_RETRIES; pass++) {
		// Backoff applies BETWEEN passes, not between sources — failover should be
		// immediate, only a repeat attempt at the same source needs to back off.
		if (pass > 0) await delayWithSignal(CT_SOURCE_RETRY_BACKOFF_MS, options?.signal);

		for (const source of sources) {
			// KV may be absent, still writing, or not yet consistent. Never repeat
			// a throttled source on this lookup's 500ms retry pass.
			if (attemptLog.get(source.name)?.outcome === 'rate_limited') continue;
			// Already recorded above — never fetched for a public-suffix apex.
			if (pslApex && source.name === 'certspotter') continue;
			// Never start an attempt we can't finish inside the budget. An empty
			// answer already gathered from an earlier source in this loop is real
			// information — surface it rather than downgrading to a bare outage
			// just because we ran out of budget to corroborate further.
			if (!deadlineExceeded(options) && !hasBudgetFor(options, source.timeoutMs) && source.name === 'certspotter' && hasBudgetFor(options, CT_SOURCE_TIMEOUT_MS)) continue;
			if (deadlineExceeded(options) || !hasBudgetFor(options, source.timeoutMs)) {
				if (partial) break;
				return sawEmpty ? { available: true, entries: [], attempts: attempts() } : { available: false, entries: [], attempts: attempts() };
			}
			if (await sourceCooldownActive(source.name, options)) {
				logCtSource(domain, source.name, 'rate_limited', 'cooldown');
				recordAttempt(source.name, 'rate_limited', false);
				options?.onSourceOutcome?.(source.name, 'rate_limited', false);
				continue;
			}
			const composed = composeAbortSignal(source.timeoutMs, options?.signal);
			let res: SourceResult;
			try {
				res = await source.fetch(domain, composed.signal, options);
			} finally {
				composed.cleanup();
			}
			logCtSource(domain, source.name, res.outcome, res);
			options?.onSourceOutcome?.(source.name, res.outcome, true);
			// Later pages can be throttled after an earlier page yielded usable entries.
			if (res.outcome === 'rate_limited' || res.httpStatus === 429) {
				await rememberSourceCooldown(source.name, res.retryAfterSeconds, options);
			}
			// Every attempt is recorded — including the failures. The pre-fix payload
			// reported only the winner (`sources: ["certspotter"]`), so a caller could
			// not tell that crt.sh had been asked and had failed, i.e. that recall on
			// that call was degraded. That omission is now impossible.
			recordAttempt(source.name, res.outcome, res.outcome === 'ok', res.enumerationComplete, res);
			// #573 metadata (which source answered, was its index read to the end) rides
			// on the ok path only. #575's `sawEmpty` fall-through is preserved: an
			// `empty` outcome must NOT short-circuit, because a source that answers
			// "nothing" is not authoritative until every source has been tried.
			if (res.outcome === 'ok') {
				if (source.name === 'certspotter' && res.enumerationComplete === false) {
					partial = res.entries;
					continue;
				}
				if (partial) {
					// Keep tertiary-only names without counting overlapping names twice.
					const known = new Set(partial.flatMap((e) => e.name_value.toLowerCase().split('\n').map((s) => s.trim())));
					const extra = res.entries.flatMap((e) => {
						if (typeof e?.name_value !== 'string') return [];
						const names = e.name_value.split('\n').filter((n) => !known.has(n.trim().toLowerCase()));
						return names.length ? [{ ...e, name_value: names.join('\n') }] : [];
					});
					return {
						available: true, entries: [...partial, ...extra], sources: ['certspotter', 'crtsh'],
						sourceIndexExhausted: false, attempts: attempts(),
					};
				}
				return {
					available: true,
					entries: res.entries,
					sources: [source.name],
					sourceIndexExhausted: res.enumerationComplete ?? true,
					attempts: attempts(),
				};
			}
			if (res.outcome === 'empty') sawEmpty = true;
			// empty / http_error / timeout / error all fall through to try the
			// next source instead of short-circuiting.
		}

		if (partial) return { available: true, entries: partial, sources: ['certspotter'], sourceIndexExhausted: false, attempts: attempts() };
		// A full pass completed without any source returning real data. An
		// authoritative empty from at least one source is a real (if
		// unconfirmed) answer — report it rather than burning a retry pass
		// chasing a source that merely failed to respond.
		if (sawEmpty) return { available: true, entries: [], attempts: attempts() };
	}
	return { available: false, entries: [], attempts: attempts() };
}

/** LKG cache key for a domain. */
function subdomainLkgKey(domain: string): string {
	return `${SUBDOMAIN_LKG_KEY_PREFIX}${domain.toLowerCase()}`;
}

/** Strip transient/served-state flags so the cached copy is a clean answer. */
function stripTransientFlags(result: SubdomainDiscoveryResult): SubdomainDiscoveryResult {
	const { stale: _stale, cached: _cached, cacheAgeMinutes: _age, sourceUnavailable: _unavail, partial: _partial, ...clean } = result;
	return clean;
}

/**
 * Persist a clean enumeration as last-known-good (best-effort). Never stores a
 * non-answer (source-unavailable / partial / already-stale) so the fallback net
 * can't be poisoned by an outage. Deferred via `waitUntil` when available.
 */
async function cacheSuccess(domain: string, result: SubdomainDiscoveryResult, options?: DiscoverSubdomainsOptions): Promise<void> {
	if (!options?.cacheKv) return;
	// `cached` joins this list so a cache hit can never be written back over
	// itself, which would refresh `cachedAt` without a live read and let one
	// enumeration be served as "fresh" indefinitely.
	if (result.sourceIndexExhausted === false || result.sourceUnavailable || result.partial || result.stale || result.cached) return;
	// An empty enumeration is a worthless fallback: re-serving "0 subdomains
	// (stale)" during an outage tells the caller nothing the explicit outage
	// error doesn't, and invites reading it as a confirmed empty.
	if (result.totalSubdomains === 0) return;
	const entry: SubdomainLkgEntry = { cachedAt: Date.now(), result: stripTransientFlags(result) };
	const write = cacheSet(subdomainLkgKey(domain), entry, options.cacheKv, SUBDOMAIN_LKG_TTL_SECONDS).catch(() => {
		/* best-effort; KV is not a lock */
	});
	if (options.waitUntil) options.waitUntil(write);
	else await write;
}

/**
 * Read the last-known-good enumeration for a total-outage fallback. Returns the
 * cached result marked `stale:true` with its age in minutes, or null when there
 * is no cache / KV is absent / the read fails.
 */
async function readLastKnownGood(domain: string, options?: DiscoverSubdomainsOptions): Promise<SubdomainDiscoveryResult | null> {
	const loaded = await loadCacheEntry(domain, options);
	if (!loaded) return null;
	// Re-derived, not re-served: the stored contract described the caching call,
	// and a stale re-serve is a floor NOW whatever that call was (#866).
	return withCountContract({
		...stripTransientFlags(loaded.result),
		stale: true,
		cacheAgeMinutes: Math.floor(loaded.ageMs / 60_000),
	});
}

/**
 * Load and age the cache entry, or null when KV is absent / empty / unreadable.
 * Shared by the fresh-read and last-known-good paths so they cannot disagree
 * about the stored shape or about how age is computed.
 */
async function loadCacheEntry(
	domain: string,
	options?: DiscoverSubdomainsOptions,
): Promise<{ result: SubdomainDiscoveryResult; ageMs: number } | null> {
	if (!options?.cacheKv) return null;
	let entry: SubdomainLkgEntry | undefined;
	try {
		entry = await cacheGet<SubdomainLkgEntry>(subdomainLkgKey(domain), options.cacheKv);
	} catch {
		return null;
	}
	if (!entry || !entry.result) return null;
	const cachedAt = typeof entry.cachedAt === 'number' ? entry.cachedAt : Date.now();
	return { result: entry.result, ageMs: Math.max(0, Date.now() - cachedAt) };
}

/**
 * Read a cache entry that is still inside the fresh window, so the call can be
 * answered without spending a live CT query. Returns null when there is no
 * entry, KV is absent, or the entry has aged past {@link
 * SUBDOMAIN_FRESH_TTL_SECONDS} — in which case the caller proceeds to the live
 * sources and the entry survives as the outage net.
 *
 * Marked `cached`, never `stale`: this is current data, not a degraded fallback.
 */
async function readFreshCache(
	domain: string,
	requireOwnedIndex: boolean,
	options?: DiscoverSubdomainsOptions,
): Promise<SubdomainDiscoveryResult | null> {
	const loaded = await loadCacheEntry(domain, options);
	if (!loaded) return null;
	const { result } = loaded;
	if (result.sourceIndexExhausted === false || result.partial || result.stale || result.sourceUnavailable) return null;
	if (loaded.ageMs > SUBDOMAIN_FRESH_TTL_SECONDS * 1000) return null;
	// Internal and public callers share this key. Only the owned index reports
	// forward-from coverage. An empty successful read counts even though it adds
	// no names to sources. Keep older or failed reads available for stale rescue.
	if (requireOwnedIndex) {
		const attempts = loaded.result.coverage?.perSource;
		if (!Array.isArray(attempts)) return null;
		const indexRead = attempts.some(
			(a) => a?.source === 'certstream' && a.historyWindow === 'forward-from' && (a.outcome === 'ok' || a.outcome === 'empty'),
		);
		if (!indexRead) return null;
	}
	// `withCountContract` also backfills entries written before the contract
	// existed (the LKG TTL is 7 days), so a fresh hit is never shape-less.
	return withCountContract({
		...stripTransientFlags(loaded.result),
		cached: true,
		cacheAgeMinutes: Math.floor(loaded.ageMs / 60_000),
	});
}

/** A 200 carrying an `error` body or the wrong shape is not a healthy answer; only the transport succeeded. */
function validNameList(names: unknown): names is string[] {
	return Array.isArray(names) && names.every((name) => typeof name === 'string' && name.trim().length > 0);
}

function enumerateHealthy(data: CertstreamEnumerateResponse | null): data is CertstreamEnumerateResponse {
	return !data?.error && validNameList(data?.subdomains);
}

function sansHealthy(data: CertstreamSansResponse | null): data is CertstreamSansResponse {
	return !data?.error && validNameList(data?.names);
}

/** A transport-level `ok` whose body was unhealthy is an `error` outcome; any other outcome stands. */
function degradeOkOutcome(outcome: CtSourceOutcome, healthy: boolean): CtSourceOutcome {
	return outcome === 'ok' && !healthy ? 'error' : outcome;
}

/** `/enumerate` answered in full: a young or truncated owned index contributes but is NOT exhaustive. */
function completeEnumerateFastPath(
	domain: string,
	data: CertstreamEnumerateResponse,
	owned: OwnedIndexCoverage | null,
): CertstreamFastPath {
	// A young or truncated owned index contributes but is NOT exhaustive: the orchestrator
	// must still consult crt.sh / CertSpotter instead of treating this as the answer.
	if (owned && ownedIndexIsPartial(owned)) {
		return ownedPartialFastPath(domain, data.subdomains, data.certificateCount, owned, data.entries);
	}
	const ownedCoverage = owned ?? undefined;
	return {
		result: buildCertstreamResult(domain, data.subdomains, data.certificateCount, undefined, ownedCoverage, data.entries),
		attempt: certstreamAttempt('ok', true, ownedCoverage),
	};
}

/**
 * The fast-path answer from a healthy `/enumerate` body, or null when it timed out with an
 * empty list (fall through to `/sans` rather than accepting an incomplete measurement as a confident zero).
 */
function enumerateFastPath(domain: string, data: CertstreamEnumerateResponse): CertstreamFastPath | null {
	const owned = ownedIndexFromResponse(data);
	if (owned && data.timedOut) {
		return ownedPartialFastPath(domain, data.subdomains, data.certificateCount, { ...owned, truncated: true }, data.entries);
	}
	if (!data.timedOut) return completeEnumerateFastPath(domain, data, owned);
	// #575's partial semantics, now also carrying #573's upstream metadata so the
	// timed-out enumeration is reported incomplete rather than merely `partial`.
	if (data.subdomains.length === 0) return null;
	const ownedCoverage = owned ?? undefined;
	return {
		result: {
			...buildCertstreamResult(domain, data.subdomains, data.certificateCount, { timedOut: true }, ownedCoverage),
			partial: true,
		},
		attempt: certstreamAttempt('ok', true, ownedCoverage),
	};
}

/**
 * Interpret the `/enumerate` stage: the fast-path answer when there is one, plus the outcome to record
 * if the ladder continues to `/sans`. A healthy-but-empty timed-out answer DID answer, so its
 * recorded outcome is a timeout, never "never asked".
 */
function enumerateStage(
	domain: string,
	enumerate: CertstreamEndpointOutcome<CertstreamEnumerateResponse>,
): { fast: CertstreamFastPath | null; outcome: CtSourceOutcome } {
	if (!enumerateHealthy(enumerate.data)) return { fast: null, outcome: degradeOkOutcome(enumerate.outcome, false) };
	return { fast: enumerateFastPath(domain, enumerate.data), outcome: 'timeout' };
}

/** A healthy, non-owned-index `/sans` body: complete, timed-out-with-data (partial), or timed-out-empty (no result). */
function sansAnswer(domain: string, data: CertstreamSansResponse): CertstreamFastPath {
	if (!data.timedOut) {
		return {
			result: buildCertstreamResult(domain, data.names, data.certificateCount, { truncated: data.truncated }),
			attempt: certstreamAttempt('ok', true),
		};
	}
	if (data.names.length > 0) {
		return {
			result: {
				...buildCertstreamResult(domain, data.names, data.certificateCount, { truncated: data.truncated, timedOut: true }),
				partial: true,
			},
			attempt: certstreamAttempt('ok', true),
		};
	}
	// timedOut:true with an empty list — no result so the orchestrator falls
	// through to the direct public sources (CertSpotter → crt.sh) instead of
	// treating this as a confident zero.
	return { result: null, attempt: certstreamAttempt('timeout', false) };
}

/** Interpret the `/sans` stage; any unhealthy answer is a failed source carrying the recorded outcome. */
function sansStage(domain: string, sans: CertstreamEndpointOutcome<CertstreamSansResponse>, outcome: CtSourceOutcome): CertstreamFastPath {
	// `/sans` reports its own upstream truncation — read it (declared and silently
	// discarded before #573) so an incomplete SAN sweep is never served as a
	// complete enumeration. Layered over #575's timed-out control flow.
	const sansOk = sansHealthy(sans.data);
	const finalOutcome = worstCertstreamOutcome(outcome, degradeOkOutcome(sans.outcome, sansOk));
	if (!sansOk || !sans.data) return { result: null, attempt: certstreamAttempt(finalOutcome, false) };
	// The owned index's `/sans` is NOT an enumeration of this domain: it lists the OTHER-apex names that
	// share a certificate with it (the sibling question san-correlator asks). `buildCertstreamResult`
	// drops every name outside the domain, so accepting it here would turn an `/enumerate` fault into a
	// confident zero and end the ladder before crt.sh. An index that cannot enumerate is a failed source.
	if (ownedIndexFromResponse(sans.data)) return { result: null, attempt: certstreamAttempt(finalOutcome, false) };
	return sansAnswer(domain, sans.data);
}

/**
 * Query bv-certstream-worker via service binding. Returns null on failure.
 *
 * Pipeline: `/enumerate` (fast path) → `/sans` (fallback). Between stages we
 * check the optional deadline; if tripped, we either return the enumerate
 * result tagged `partial:true` (when it had data) or let the orchestrator
 * consult the last-known-good cache before returning a partial empty result.
 *
 * `timedOut` handling (mirrors `attemptCertstreamSans` in
 * `src/tenants/discovery/san-correlator.ts`): the worker itself hit ITS
 * upstream timeout mid-query. A `timedOut:true` response with data is a real,
 * if incomplete, measurement — returned marked `partial:true` rather than
 * discarded. A `timedOut:true` response with NO data carries no signal at
 * all (we don't know whether there truly are zero subdomains, or whether the
 * timeout hit before anything could be found) — that is treated like a
 * failure so the caller falls through to the next stage instead of accepting
 * an incomplete measurement as a confident zero.
 */
async function queryCertstream(
	domain: string,
	certstream: { fetch: typeof fetch },
	certstreamAuthToken?: string,
	options?: DiscoverSubdomainsOptions,
): Promise<CertstreamFastPath> {
	if (deadlineExceeded(options)) {
		// Budget gone before a single request was issued, so the source genuinely was
		// NOT consulted. No attempt is recorded and `notConsulted` stays truthful.
		return { result: null };
	}

	const pageDeadline = Math.min(Date.now() + CT_SOURCE_TIMEOUT_MS, (options?.deadlineMs ?? Infinity) - CERTSPOTTER_TIMEOUT_MS);
	const enumerate = await queryCertstreamEndpoint<CertstreamEnumerateResponse>(
		'enumerate',
		domain,
		certstream,
		certstreamAuthToken,
		options,
	);
	// Read continuations under one shared budget. Keep the verified prefix on
	// cancellation, cursor loops, a source change or a failed continuation.
	const first = enumerate.data;
	const initial = first && ownedIndexFromResponse(first);
	if (enumerateHealthy(first) && initial && first.cursor) {
		initial.truncated = true;
		first.truncated = true;
	}
	if (enumerateHealthy(first) && initial?.truncated && !first.timedOut) {
		const seen = new Set<string>();
		const entries = Array.isArray(first.entries) ? [...first.entries] : [];
		const names = new Set(first.subdomains);
		let cursor = first.cursor;
		let count = first.certificateCount;
		let coverage = initial;
		while (typeof cursor === 'string' && cursor && !seen.has(cursor) && seen.size < MAX_CT_PAGES - 1) {
			const remaining = pageDeadline - Date.now();
			if (remaining <= 0 || deadlineExceeded(options)) break;
			seen.add(cursor);
			const next = await queryCertstreamEndpoint<CertstreamEnumerateResponse>(
				'enumerate', domain, certstream, certstreamAuthToken, options, cursor, remaining,
			);
			const page = next.data;
			if (!enumerateHealthy(page) || page.timedOut || (page.domain && page.domain !== domain)) break;
			const meta = ownedIndexFromResponse(page);
			if (!meta || meta.indexStartedAt !== coverage.indexStartedAt || !Number.isSafeInteger(page.certificateCount)) break;
			for (const name of page.subdomains) names.add(name);
			if (Array.isArray(page.entries)) entries.push(...page.entries);
			count += page.certificateCount;
			// Never promote a stale/lagging earlier page based on a later healthy one.
			const prior = { ...coverage, truncated: false };
			coverage = ownedIndexIsPartial(prior) ? { ...prior, truncated: meta.truncated } : meta;
			if (!meta.truncated && !page.cursor) break;
			coverage.truncated = true;
			cursor = page.cursor;
		}
		enumerate.data = { ...first, entries, subdomains: [...names], certificateCount: count, truncated: coverage.truncated,
			coverage: { ...coverage, source: 'bv-ct-index' } };
	}
	const stage = enumerateStage(domain, enumerate);
	if (stage.fast) return stage.fast;

	// The owned /sans only lists other apexes. On a known index fault, save the
	// remaining time for direct sources. Unknown bindings retain their fallback.
	if (enumerate.ownedFailure || deadlineExceeded(options)) {
		return { result: null, attempt: certstreamAttempt(stage.outcome, false) };
	}

	const sans = await queryCertstreamEndpoint<CertstreamSansResponse>('sans', domain, certstream, certstreamAuthToken, options);
	return sansStage(domain, sans, stage.outcome);
}

/** One certstream endpoint call: the parsed body (when healthy) and why, if not. */
interface CertstreamEndpointOutcome<T> {
	data: T | null;
	outcome: CtSourceOutcome;
	ownedFailure?: boolean;
}

/**
 * The certstream fast path's answer AND its coverage attempt (#738).
 *
 * `attempt` is present whenever at least one request was ISSUED — including
 * every failure. It is absent only when the deadline tripped before any request
 * went out, which is the one case where "not consulted" is literally true.
 *
 * This pairing is the fix: `queryCertstream` used to return a bare `null` on
 * failure, so `buildCtCoverage` — which derives `notConsulted` as "known sources
 * minus ATTEMPTED" — could not distinguish a source that failed from one never
 * asked, and reported a hard outage as a benign "not consulted on this call".
 */
interface CertstreamFastPath {
	result: SubdomainDiscoveryResult | null;
	attempt?: CtSourceAttempt;
	/**
	 * Present only for a young or truncated owned-index answer (US-12): `result` is then a
	 * standalone fallback, NOT a final answer — the orchestrator still consults crt.sh /
	 * CertSpotter and merges these names into theirs.
	 */
	supplement?: OwnedIndexSupplement;
}

/** The owned index's raw name list, kept so it can be merged with the direct sources' entries. */
interface OwnedIndexSupplement {
	names: string[];
	/** Per-name timing from `/enumerate` `entries[]`, keyed by the bare (non-`*.`) name. */
	entries: Map<string, Omit<ExtraName, 'name'>>;
	certificateCount?: number;
	/** The index returned only a page of what it holds. */
	truncated: boolean;
}

function certstreamAttempt(outcome: CtSourceOutcome, contributed: boolean, ownedIndex?: OwnedIndexCoverage): CtSourceAttempt {
	return { source: 'certstream', outcome, contributed, ...(ownedIndex ? { ownedIndex } : {}) };
}

/** `coverage` from an owned-index response, with the route's own top-level `truncated` folded in. */
function ownedIndexFromResponse(data: { coverage?: unknown; truncated?: boolean }): OwnedIndexCoverage | null {
	const owned = parseOwnedIndexCoverage(data.coverage);
	return owned && data.truncated === true ? { ...owned, truncated: true } : owned;
}

/** A young/truncated owned-index answer: contributes its names, claims no exhaustiveness. */
function ownedPartialFastPath(
	domain: string,
	names: string[],
	certificateCount: number | undefined,
	owned: OwnedIndexCoverage,
	rawEntries: unknown,
): CertstreamFastPath {
	const result = buildCertstreamResult(domain, names, certificateCount, { truncated: true }, owned, rawEntries);
	const contributed = result.totalSubdomains > 0;
	return {
		result,
		attempt: { ...certstreamAttempt(contributed ? 'ok' : 'empty', contributed, owned), indexExhausted: false },
		supplement: { names, entries: parseOwnedEntries(rawEntries), certificateCount, truncated: owned.truncated },
	};
}

/**
 * Most-actionable-wins when `/enumerate` and `/sans` fail differently.
 *
 * Ordered by what the caller must DO, not by severity: a 429 is the one outcome
 * whose correct response is the opposite of the usual one (back off — retrying
 * extends a lockout on a quota shared with the next domain), so it must never be
 * masked by a subsequent generic error. The two 403 refusals rank next: each is
 * terminal for this request as issued and the more specific fact about it, so a
 * later timeout or 5xx must not hide them. Timeout follows because it is
 * deterministic per-domain (#735) and tells the caller not to retry identically.
 *
 * Deliberately a `Record` over the union and NOT an array + `indexOf`: `indexOf`
 * returns -1 for a member missing from the list, which compares as the MOST
 * actionable rank, so adding a `CtSourceOutcome` member would silently make it
 * beat a real 429. As a `Record` the same omission is a compile error.
 */
const CERTSTREAM_OUTCOME_PRECEDENCE: Record<CtSourceOutcome, number> = {
	rate_limited: 0,
	provider_restricted: 1,
	access_denied: 2,
	timeout: 3,
	http_error: 4,
	error: 5,
	empty: 6,
	ok: 7,
};

function worstCertstreamOutcome(a: CtSourceOutcome, b: CtSourceOutcome): CtSourceOutcome {
	return CERTSTREAM_OUTCOME_PRECEDENCE[a] <= CERTSTREAM_OUTCOME_PRECEDENCE[b] ? a : b;
}

async function queryCertstreamEndpoint<T>(
	path: 'enumerate' | 'sans',
	domain: string,
	certstream: { fetch: typeof fetch },
	certstreamAuthToken?: string,
	options?: DiscoverSubdomainsOptions,
	cursor?: string,
	timeoutMs: number = CT_SOURCE_TIMEOUT_MS,
): Promise<CertstreamEndpointOutcome<T>> {
	const composed = composeAbortSignal(timeoutMs, options?.signal);

	try {
		const continuation = cursor ? '&cursor=' + encodeURIComponent(cursor) : '';
		const forceRefreshParam = options?.forceRefresh ? '&force_refresh=true' : '';
		const response = await certstream.fetch(`https://certstream/${path}?domain=${encodeURIComponent(domain)}${forceRefreshParam}${continuation}`, {
			headers: certstreamHeaders(certstreamAuthToken),
			signal: composed.signal,
		});
		if (!response.ok) {
			if (response.status === 403) return { data: null, outcome: (await classifyHttpFailure(response, composed.signal)).outcome };
			if (response.status === 503) {
				const fault = await readCtIndexFault(response, composed.signal);
				return { data: null, outcome: fault === 'ct_index_timeout' ? 'timeout' : 'http_error', ownedFailure: fault !== null };
			}
			void disposeUnreadResponseBody(response);
			return { data: null, outcome: httpFailureOutcome(response.status) };
		}
		const data = await readJsonResponseCapped<T>(response, CT_SOURCE_MAX_BODY_BYTES, composed.signal);
		if (composed.signal.aborted) return { data: null, outcome: 'timeout' };
		return data === null ? { data: null, outcome: 'error' } : { data, outcome: 'ok' };
	} catch {
		// An abort is the inner CT timeout or the caller's deadline; either way the
		// source did not answer in time, which is a materially different remediation
		// from an upstream error (see `ctFailureGuidance`).
		return { data: null, outcome: composed.signal.aborted ? 'timeout' : 'error' };
	} finally {
		composed.cleanup();
	}
}

/** Caller cancellation ends the whole ladder. A per-source timeout still permits fallback. */
function deadlineExceeded(options?: DiscoverSubdomainsOptions): boolean {
	return options?.signal?.aborted === true || (typeof options?.deadlineMs === 'number' && Date.now() >= options.deadlineMs);
}

interface ComposedSignal {
	signal: AbortSignal;
	cleanup: () => void;
}

/**
 * Distinguish a source's own timeout from cancellation by the caller, even
 * when the caller cancels because its larger operation ran out of time.
 */
function composeAbortSignal(timeoutMs: number, outer?: AbortSignal): ComposedSignal {
	const controller = new AbortController();
	const timeoutId = setTimeout(() => controller.abort(new DOMException('CT source timed out', 'TimeoutError')), timeoutMs);
	const cancel = () => controller.abort();
	if (outer?.aborted) cancel();
	else outer?.addEventListener('abort', cancel, { once: true });
	return {
		signal: controller.signal,
		cleanup: () => {
			clearTimeout(timeoutId);
			outer?.removeEventListener('abort', cancel);
		},
	};
}

/**
 * Aggregate a certstream name list into a result.
 *
 * Issue #573 defect D: this path used to `.slice(0, MAX_SUBDOMAINS)` BEFORE
 * counting, so `totalSubdomains` could never exceed the cap and the overflow
 * line could never render — strictly worse than the crt.sh path. Totals are now
 * taken over the full deduped set and the slice is applied afterwards.
 */
function buildCertstreamResult(
	domain: string,
	names: string[],
	certificateCount: number | undefined,
	upstream?: { truncated?: boolean; timedOut?: boolean },
	owned?: OwnedIndexCoverage,
	rawEntries?: unknown,
): SubdomainDiscoveryResult {
	const entries = parseOwnedEntries(rawEntries);
	const domainLower = domain.toLowerCase();
	const domainSuffix = `.${domainLower}`;
	const subdomains: DiscoveredSubdomain[] = [];

	for (const name of names) {
		const lower = name.trim().toLowerCase().replace(/\.$/, '');
		if (!lower) continue;

		const isWildcard = lower.startsWith('*.');
		const comparable = isWildcard ? lower.slice(2) : lower;
		if (!isWildcard && comparable === domainLower) continue;
		if (comparable !== domainLower && !comparable.endsWith(domainSuffix)) continue;

		const entry = entries.get(comparable);
		subdomains.push({
			subdomain: lower,
			firstSeen: entry?.firstSeen ?? '',
			lastSeen: entry?.lastSeen ?? entry?.firstSeen ?? '',
			issuer: entry?.issuer ?? '',
			...(entry?.notAfter ? { notAfter: entry.notAfter } : {}),
			...(entry?.wildcardBase && !isWildcard ? { wildcardBase: true } : {}),
			certCount: 1,
			isWildcard,
			isExpired: entry?.notAfter ? Date.parse(entry.notAfter) < Date.now() : false,
		});
	}

	// Deduplicate
	const seen = new Map<string, DiscoveredSubdomain>();
	for (const sd of subdomains) {
		const existing = seen.get(sd.subdomain);
		if (existing) {
			existing.certCount++;
		} else {
			seen.set(sd.subdomain, sd);
		}
	}

	// Count over the WHOLE deduped set; slice only what we return.
	const dedupedAll = Array.from(seen.values());
	const deduped = dedupedAll.slice(0, MAX_SUBDOMAINS);
	const wildcardCerts = dedupedAll.filter((s) => s.isWildcard).length;

	const issues: SubdomainIssue[] = [];
	if (wildcardCerts > 0) {
		issues.push({
			type: 'wildcard_exposure',
			severity: 'info',
			detail: `${wildcardCerts} wildcard subdomain${wildcardCerts > 1 ? 's' : ''} found`,
		});
	}

	// Shadow subdomain detection — whole set, bounded rows (see MAX_PER_NAME_ISSUES).
	let shadowRows = 0;
	let shadowTotal = 0;
	for (const sd of dedupedAll) {
		if (sd.isWildcard) continue;
		const label = sd.subdomain.replace(domainSuffix, '').replace(/\.$/, '');
		if (label.includes('.')) continue;
		if (!COMMON_SUBDOMAINS.has(label)) {
			shadowTotal++;
			if (shadowRows >= MAX_PER_NAME_ISSUES) continue;
			shadowRows++;
			issues.push({
				type: 'shadow_subdomain',
				severity: 'info',
				detail: `${sd.subdomain} is not a common service name — verify it is authorized`,
			});
		}
	}
	if (shadowTotal > shadowRows) {
		issues.push({
			type: 'shadow_subdomain',
			severity: 'info',
			detail: `…and ${shadowTotal - shadowRows} further subdomains are not common service names (rows capped at ${MAX_PER_NAME_ISSUES} for readability; see the full list in the structured result)`,
		});
	}

	const sourceIndexExhausted = !upstream?.truncated && !upstream?.timedOut;
	// The fast path answers from ONE aggregator and never asks crt.sh or
	// Certspotter — `buildCtCoverage` turns that into an explicit `notConsulted`
	// list rather than letting a single opinion read as consensus.
	const flags = enumerationFlags(dedupedAll.length, deduped.length, ['certstream'], sourceIndexExhausted, [
		{
			source: 'certstream',
			outcome: dedupedAll.length === 0 ? 'empty' : 'ok',
			contributed: true,
			indexExhausted: sourceIndexExhausted,
			...(owned ? { ownedIndex: owned } : {}),
		},
	]);
	// A timed-out / truncated upstream read is `sourceIndexExhausted: false`, so
	// the floor is decided here even though `partial: true` is spread on later.
	const count = countContract(dedupedAll.length, wildcardCerts, countBasisFor(flags), dedupedAll.filter((s) => s.wildcardBase).length);
	if (flags.coverage && dedupedAll.length > 0) {
		issues.unshift(sampleCaveatIssue(flags.coverage, dedupedAll.length, wildcardCerts, count.countBasis, undefined, count.wildcardBases));
	}

	return {
		domain,
		totalSubdomains: dedupedAll.length,
		totalCertificates: certificateCount ?? dedupedAll.length,
		subdomains: deduped,
		wildcardCerts,
		expiredCerts: dedupedAll.filter((s) => s.isExpired).length,
		uniqueIssuers: [...new Set(dedupedAll.map((s) => s.issuer).filter(Boolean))],
		issues,
		...flags,
		...count,
	};
}

/**
 * Build an empty result. `sourceUnavailable` distinguishes a CT lookup failure
 * (crt.sh non-OK / network error) from a successful query that found nothing.
 * `partial` indicates the deadline tripped before a stage could run.
 *
 * Every call carries a `high`-severity `unconfirmed_zero` issue: `isError`
 * (set by the handler for `sourceUnavailable`) is dropped by structured
 * consumers that read `issues[]` directly, so a bare `totalSubdomains: 0` +
 * `issues: []` reads as a confidently-verified absence of subdomains — the
 * success-shaped-zero this tool must never produce. CT logs are indirect
 * evidence at best (a subdomain with no certificate never appears in them),
 * so even a query that ran to completion cannot *positively* confirm zero
 * subdomains — it can only report that no certificate-issuance evidence was
 * found.
 */
function emptyResult(domain: string, sourceUnavailable = false, partial = false, meta?: EnumerationMeta): SubdomainDiscoveryResult {
	// A source outage or a budget trip is by definition not an exhaustive read —
	// never let an empty error read as a confident "none found".
	const sourceIndexExhausted = sourceUnavailable || partial ? false : (meta?.sourceIndexExhausted ?? true);
	const flags = enumerationFlags(0, 0, meta?.sources, sourceIndexExhausted, meta?.attempts);
	return {
		domain,
		totalSubdomains: 0,
		totalCertificates: 0,
		subdomains: [],
		wildcardCerts: 0,
		expiredCerts: 0,
		uniqueIssuers: [],
		issues: [
			{
				type: 'unconfirmed_zero',
				severity: 'high',
				detail: sourceUnavailable
					? `Certificate Transparency enumeration for ${domain} did not complete — this zero-subdomain result reflects a lookup failure, not a confirmed absence of subdomains.`
					: `No Certificate Transparency source has positively confirmed ${domain} has zero subdomains — CT logs only capture certificate issuance, so this is an unconfirmed measurement, not a verified absence.`,
			},
		],
		sourceUnavailable,
		...(partial ? { partial: true } : {}),
		...flags,
		// A zero from an outage or a budget trip is a floor of zero, not a sample
		// of zero — the shape must say so as loudly as the `unconfirmed_zero` issue.
		...countContract(0, 0, countBasisFor({ ...flags, partial, sourceUnavailable })),
	};
}

/**
 * Remediation prose for a total CT failure, split by WHY each source failed.
 *
 * The banner used to end "retry shortly" unconditionally. That is correct for an
 * upstream outage and actively misleading for a timeout: Certspotter returns
 * HTTP 504 `{"code":"timeout"}` for domains with a large certificate population
 * ("domains with a huge number of sub-domains or certificates" — its own words)
 * while answering smaller domains in the same window. Measured 2026-08-21:
 * `meta.com` timed out repeatedly; `anthropic.com` returned 200 / 43 KB. So the
 * timeout is a deterministic property of the DOMAIN under an unpaginated query,
 * not a transient property of the SOURCE — telling the caller to retry sends
 * them into a loop that cannot terminate, on precisely the largest estates.
 *
 * `notConsulted` is reported separately because it is not a failure at all: the
 * source was never asked (typically unbound in this deployment). Folding it into
 * "unavailable" implies three sources were tried when only two were (#735).
 */
/** Subject-verb agreement for a source list ("certstream was" / "a, b were"). */
function wasWere(sources: readonly string[]): string {
	return sources.length === 1 ? 'was' : 'were';
}

function ctFailureGuidance(domain: string, coverage: CtCoverage | undefined): string {
	const perSource = coverage?.perSource ?? [];
	const timedOut = perSource.filter((s) => s.outcome === 'timeout').map((s) => s.source);
	const limited = perSource.filter((s) => s.outcome === 'rate_limited').map((s) => s.source);
	const restricted = perSource.filter((s) => s.outcome === 'provider_restricted').map((s) => s.source);
	const denied = perSource.filter((s) => s.outcome === 'access_denied').map((s) => s.source);
	const errored = perSource.filter((s) => s.outcome === 'http_error' || s.outcome === 'error').map((s) => s.source);
	const never = coverage?.notConsulted ?? [];

	const parts: string[] = [];
	if (timedOut.length > 0) {
		// A timeout outcome does not distinguish a local abort from a provider-side timeout.
		// Name the configured budget without claiming a particular upstream status or cause.
		const upstreamCapped = timedOut.filter((s) => s === 'certspotter');
		const budgetCapped = timedOut.filter((s) => s !== 'certspotter');
		if (upstreamCapped.length > 0) {
			parts.push(
				`${upstreamCapped.join(', ')} did not complete within the ${CERTSPOTTER_TIMEOUT_MS / 1000}s per-source CT budget (CERTSPOTTER_TIMEOUT_MS). Whether the caller deadline or an upstream timeout ended the request was not established; repeatability and whether retrying will help were not measured.`,
			);
		}
		for (const source of budgetCapped) {
			const pslCrtsh = source === 'crtsh' && isPublicSuffixApex(domain);
			const budgetMs = pslCrtsh ? CT_SOURCE_TIMEOUT_MS_PSL_APEX : CT_SOURCE_TIMEOUT_MS;
			const budgetName = pslCrtsh ? 'CT_SOURCE_TIMEOUT_MS_PSL_APEX' : 'CT_SOURCE_TIMEOUT_MS';
			parts.push(
				`${source} did not answer inside this tool's ${budgetMs / 1000}s per-source CT budget (${budgetName} — the knob that bounds this source; SCAN_TIMEOUT_MS does not apply here). Why it was slow was not measured, so a retry may or may not help.`,
			);
		}
	}
	if (limited.length > 0) {
		parts.push(
			`${limited.join(', ')} rate-limited this caller (HTTP 429). Back off; the response does not establish this caller's credential tier or which provider limit was reached.`,
		);
	}
	if (restricted.length > 0) {
		// The provider's OWN claim about its own policy, stated without repeating a
		// word of its body. What it does not say matters as much: this response is
		// evidence about THIS request only, so the guidance must not go on to rule
		// out a different credential, source, or related name — none was measured.
		parts.push(
			`${restricted.join(', ')} REFUSED this query (HTTP 403) and declared the reason itself: the query is not permitted for this caller's access plan. An identical retry is refused identically — this is not a transient error. Whether another access level or CT source can cover this name was not measured here.`,
		);
	}
	if (denied.length > 0) {
		// A 403 with nothing recognizable in it. The refusal is a measurement; the
		// reason is not, so naming one would invent a provider claim. Saying it
		// "may be transient — a retry is worthwhile" would invent the opposite.
		parts.push(
			`${denied.join(', ')} refused this request (HTTP 403) without declaring a reason, so WHY was not established — do not read it as a restriction on this name. The same request is refused the same way; only a changed request could differ.`,
		);
	}
	if (errored.length > 0) {
		parts.push(`${errored.join(', ')} returned an upstream error, which may be transient — a retry is worthwhile.`);
	}
	if (never.length > 0) {
		// Two different reasons wear the same label (#738 item 2). `certstream` is the
		// only source gated on a binding, so "not configured in this deployment" is a
		// TRUE statement about it and a false one about a public API that needs no
		// configuration at all — telling an operator to go configure Certspotter sends
		// them after something that does not exist.
		const unbound = never.filter((s) => s === 'certstream');
		const unspent = never.filter((s) => s !== 'certstream');
		if (unbound.length > 0) parts.push(`${unbound.join(', ')} ${wasWere(unbound)} never consulted: not configured in this deployment.`);
		if (unspent.length > 0) {
			parts.push(
				`${unspent.join(', ')} ${wasWere(unspent)} never consulted: no budget remained after the earlier source(s), so no fallback source was reached. This is a budget outcome, not a configuration one — ${unspent.join(', ')} needs no binding.`,
			);
		}
	}
	// Only reachable if a source failed with an outcome outside the known set.
	if (parts.length === 0) return 'Retry shortly.';
	return parts.join(' ');
}

/** Format subdomain discovery result as human-readable text. */
export function formatSubdomainDiscovery(result: SubdomainDiscoveryResult, format: OutputFormat = 'full'): string {
	// Both zero-ish branches carry the per-source coverage line: "which source
	// failed" is the first thing a caller needs in order to judge a zero.
	const coverageLine = result.coverage ? `\n${formatCoverageLine(result.coverage)}` : '';

	if (result.sourceUnavailable) {
		return `Subdomain Discovery: ${result.domain} — Certificate Transparency source unavailable; could not enumerate subdomains. This does not mean the domain has no subdomains. ${ctFailureGuidance(result.domain, result.coverage)}${coverageLine}`;
	}
	if (result.totalSubdomains === 0) {
		// A STALE empty set is not a confident "none found" — say so, or the
		// original failure mode (an unreliable answer read as authoritative)
		// comes back through the zero branch.
		return result.stale
			? `${staleBanner(result)}\n\nSubdomain Discovery: ${result.domain} — the cached enumeration contains no subdomains; this is NOT a confirmed empty result.${coverageLine}`
			: `Subdomain Discovery: ${result.domain} — no subdomains found in Certificate Transparency logs (unconfirmed: CT logs only capture certificate issuance, so this is not a verified absence)${coverageLine}`;
	}

	const body = format === 'compact' ? formatCompact(result) : formatFull(result);
	const banners: string[] = [];
	// The sample caveat leads, UNCONDITIONALLY. The dangerous production shape was
	// a clean, exhausted, single-source answer — no banner fired, and the reader
	// took 165 names for a bank's estate. A caveat that only appears when
	// something visibly went wrong is the same false confidence in a new place.
	banners.push(sampleBanner(result));
	if (result.stale) banners.push(staleBanner(result));
	else if (result.cached) banners.push(cachedBanner(result));
	// Distinct from `stale` (served from the last-known-good cache): `partial`
	// here means a live source answered but timed out mid-query, so the data
	// shown is real but the enumeration may be incomplete. Skip when `stale`
	// already fired for this result — the stale banner already says the data
	// may not be current, and the two flags are not expected to co-occur from
	// the paths that set `partial:true` with real subdomain data.
	if (result.partial && !result.stale) banners.push(partialBanner());
	return banners.length > 0 ? `${banners.join('\n\n')}\n\n${body}` : body;
}

/**
 * The standing sample caveat + per-source coverage line, prepended to EVERY
 * rendered result.
 *
 * Falls back to fixed prose when `coverage` is absent (a hand-built fixture, or
 * a payload cached before this contract existed) — the caveat is never the thing
 * that goes missing.
 */
function sampleBanner(result: SubdomainDiscoveryResult): string {
	if (!result.coverage) {
		return `ℹ️ CT SAMPLE — NOT AN INVENTORY: ${result.totalSubdomains} is a LOWER BOUND. A host that has never had a publicly-logged certificate does not appear in Certificate Transparency at all.`;
	}
	return `ℹ️ CT SAMPLE — NOT AN INVENTORY: ${result.coverage.caveat}\n${formatCoverageLine(result.coverage)}`;
}

/**
 * Cache notice for a result served inside the fresh-read window.
 *
 * Deliberately NOT the staleness banner: nothing is degraded here and no source
 * is down, so the wording must not imply an outage. What the caller does need to
 * know is that this is a snapshot with an age, and how to force a live read.
 */
function cachedBanner(result: SubdomainDiscoveryResult): string {
	const age = result.cacheAgeMinutes ?? 0;
	const ageText = age < 1 ? 'less than a minute' : `${age} minute${age === 1 ? '' : 's'}`;
	return `ℹ️ CACHED (${ageText} old): served from a recent Certificate Transparency enumeration rather than a new query. Pass \`force_refresh\` for a guaranteed-live read.`;
}

/** Staleness notice prepended when a result came from the last-known-good cache. */
function staleBanner(result: SubdomainDiscoveryResult): string {
	const age = result.cacheAgeMinutes ?? 0;
	const ageText =
		age < 60 ? `${age} minute${age === 1 ? '' : 's'}` : `${Math.floor(age / 60)} hour${Math.floor(age / 60) === 1 ? '' : 's'}`;
	return `⚠️ STALE RESULT (cached ${ageText} ago): every live Certificate Transparency source is currently unreachable, so this is the last known good enumeration — not a fresh one. Newly-issued certificates may be missing.`;
}

/**
 * Honest overflow/completeness lines for a rendered subdomain list.
 *
 * Two distinct truths, reported separately (issue #573 defect A): how many
 * enumerated names the TEXT is not showing, and whether the ENUMERATION itself
 * was complete. The old wording collapsed both into "…and N more", which under
 * a capped upstream fetch under-states the remainder and reads as reassurance —
 * bnz.co.nz rendered "and 40 more" when ~320 more existed.
 */
function overflowLines(result: SubdomainDiscoveryResult, shownCount: number, style: 'compact' | 'full'): string[] {
	const lines: string[] = [];
	const hidden = Math.max(0, result.totalSubdomains - shownCount);
	const incomplete = result.sourceIndexExhausted === false;

	if (hidden > 0) {
		// "at least N" — never a bare N — once the enumeration is known partial.
		const count = incomplete ? `at least ${hidden}` : `${hidden}`;
		lines.push(style === 'compact' ? ` ...and ${count} more` : `_...and ${count} more subdomains not shown_`);
	}

	if (incomplete) {
		const source = result.sources && result.sources.length > 0 ? result.sources.join(', ') : 'the Certificate Transparency source';
		// Escalation ON TOP of the standing sample caveat: not merely "CT can't see
		// everything", but "we did not even finish reading the source we used".
		const throttled = result.coverage?.perSource.some((s) => s.source === 'certspotter' && s.contributed && s.httpStatus === 429);
		const note = throttled
			? `⚠️ SOURCE INDEX NOT EXHAUSTED (${source}). CertSpotter rate-limited a later page (HTTP 429). The count is a lower bound. Wait for the rate limit to reset before retrying.`
			: `⚠️ SOURCE INDEX NOT EXHAUSTED (${source}): we stopped reading this source before its index ended, so ${result.totalSubdomains} is short even of what THIS source holds.`;
		lines.push(style === 'compact' ? ` ${note}` : `_${note}_`);
	}

	return lines;
}

/** Partial notice prepended when a live source answered but timed out mid-query. */
function partialBanner(): string {
	return `⚠️ PARTIAL RESULT: the Certificate Transparency source timed out before finishing this enumeration — the subdomains below are real, but there may be more that were not found in time.`;
}

/**
 * The headline count, honest about wildcards and about a floor (#866).
 *
 * Derives the basis for payloads that predate the contract (hand-built
 * fixtures, cache entries written before it) so an old payload can never
 * render as a bare count by omission.
 */
function headlineCount(result: SubdomainDiscoveryResult): string {
	const split = concreteWildcardSplit(result.totalSubdomains, result.wildcardCerts, result.wildcardBases);
	const basis = result.countBasis ?? countBasisFor(result);
	return basis === 'floor'
		? `at least ${result.totalSubdomains} subdomains observed (${split})`
		: `${result.totalSubdomains} subdomains (${split})`;
}

/** Appended to a floor headline so the qualifier sits ON the number, not three fields away. */
function floorSuffix(result: SubdomainDiscoveryResult): string {
	return (result.countBasis ?? countBasisFor(result)) === 'floor' ? ' — FLOOR from an incomplete read, not a count' : '';
}

/** Compact format: concise one-line-per-subdomain output. */
function formatCompact(result: SubdomainDiscoveryResult): string {
	const lines: string[] = [];
	lines.push(
		`Subdomain Discovery: ${result.domain} — ${headlineCount(result)} (${result.totalCertificates} certificates)${floorSuffix(result)}`,
	);
	if (result.uniqueIssuers.length > 0) {
		lines.push(`Issuers: ${result.uniqueIssuers.map((i) => sanitizeOutputText(i, 60)).join(', ')}`);
	}

	// Text rendering is capped well below the structural cap — the full list
	// stays in `structuredContent`.
	const shown = result.subdomains.slice(0, MAX_RENDERED_SUBDOMAINS);
	for (const sd of shown) {
		const tags: string[] = [];
		if (sd.isWildcard) tags.push('[WILDCARD]');
		if (sd.isExpired) tags.push('[EXPIRED]');
		const tagStr = tags.length > 0 ? ` ${tags.join(' ')}` : '';
		const lastDate = sd.lastSeen.slice(0, 10);
		lines.push(
			` ${sanitizeOutputText(sd.subdomain, 80)} (${sd.certCount} cert${sd.certCount !== 1 ? 's' : ''}, last: ${lastDate}, ${sanitizeOutputText(sd.issuer, 40)})${tagStr}`,
		);
	}

	lines.push(...overflowLines(result, shown.length, 'compact'));

	if (result.issues.length > 0) {
		lines.push('');
		lines.push('Issues:');
		for (const issue of result.issues) {
			const icon = issue.severity === 'high' ? '!!' : issue.severity === 'medium' ? '!' : '-';
			lines.push(` ${icon} [${issue.severity.toUpperCase()}] ${sanitizeOutputText(issue.detail, 200)}`);
		}
	}

	return lines.join('\n');
}

/** Full format: detailed output with headers and all metadata. */
function formatFull(result: SubdomainDiscoveryResult): string {
	const lines: string[] = [];
	lines.push(`# Subdomain Discovery: ${result.domain}`);
	lines.push(`Total: ${headlineCount(result)} across ${result.totalCertificates} certificates${floorSuffix(result)}`);
	lines.push(`Issuers: ${result.uniqueIssuers.map((i) => sanitizeOutputText(i, 60)).join(', ')}`);
	lines.push(`Wildcards: ${result.wildcardCerts} | Expired: ${result.expiredCerts}`);
	lines.push('');

	lines.push('## Subdomains');
	// ~4 lines per host, so the rendered list is capped far below the structural
	// cap; the complete list is in the structured payload.
	const shown = result.subdomains.slice(0, MAX_RENDERED_SUBDOMAINS);
	for (const sd of shown) {
		const tags: string[] = [];
		if (sd.isWildcard) tags.push('🔓 WILDCARD');
		if (sd.isExpired) tags.push('⏰ EXPIRED');
		const tagStr = tags.length > 0 ? ` [${tags.join(', ')}]` : '';
		lines.push(`**${sanitizeOutputText(sd.subdomain, 80)}**${tagStr}`);
		lines.push(`  Certs: ${sd.certCount} | First: ${sd.firstSeen.slice(0, 10)} | Last: ${sd.lastSeen.slice(0, 10)}`);
		lines.push(`  Issuer: ${sanitizeOutputText(sd.issuer, 80)}`);
		lines.push('');
	}

	const overflow = overflowLines(result, shown.length, 'full');
	if (overflow.length > 0) {
		lines.push(...overflow);
		lines.push('');
	}

	if (result.issues.length > 0) {
		lines.push('## Issues');
		for (const issue of result.issues) {
			const icon = issue.severity === 'high' ? '🔴' : issue.severity === 'medium' ? '🟠' : issue.severity === 'low' ? '🟡' : '🔵';
			lines.push(`${icon} [${issue.severity.toUpperCase()}] ${sanitizeOutputText(issue.detail, 300)}`);
		}
	}

	return lines.join('\n');
}
