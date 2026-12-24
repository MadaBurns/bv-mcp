// SPDX-License-Identifier: BUSL-1.1

/**
 * Shared types for @blackveil/dns-checks
 *
 * Copyright (c) 2023-2026 BLACKVEIL Security
 * Licensed under BUSL-1.1
 */

// SPDX-License-Identifier: BUSL-1.1

/**
 * Answer strings TOGETHER with the response code they were projected from — the
 * `DNSQueryFunction` return value with the one field it discards kept.
 */
export interface DNSQueryOutcome {
	/** Answer `data` strings of the requested type — identical to `DNSQueryFunction`'s return. */
	records: string[];
	/**
	 * The RFC 1035 §4.1.1 response code (DoH JSON `Status`) the records came from.
	 *
	 * `undefined` means this adapter has no rcode channel, NOT that something failed:
	 * the caller's prior behaviour must stand. `isInconclusiveRcode` (./dns-rcode) is
	 * the single rule that reads this field, and it answers `false` for `undefined`.
	 */
	rcode?: number;
}

/** Options a check passes to an injected DNS query. An adapter may ignore any of them. */
export interface DNSQueryOptions {
	timeout?: number;
	/** Set on a second try: ask the resolver again and do not answer from an HTTP cache of the first reply. */
	fresh?: boolean;
}

/** {@link DNSQueryFunction}'s query, with the rcode kept instead of discarded. */
export type RcodeAwareDNSQueryFunction = (domain: string, recordType: string, options?: DNSQueryOptions) => Promise<DNSQueryOutcome>;

/**
 * DNS query function — dependency injection interface.
 *
 * ⚠️ The `Promise<string[]>` projection ERASES the difference between
 * NOERROR-with-no-answers (a measurement: this name publishes no such record) and
 * SERVFAIL/REFUSED (a measurement FAILURE: the resolver could not answer). A DoH endpoint
 * answers HTTP 200 for both, so nothing throws, and a check that concludes from an EMPTY
 * result files a confident `missingControl` for a control it never observed — zeroing a
 * scored category from underneath the `checkStatus` abstention discipline (#638 / #639).
 *
 * `withRcode` is the escape hatch, and it is OPTIONAL on purpose: an adapter that has no
 * rcode channel (a hand-rolled resolver, a test double, a wrapper that composes queries)
 * simply omits it and every consumer keeps its pre-existing behaviour. A check that draws
 * a conclusion from an empty answer set should reach for it through `queryWithRcode`
 * (./dns-rcode), which falls back to the plain call when it is absent. It is the SAME
 * lookup at the SAME cost — the rcode is kept rather than thrown away — so a call site
 * that switches over adds no query.
 */
export interface DNSQueryFunction {
	(domain: string, recordType: string, options?: DNSQueryOptions): Promise<string[]>;
	withRcode?: RcodeAwareDNSQueryFunction;
}

/**
 * Raw DoH-style DNS response for checks that need the AD flag or full Answer array.
 * Mirrors the subset of DoH JSON response used by DNSSEC and NS checks.
 */
export interface RawDNSResponse {
	AD?: boolean;
	/**
	 * DNS response code (RFC 1035 §4.1.1 RCODE) from the DoH JSON `Status` field.
	 * Optional and additive: hand-built responses (and the AD-flag-only adapters some
	 * consumers pass) simply omit it, and every consumer treats `undefined` as "rcode
	 * unknown" rather than as a failure.
	 *
	 * It exists because the `DNSQueryFunction` (`string[]`) projection ERASES the
	 * difference between NOERROR-with-no-answers (a measurement: this name has no such
	 * record) and SERVFAIL/REFUSED (a measurement FAILURE: the resolver could not
	 * answer). A DoH endpoint returns HTTP 200 for both, so neither throws, and a check
	 * reading only the projected string array will report a broken delegation as a
	 * confident "no record" — see the SMTP DANE conflation in issue #639.
	 */
	Status?: number;
	/**
	 * `TTL` is optional and additive: the Worker-side DoH adapters already pass the
	 * raw `Answer` array through verbatim (whose entries carry `TTL`), so declaring
	 * it here surfaces a field that was previously discarded by the `DNSQueryFunction`
	 * (`string[]`) projection. Consumers that build responses by hand may omit it.
	 */
	Answer?: Array<{ type: number; data: string; TTL?: number }>;
}

/**
 * Extended DNS query function that returns the full DoH-style response.
 * Used by DNSSEC and NS checks that need the AD flag or answer type filtering.
 */
export type RawDNSQueryFunction = (
	domain: string,
	recordType: string,
	dnssecFlag?: boolean,
	options?: DNSQueryOptions,
) => Promise<RawDNSResponse>;

/**
 * Fetch function — dependency injection interface for HTTP-based checks.
 * Matches the standard fetch() API signature.
 */
export type FetchFunction = (url: string, init?: RequestInit) => Promise<Response>;

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type FindingConfidence = 'deterministic' | 'heuristic' | 'verified';

export type CheckCategory =
	| 'spf'
	| 'dmarc'
	| 'dkim'
	| 'dnssec'
	| 'ssl'
	| 'mta_sts'
	| 'ns'
	| 'caa'
	| 'subdomain_takeover'
	| 'mx'
	| 'bimi'
	| 'tlsrpt'
	| 'lookalikes'
	| 'shadow_domains'
	| 'txt_hygiene'
	| 'http_security'
	| 'dane'
	| 'ptr'
	| 'mx_reputation'
	| 'srv'
	| 'zone_hygiene'
	| 'dane_https'
	| 'svcb_https'
	| 'subdomailing'
	| 'brand_discovery'
	| 'authoritative_dns_infra'
	| 'dnskey_strength'
	// NON-SCORING categories — see NON_SCORING_CATEGORIES below.
	| 'web_content'
	| 'csp_quality'
	| 'hsts_preload'
	| 'http_redirect'
	| 'security_txt'
	| 'cert_posture';

/**
 * Categories whose results are reported but NEVER scored.
 *
 * A weight of 0 is not enough on its own to keep a category out of the score. A result
 * still reaches the verified-critical penalty, the summary counts, the evidence
 * attempted/completed ratio and profile detection, and a 'hardening' category ignores
 * weight entirely. So `computeScanScore`, `detectDomainContext` and `computeScanEvidence`
 * drop these results before any other use. A non-scoring result therefore produces
 * output identical to the same call without it.
 *
 * Every member stays in the 'protective' tier with weight 0 in every table, as a second
 * line of defence.
 */
export const NON_SCORING_CATEGORIES: ReadonlySet<CheckCategory> = new Set<CheckCategory>([
	'web_content',
	'csp_quality',
	'hsts_preload',
	'http_redirect',
	'security_txt',
	'cert_posture',
]);

/** True when a result's category feeds the score, i.e. is not in {@link NON_SCORING_CATEGORIES}. */
export function isScoringResult(result: { category: CheckCategory }): boolean {
	return !NON_SCORING_CATEGORIES.has(result.category);
}

/** Three-tier classification for check categories: core (critical baseline), protective (active risk mitigation), hardening (advanced posture). */
export type CategoryTier = 'core' | 'protective' | 'hardening';

/** Maps every check category to its tier classification. */
export const CATEGORY_TIERS: Record<CheckCategory, CategoryTier> = {
	spf: 'core',
	dmarc: 'core',
	dkim: 'core',
	dnssec: 'core',
	ssl: 'core',
	subdomain_takeover: 'protective',
	http_security: 'protective',
	mta_sts: 'protective',
	mx: 'protective',
	caa: 'protective',
	ns: 'protective',
	lookalikes: 'protective',
	shadow_domains: 'protective',
	// Former hardening categories. Scoring model 2.0.0 moved them into the weighted protective
	// tier: the binary, divisor-normalised hardening tier let a roster change (adding or
	// dropping one check) move every other check's share. Their per-profile importance
	// (PROFILE_WEIGHTS) now decides how much each counts; most are 0.
	dane: 'protective',
	ptr: 'protective',
	bimi: 'protective',
	tlsrpt: 'protective',
	txt_hygiene: 'protective',
	mx_reputation: 'protective',
	srv: 'protective',
	zone_hygiene: 'protective',
	dane_https: 'protective',
	svcb_https: 'protective',
	subdomailing: 'protective',
	brand_discovery: 'protective',
	authoritative_dns_infra: 'core',
	dnskey_strength: 'protective',
	// Non-scoring: 'protective' with weight 0 in every table. Never 'hardening': that tier
	// (kept in the published type, empty since 2.0.0) is binary pass/fail and ignores weight.
	web_content: 'protective',
	csp_quality: 'protective',
	hsts_preload: 'protective',
	http_redirect: 'protective',
	security_txt: 'protective',
	cert_posture: 'protective',
};

export interface Finding {
	category: CheckCategory;
	title: string;
	severity: Severity;
	detail: string;
	metadata?: Record<string, unknown>;
}

export type CheckStatus = 'completed' | 'timeout' | 'error';

/**
 * What a check result says, in one word, ahead of any score or finding list.
 *
 * - `clean`        - the check ran and found nothing to report.
 * - `findings`     - the check ran and found something (a failed result, or any finding above `info`).
 * - `not_assessed` - the check could not run or did not finish; there is no verdict about the target.
 *
 * `not_assessed` is never a pass and never a failure. It is derived from the check's completion
 * status, never from its score. Display-only: `passed` and the score rule do not read it.
 */
export type CheckVerdict = 'clean' | 'findings' | 'not_assessed';

export interface CheckResult {
	category: CheckCategory;
	passed: boolean;
	score: number;
	findings: Finding[];
	/** One-word outcome that leads the result's headline. See {@link CheckVerdict}. Absent only on results re-read from a store written before this field existed; derive it with `deriveCheckVerdict`. */
	verdict?: CheckVerdict;
	/** Execution status of the check. Absent or 'completed' means the check ran normally. 'timeout'/'error' indicate failed execution — findings are unreliable and category score is forced to 0. */
	checkStatus?: CheckStatus;
	/** When true, the result is incomplete (e.g. timeout) and should not be cached long-term. */
	partial?: boolean;
	/** True when no verdict was issued; score/passed remain unchanged. False/absent does not imply measurement: still check status/refusals. */
	verdictWithheld?: boolean;
	/**
	 * Whether the checked control is *meaningfully present and active* — distinct from `passed`.
	 * `true` = an active record/response was observed (real mail MX, non-revoked DKIM key, MTA-STS
	 * policy record, DMARC-enforcing BIMI, reachable HTTPS, CAA records). `false` = definitively
	 * absent or inactive (no MX / null MX, all-revoked DKIM, no record, non-enforcing BIMI,
	 * unreachable HTTPS). `undefined` = could not be determined (e.g. the DNS query failed).
	 *
	 * `passed` is unsafe as a presence proxy: an absent-but-not-penalized control (e.g. MTA-STS on a
	 * non-mail domain) still yields `passed === true`. Profile detection (`detectDomainContext`) reads
	 * this instead of `passed`/finding prose. Only the checks `detectDomainContext` consumes set it.
	 *
	 * ⚠️ `controlPresent === false` does NOT mean "nothing is published" — it deliberately conflates
	 * ABSENT with INACTIVE, because its consumer only cares whether the control is doing work. A
	 * published `p=none` DMARC record and a domain with no DMARC record at all BOTH read `false`.
	 * If you need "was a record published", read {@link CheckResult.recordPresent} instead.
	 */
	controlPresent?: boolean;
	/**
	 * Whether the control's record/artifact was **published at all** — purely observational, and
	 * deliberately orthogonal to {@link CheckResult.controlPresent}'s "active/enforcing" question.
	 *
	 * `true` = a record was observed, however weak or misconfigured (a `p=none` DMARC, a duplicated
	 * TLS-RPT, an HTTPS/SVCB record with no ALPN). `false` = nothing was published. `undefined` =
	 * could not be determined (the query failed) or this check does not report the signal.
	 *
	 * The two flags answer different questions and a consumer must not substitute one for the other:
	 *
	 * | state                        | recordPresent | controlPresent |
	 * | ---------------------------- | ------------- | -------------- |
	 * | no DMARC record              | `false`       | `false`        |
	 * | `p=none` (published, weak)   | `true`        | `false`        |
	 * | `p=reject`                   | `true`        | `true`         |
	 *
	 * Added because consumers rendering per-check UI need "is this control configured?" and were
	 * reaching for `controlPresent`/`passed`/score-band heuristics, each of which mislabels a
	 * published-but-weak control as unconfigured. Score-neutral: nothing in the scoring path reads it.
	 */
	recordPresent?: boolean;
	/**
	 * Optional structured metadata on the result. Written from two places:
	 * the check WRAPPER (e.g. certificate enrichment, read at
	 * `handlers/tool-formatters.ts` as `metadata.certificate`), and CORE checks
	 * for policy-strength signals — `spfAll` and `mtaStsMode`, read via the
	 * `spfAllQualifier()` / `mtaStsPolicyMode()` helpers in `scoring/model`.
	 * (This said "not the core package" until 2026-09-13, when the core began
	 * writing it.)
	 *
	 * Score-neutral: nothing in the scoring path reads it. Note it does NOT pass
	 * through `sanitizeFindingMetadata`, which `createFinding` applies to FINDING
	 * metadata — so only check-controlled values belong here, never raw
	 * subject-supplied text.
	 */
	metadata?: Record<string, unknown>;
}

/**
 * Coverage of a single scan. Emitted on EVERY `ScanScore` so a caller can always
 * judge for itself how much of the scan actually ran, whether or not a grade was
 * produced.
 *
 * - `attempted` — number of `CheckResult`s handed to the scorer, not counting
 *   non-scoring ones (`NON_SCORING_CATEGORIES`).
 * - `completed` — those whose `checkStatus` is `'completed'`, or ABSENT (an absent
 *   status means the same thing; only the degraded paths set it explicitly).
 * - `ratio`     — `completed / attempted`, and `0` when `attempted === 0`.
 */
export interface ScanEvidence {
	attempted: number;
	completed: number;
	ratio: number;
}

export interface ScanScore {
	/**
	 * Overall 0–100 score, or `null` when the scan produced NO gradeable
	 * measurement (domain does not resolve, zone unresolvable, scoring bundle
	 * failed). `null` means "not measured" — it is NOT a zero. Consumers must
	 * exclude it from comparison, ranking and policy evaluation; in JS
	 * `null < n` is `true` and `null - n` is `NaN`, so coercion inverts
	 * exactly the decisions that matter. Narrow with `isGraded()`.
	 */
	overall: number | null;
	/** Canonical 9-band grade letter, or `null` when `overall` is null. Never a sentinel string. */
	grade: string | null;
	// Only measured categories are present; omitted categories have no score.
	categoryScores: Partial<Record<CheckCategory, number>>;
	findings: Finding[];
	summary: string;
	/**
	 * Points earned per scoring tier (core/protective/hardening) for the overall
	 * score — the tier-weighted composition behind the headline number, as opposed
	 * to the per-category `categoryScores`. Structurally identical to `TierBreakdown`
	 * (scoring/generic); kept inline here because `types` is a leaf module that
	 * `scoring/generic` imports from. Optional: absent only for the degenerate
	 * no-checks result.
	 */
	tierBreakdown?: { core: number; protective: number; hardening: number };
	/**
	 * Critical categories whose control was measured MISSING, arming the critical-gap
	 * ceiling (64). Mirrors `GenericScanScore.criticalGaps`; surfaced here since scoring
	 * model 1.26.0 so a consumer can tell WHICH ceiling produced a capped `overall`
	 * rather than inferring it from the number. Optional: present only on a graded result
	 * (additive — older results simply lack the key). Empty array when no ceiling armed.
	 */
	criticalGaps?: CheckCategory[];
	/**
	 * Critical categories whose control is present and active but PARTIALLY enforced
	 * (DMARC `p=quarantine` / `pct<100`), arming the partial-enforcement ceiling (94 —
	 * the top of NIST display A). Disjoint from `criticalGaps`: missing beats partial.
	 * Same presence rule as `criticalGaps`. Scoring model 1.26.0.
	 */
	partialEnforcementGaps?: CheckCategory[];
	/**
	 * Coverage of this scan: how many checks were attempted and how many completed.
	 * Present on EVERY result, graded or not, so a consumer can always judge the
	 * scan's own reliability rather than inferring it from a missing grade.
	 */
	evidence: ScanEvidence;
	/**
	 * `true` when the scan did not complete enough of its attempted checks to be
	 * graded, so `overall` and `grade` are `null`. This includes the zero-results
	 * case (`evidence.attempted === 0`) — a published SSOT must not hand out a
	 * confident grade for zero submitted evidence. `StructuredScanResult.measured
	 * === false` is a separate, Worker-layer signal for "the domain never
	 * resolved at all"; it is not implied or replaced by this flag.
	 */
	evidenceInsufficient?: boolean;
	/** Human-readable explanation when `evidenceInsufficient` is `true`. Safe to render verbatim. */
	evidenceNote?: string;
}

/**
 * @deprecated Display-only and matches no live weight table; use `PROFILE_WEIGHTS`. Removal at the next major.
 *
 * Display/UI weights for the category registry. NOT used in scoring, and NOT a distribution:
 * the values sum to 1.32, not 1. They do not match any live profile; the score weights come
 * from `PROFILE_WEIGHTS` (profiles.ts). `IMPORTANCE_WEIGHTS` (engine.ts) is a separate table
 * that only orders findings in a fix plan. Neither is a scoring weight.
 */
export const CATEGORY_DISPLAY_WEIGHTS: Record<CheckCategory, number> = {
	spf: 0.15,
	dmarc: 0.15,
	dkim: 0.15,
	dnssec: 0.15,
	ssl: 0.15,
	mta_sts: 0.05,
	ns: 0.05,
	caa: 0.05,
	subdomain_takeover: 0.1,
	mx: 0,
	bimi: 0,
	tlsrpt: 0.02,
	lookalikes: 0,
	shadow_domains: 0,
	txt_hygiene: 0,
	http_security: 0.05,
	dane: 0,
	ptr: 0,
	mx_reputation: 0,
	srv: 0,
	zone_hygiene: 0,
	dane_https: 0,
	svcb_https: 0,
	subdomailing: 0.05,
	brand_discovery: 0,
	authoritative_dns_infra: 0.2,
	dnskey_strength: 0,
	web_content: 0,
	csp_quality: 0,
	hsts_preload: 0,
	http_redirect: 0,
	security_txt: 0,
	cert_posture: 0,
};

/** Severity penalty multipliers applied to the category score */
export const SEVERITY_PENALTIES: Record<Severity, number> = {
	critical: 40,
	high: 25,
	medium: 15,
	low: 5,
	info: 0,
};

/**
 * Maximum total penalty per category. When a category accumulates many findings of the
 * same class, the raw penalty sum can exceed the base score (100) and saturate the
 * category score at 0 — losing the distinction between "many same-class findings" and
 * "one truly catastrophic finding".
 *
 * This map caps per-category penalty BEFORE clamping to [0, 100]. Categories omitted
 * from the map retain the legacy uncapped-then-clamped behavior, preserving all
 * existing test expectations across the non-takeover category surface.
 *
 * Initial coverage: only `subdomain_takeover`. The takeover sweep is the one category
 * where a single upstream resource deletion (e.g., the x.ai AWS NLB cluster: 9 dangling
 * subdomains) routinely produces many same-class findings, all of which represent
 * the SAME operational miss rather than independent compounding risks.
 *
 * Cap = 75 means: even with 5+ MEDIUM findings (15×5=75) or 2 CRITICAL findings
 * (40×2=80→75), the category score floors at 25/100 rather than 0/100. Preserves
 * discriminative power between "broken" (25-49) and "system-critical missing" (0).
 */
export const CATEGORY_PENALTY_CAPS: Partial<Record<CheckCategory, number>> = {
	subdomain_takeover: 75,
};

export type ZoneDelegationStatus =
	| 'apex' // scanned label IS its zone apex (registrable domain, or has its own NS RRset)
	| 'inherited' // not delegated; posture governed by an ancestor zone apex
	| 'undelegated_broken' // no NS anywhere up to the registrable apex (genuine failure)
	| 'unknown'; // resolver could not determine (timeout/error) — inconclusive

export interface ZoneContext {
	/** The exact hostname that was scanned. */
	scannedLabel: string;
	/** PSL registrable domain — the hard floor the walk never crosses. */
	registrableDomain: string;
	/** True when the scanned label is (or is equivalent to) its own zone apex. */
	isApex: boolean;
	/** Nearest ancestor (<= registrableDomain) that owns an NS RRset. */
	zoneApex: string;
	/** NS records at zoneApex (empty for undelegated_broken/unknown). */
	apexNsRecords: string[];
	/** How the label relates to its zone apex. */
	delegationStatus: ZoneDelegationStatus;
}
