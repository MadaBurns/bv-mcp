// SPDX-License-Identifier: BUSL-1.1

import type { CheckCategory, CheckResult, CheckStatus, CheckVerdict, Finding, Severity } from '../types';
import { CATEGORY_DISPLAY_WEIGHTS, CATEGORY_PENALTY_CAPS, SEVERITY_PENALTIES } from '../types';
import { isCheckMeasured } from './evidence';
import { sanitizeFindingMetadata, sanitizeStructuredString } from './metadata-sanitize';

export type { CheckCategory, CheckResult, CheckStatus, CheckVerdict, Finding, Severity };
export { CATEGORY_DISPLAY_WEIGHTS, CATEGORY_PENALTY_CAPS, SEVERITY_PENALTIES };

export type { CategoryTier } from '../types';
export { CATEGORY_TIERS } from '../types';
export type { ScanScore } from '../types';

/** Display/UI weight distribution for categories — re-exported from types for convenience. */

/** Severity penalty multipliers — re-exported from types for convenience. */

export type FindingConfidence = 'deterministic' | 'heuristic' | 'verified';

function isExplicitConfidence(value: unknown): value is FindingConfidence {
	return value === 'deterministic' || value === 'heuristic' || value === 'verified';
}

/**
 * Infer how strongly a finding can be trusted based on available evidence.
 * - verified: explicit proof (currently only supported on takeover checks)
 * - heuristic: signal-based or partial-evidence checks
 * - deterministic: direct record/protocol validation
 *
 * ⚠️ The prose sniff at the bottom is a DISPLAY/analytics heuristic. It must never be the
 * thing that keeps a finding from zeroing its category — that decision belongs on
 * `metadata.missingControl` (see {@link declaredMissingControl}), which outranks prose in
 * BOTH directions. `missing-control-intent.audit.test.ts` enumerates every `createFinding`
 * site in this package and fails if any of them would start zeroing once the sniff is
 * removed, so a new check cannot quietly acquire a prose-shaped defence.
 *
 * The `'among tested selectors'` literal that used to sit in this list was deleted with
 * that guard: it existed solely for `check-dkim.ts`'s "No DKIM records found among tested
 * selectors" finding, which declares `confidence: 'heuristic'` (and now
 * `missingControl: false`) outright, so the literal never reached that finding and matched
 * nothing else in either source tree. Rewording that title is now provably score-neutral.
 */
export function inferFindingConfidence(finding: Finding): FindingConfidence {
	const declared = finding.metadata?.confidence;
	if (isExplicitConfidence(declared)) return declared;

	if (finding.category === 'subdomain_takeover') {
		const status = finding.metadata?.verificationStatus;
		if (status === 'verified') return 'verified';
		return 'heuristic';
	}

	const text = `${finding.title} ${finding.detail}`.toLowerCase();
	if (
		text.includes('common selectors') ||
		text.includes('inferred') ||
		text.includes('manual review') ||
		text.includes('possible') ||
		text.includes('potential') ||
		text.includes('could indicate')
	) {
		return 'heuristic';
	}

	return 'deterministic';
}

function withConfidenceMetadata(finding: Finding): Finding {
	const confidence = inferFindingConfidence(finding);
	return {
		...finding,
		metadata: {
			...(finding.metadata ?? {}),
			confidence,
		},
	};
}

/**
 * Compute the score for a single check category based on its findings.
 * Starts at 100 and deducts points based on finding severities.
 *
 * When `category` is supplied and present in `CATEGORY_PENALTY_CAPS`, the
 * total penalty is capped before clamping — this preserves discriminative
 * power between "many same-class findings" and "single catastrophic finding"
 * in categories like `subdomain_takeover` where a single upstream resource
 * deletion can produce many same-class findings (e.g., one AWS NLB deletion
 * orphaning 9 subdomains). Categories without a cap retain the legacy
 * uncapped-then-clamped behavior.
 *
 * Backwards-compatible: omitting `category` keeps the original behavior.
 */
export function computeCategoryScore(findings: Finding[], category?: CheckCategory): number {
	let penalty = 0;
	for (const finding of findings) {
		// `penaltyOverride` decouples the displayed severity from the score penalty:
		// a finding can carry a triage-facing severity label (e.g. DNSSEC `high`)
		// while applying a different, fixed deduction. Honored only when numeric;
		// anything else falls back to the severity default.
		const override = finding.metadata?.penaltyOverride;
		penalty += typeof override === 'number' ? override : SEVERITY_PENALTIES[finding.severity];
	}
	if (category !== undefined) {
		const cap = CATEGORY_PENALTY_CAPS[category];
		if (cap !== undefined && penalty > cap) {
			penalty = cap;
		}
	}
	return Math.max(0, Math.min(100, 100 - penalty));
}

/**
 * Regex for detecting missing control patterns in finding text.
 * The "no … record" gap is a bounded `[^\r\n]{1,64}` (not `.+\s+`): the old
 * `.+\s+record` had two overlapping unbounded quantifiers, giving polynomial
 * backtracking on a long no-"record" string (CWE-1333 / js/polynomial-redos).
 * The bound is well above any real finding phrase ("No SPF record found").
 */
const MISSING_CONTROL_REGEX = /(no\s+[^\r\n]{1,64}\srecord|missing|required|not\s+found)/i;

/**
 * Metadata key a call site can use to DECLARE substrings of its own prose that are
 * subject data rather than authored assertion (see {@link redactSubjectData}). Use it
 * whenever a `high`/`critical` finding interpolates a value that is not structurally
 * recognisable as a host/URL/email — a raw record token, a DKIM selector, an upstream
 * error string. Values are matched case-insensitively as plain substrings.
 */
export const SUBJECT_TERMS_METADATA_KEY = 'subjectTerms';

/**
 * Redaction placeholder. Deliberately a NON-whitespace, non-letter character: replacing
 * a token with the empty string could splice two halves of the prose together and
 * MANUFACTURE a match ("not <host> found" → "not  found"). `-` blocks that join while
 * still satisfying the `no\s+…\srecord` gap, so authored prose keeps matching exactly
 * as it did before.
 */
const REDACTED = '-';

/** A URL — wholly runtime-derived (policy URLs, BIMI logo URLs). Leading punctuation already trimmed. */
const URL_TOKEN = /^(?:https?|ftp):\/\//i;

/**
 * A contact address echoed from a record (SOA RNAME, DMARC `rua=` / `ruf=`) — local part,
 * an at-sign, then a dotted host. Written in prose rather than as a literal example: the
 * repo-safety scanner's `real-email-address` rule matches an address-shaped literal even in
 * a comment, and blocking a commit over a doc example is not worth the illustration.
 */
const EMAIL_TOKEN = /^[^\s@]{1,64}@[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)*\.[a-z]{2,63}$/i;

/**
 * A DNS name: two or more labels, the last alphabetic (a TLD). Leading `_` is allowed so
 * `_dmarc.example.com` / `_mta-sts.example.com` are recognised. Anchored and label-bounded
 * — every quantifier is capped and the `.` separators make the label partition unique, so
 * there is no ambiguity for a backtracking engine to explore (CWE-1333, same care as
 * MISSING_CONTROL_REGEX above).
 */
const HOST_TOKEN = /^_?[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)*\.[a-z]{2,63}$/i;

/** Longest DNS name (RFC 1035 §2.3.4) — anything longer is prose, not a name. */
const MAX_NAME_LENGTH = 255;

const LEADING_PUNCT = /^[^\p{L}\p{N}_]+/u;

/** Single word character. Used for a LINEAR trailing-run scan — see below. */
const WORD_CHAR = /[\p{L}\p{N}_]/u;

/**
 * Length of the token's trailing non-word run.
 *
 * Semantically identical to `/[^\p{L}\p{N}_]+$/u`, but linear instead of quadratic.
 * That regex is unanchored on the LEFT, so on a long non-word run that does not reach the
 * end of the string the engine retries from every start position and backtracks the whole
 * run each time: O(N²). This matters because the string is attacker-controlled and
 * UNBOUNDED — `sanitizeDnsData` explicitly does not truncate `detail`, and checks such as
 * `check-svcb-https.ts` interpolate a raw DNS record value into it, so a scanned domain
 * picks both the length and the bytes. Measured on `AAAA` + N×`/` + `A`, one call:
 * 8KB→37ms, 16KB→143ms, 32KB→560ms, 64KB→2,215ms of Worker CPU.
 *
 * Scanning backwards costs O(trailing run) with no backtracking. Surrogate pairs are
 * stepped as single code points so astral letters still terminate the run, matching the
 * `u`-flag regex this replaces.
 */
function trailingPunctuationLength(value: string): number {
	let end = value.length;
	while (end > 0) {
		let start = end - 1;
		const unit = value.charCodeAt(start);
		if (unit >= 0xdc00 && unit <= 0xdfff && end >= 2) {
			const high = value.charCodeAt(end - 2);
			if (high >= 0xd800 && high <= 0xdbff) start = end - 2;
		}
		if (WORD_CHAR.test(value.slice(start, end))) break;
		end = start;
	}
	return value.length - end;
}

function escapeForRegex(value: string): string {
	return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Project a finding's prose onto the text its AUTHOR wrote, with the scan SUBJECT's own
 * data removed.
 *
 * Why this exists: `MISSING_CONTROL_REGEX` is an inference about what the check author
 * asserted ("this control is absent"). ~28 `high`/`critical` emission sites interpolate
 * runtime values into that same prose — the scanned domain, its nameserver and MX
 * hostnames, the policy URLs derived from it, tokens echoed out of its own records. Those
 * values are DATA ABOUT the subject, never an assertion about a control, so they must be
 * unable to arm (or disarm) the gate.
 *
 * Measured in production 2026-08-20: `github.com` and `missingkids.org` produced
 * byte-identical unsigned-zone DNSSEC findings and scored 60/passed vs 0/failed, purely
 * because `${target}` supplied the substring "missing" to a sentence whose static text
 * (`check-dnssec.ts:139-142`) deliberately avoided every trigger word. Since `dnssec` is a
 * critical category in every profile, that also tripped the 64 critical-gap ceiling and
 * published a D grade for the National Center for Missing & Exploited Children.
 *
 * The projection is used ONLY for the missing-control decision. Nothing customer-visible
 * changes: titles, details and metadata are emitted verbatim.
 *
 * Redacted: declared {@link SUBJECT_TERMS_METADATA_KEY} substrings, URLs, email
 * addresses, and DNS-name-shaped tokens. NOT redacted: bare single-label runtime values
 * (a DKIM selector, an SPF mechanism keyword, an upstream error phrase) — those are
 * indistinguishable from prose and must be declared via `subjectTerms` instead.
 */
export function redactSubjectData(text: string, subjectTerms?: readonly string[]): string {
	let working = text;

	if (subjectTerms) {
		for (const term of subjectTerms) {
			if (typeof term !== 'string') continue;
			const trimmed = term.trim();
			// Too short to be subject data worth hiding, long enough to dismantle a trigger
			// word from the inside. No MISSING_CONTROL_REGEX trigger is shorter than 6
			// characters, so a 2-3 character term cannot be the thing being concealed — but
			// `p=no` would strip the `no` out of a `not found` in the same finding's prose and
			// silently DISARM a genuine zeroing (measured: "Record not found" → "Record -t
			// found", gate true → false). The risk is one-directional: `-` substitution means
			// redaction can never splice a new match into existence, only destroy one. 4 matches
			// the `core.length < 4` floor applied to host/email tokens below.
			if (trimmed.length < 4) continue;
			working = working.replace(new RegExp(escapeForRegex(trimmed), 'gi'), REDACTED);
		}
	}

	return working
		.split(/(\s+)/)
		.map((token) => {
			if (token.length === 0 || /^\s+$/.test(token)) return token;
			const lead = LEADING_PUNCT.exec(token)?.[0] ?? '';
			const rest = token.slice(lead.length);
			if (URL_TOKEN.test(rest)) return `${lead}${REDACTED}`;
			const trailLength = trailingPunctuationLength(rest);
			const trail = rest.slice(rest.length - trailLength);
			const core = rest.slice(0, rest.length - trailLength);
			if (core.length < 4 || core.length > MAX_NAME_LENGTH) return token;
			if (EMAIL_TOKEN.test(core) || HOST_TOKEN.test(core)) return `${lead}${REDACTED}${trail}`;
			return token;
		})
		.join('');
}

function declaredSubjectTerms(finding: Finding): readonly string[] | undefined {
	const declared = finding.metadata?.[SUBJECT_TERMS_METADATA_KEY];
	if (!Array.isArray(declared)) return undefined;
	return declared.filter((v): v is string => typeof v === 'string');
}

/**
 * Determine whether findings for a category indicate a fundamentally missing control.
 * Requires both a missing-control text pattern AND deterministic/verified confidence
 * to avoid false zeroing from heuristic checks (e.g., DKIM selector probing).
 *
 * The pattern is tested against a SUBJECT-DATA-FREE projection of the prose — see
 * {@link redactSubjectData}. The regex and its semantics for authored prose are unchanged.
 */
export function scoreIndicatesMissingControl(findings: Finding[]): boolean {
	return findings.some((f) => {
		// Order matters for COST, not just clarity. The two cheap structural gates run
		// first so the projection — which walks attacker-controlled, unbounded prose — is
		// only ever computed for a finding that could actually zero a category. Evaluating
		// it eagerly made an `info` finding pay the full redaction cost.
		if (f.severity !== 'critical' && f.severity !== 'high') return false;
		// inferFindingConfidence already performs the validated declared-then-infer read
		// (isExplicitConfidence, else inference). Re-reading metadata.confidence here with a
		// bare cast let an out-of-union declared value — garbage from an unvalidated cache
		// re-read, or a non-string — silently disarm zeroing instead of falling through to
		// inference like an undeclared finding does.
		const confidence = inferFindingConfidence(f);
		if (confidence !== 'deterministic' && confidence !== 'verified') return false;

		const terms = declaredSubjectTerms(f);
		return MISSING_CONTROL_REGEX.test(redactSubjectData(f.detail, terms)) || MISSING_CONTROL_REGEX.test(redactSubjectData(f.title, terms));
	});
}

/**
 * Read a finding's EXPLICIT missing-control declaration, or `undefined` when its author
 * made none.
 *
 * `true` — "I measured, and the control is absent." `false` — "I measured, and whatever my
 * prose happens to say, this is NOT an assertion that the control is absent." Absent — no
 * declaration; the legacy prose inference decides.
 *
 * Only a real boolean counts. A non-boolean value (garbage from an unvalidated cache
 * re-read, a stringified `"false"`) reads as "undeclared" and falls through to prose rather
 * than silently arming or disarming the gate.
 */
export function declaredMissingControl(finding: Finding): boolean | undefined {
	const declared = finding.metadata?.missingControl;
	return typeof declared === 'boolean' ? declared : undefined;
}

/**
 * Canonical missing-control decision for a set of findings.
 *
 * Every scoring layer must use this predicate so category zeroing, the email bonus and the
 * critical-gap ceiling cannot disagree about the same evidence. Measurement status is
 * intentionally not accepted here: callers operating on whole check results must gate this
 * predicate with `isCheckMeasured`.
 *
 * ## The declaration outranks the prose, in BOTH directions
 *
 * Per finding: an explicit {@link declaredMissingControl} is the answer; only an
 * UNDECLARED finding falls through to {@link scoreIndicatesMissingControl}'s regex.
 *
 * The `false` direction is the half that was missing, and it is what a check needs in order
 * to be correct by construction rather than by copywriting. Two live sites depended on
 * wording alone:
 *
 * - `check-dnssec.ts`'s unsigned-zone finding carried an in-source note that its detail
 *   "deliberately avoids 'no … record / missing / not found'". An unsigned zone is a graded
 *   −40 deficiency (category 60), NOT a zero — but nothing except that sentence enforced it,
 *   and `dnssec` is a critical category in every profile, so a reword would have capped whole
 *   domains at the 64 ceiling (prints C on `ScanScore.grade`, D only on the NIST scale).
 * - `check-dkim.ts`'s "No DKIM records found among tested selectors" MATCHES the regex; it was
 *   held back only by its `confidence: 'heuristic'` metadata, with a literal in
 *   {@link inferFindingConfidence} standing by as a second, prose-shaped defence.
 *
 * Both now declare `missingControl: false`, so their titles and details are ordinary prose
 * again: editable, translatable, and unable to move a score.
 *
 * The scope is deliberately one finding, not the whole result: a category that also emits a
 * genuinely absent-control finding still zeroes on THAT finding. A `false` declaration
 * retracts one claim, it does not immunise a check.
 */
export function findingsIndicateMissingControl(findings: Finding[]): boolean {
	return findings.some((f) => declaredMissingControl(f) ?? scoreIndicatesMissingControl([f]));
}

/**
 * Canonical partial-enforcement decision for a set of findings (scoring model 1.26.0).
 *
 * "Partial enforcement" means the control is PRESENT and ACTIVE but stops short of its
 * full setting — DMARC `p=quarantine`, or any `p=` with `pct<100`. It is neither a missing
 * control (the category is not zeroed) nor a clean pass: in the profiles where the category
 * is critical, the generic engine caps the overall score at `partialEnforcementCeiling`
 * (94 → NIST display A, never A+).
 *
 * STRUCTURAL ONLY, by design. Unlike {@link findingsIndicateMissingControl} there is no
 * prose-inference leg: a check author declares the state with `metadata.partialEnforcement:
 * true` or it does not exist. The 2026-08-20 incident (a scanned domain's own name supplying
 * the substring "missing" and zeroing a category — see {@link redactSubjectData}) is the
 * reason a second prose-driven gate is not being added.
 *
 * A finding that ALSO declares `missingControl: true` does not count: missing beats partial,
 * and the engine's partial-enforcement ceiling is skipped for any category the critical-gap
 * ceiling already owns. Measurement status is intentionally not accepted here: callers
 * operating on whole check results must gate this predicate with `isCheckMeasured`.
 */
export function findingsIndicatePartialEnforcement(findings: Finding[]): boolean {
	return findings.some((f) => f.metadata?.partialEnforcement === true && f.metadata?.missingControl !== true);
}

/**
 * Build a CheckResult from a category and its findings.
 * A check fails (passed=false) if the score is below 50, if findings indicate
 * a fundamentally missing security control (e.g., no SPF/DMARC record), or if
 * any finding carries explicit `missingControl: true` metadata.
 *
 * `recordPresent` is purely observational ("was a record published at all") and is NEVER read by
 * the scoring path — it exists so consumers can answer "is this control configured?" without
 * misusing `controlPresent` (which conflates absent with inactive) or a score band. See
 * {@link CheckResult.recordPresent}.
 *
 * `metadata` carries POLICY-STRENGTH facts a compliance consumer needs and the three booleans
 * above cannot express: "is SPF at `-all`?", "is MTA-STS at `mode: enforce`?". Like
 * `recordPresent` it is observational and NEVER read by the scoring path.
 *
 * Why it lives here rather than on a finding, the way DMARC's `metadata.partialEnforcement`
 * does: that pattern works only because `p=quarantine` always emits a finding. The states a
 * compliance consumer must AFFIRM are the correct ones, and those are silent — `-all` emits no
 * SPF finding and `mode: enforce` emits no MTA-STS finding at all. A finding-attached signal
 * therefore cannot express them. Attaching the value to the result instead also keeps it out of
 * reach of prose inference, which is forbidden here (see {@link findingsIndicatePartialEnforcement}).
 *
 * Absent stays absent: a caller that did not determine the value passes nothing, and the key
 * never appears. Never synthesise a default — "unmeasured" and "measured as none" are different
 * facts, and collapsing them is the false-affirmative shape these signals exist to prevent.
 */
/**
 * The `all` mechanism's qualifier on a published SPF record, or `no-all-mechanism`
 * when the record omits it entirely (a `redirect=` record, say). A domain with NO
 * SPF record reports nothing — {@link spfAllQualifier} returns `undefined` — because
 * "nothing published" and "published, permissive" are different facts.
 */
export type SpfAllQualifier = '-all' | '~all' | '?all' | '+all' | 'no-all-mechanism';

/** MTA-STS policy mode, as read from a policy file that was actually fetched and parsed. */
export type MtaStsPolicyMode = 'enforce' | 'testing' | 'none';

const SPF_ALL_QUALIFIERS: readonly string[] = ['-all', '~all', '?all', '+all', 'no-all-mechanism'];
const MTA_STS_MODES: readonly string[] = ['enforce', 'testing', 'none'];

/**
 * Read the SPF `all` qualifier off a check result, or `undefined` when it was not
 * determined (no SPF record, or a check that never ran).
 *
 * Use this instead of matching finding prose: the qualifier appears in finding titles
 * ("Permissive SPF: +all") but prose inference is forbidden here, and the COMPLIANT
 * value `-all` emits no finding at all, so prose could never affirm it.
 */
export function spfAllQualifier(result: CheckResult): SpfAllQualifier | undefined {
	const value = result.metadata?.spfAll;
	return typeof value === 'string' && SPF_ALL_QUALIFIERS.includes(value) ? (value as SpfAllQualifier) : undefined;
}

/**
 * Did the SPF check find that any server passes SPF for the domain, through `+all` or addresses
 * that cover every server, in its own record or in one it includes or redirects to? `?all` is not this: it refuses nobody, but
 * nobody passes. Nor is a `+all` that receivers do not reach, because of a second SPF record, say.
 * `false` means "not found", which includes a check that never ran.
 *
 * Unlike {@link spfAllQualifier}, which is the term the domain publishes itself, this follows its
 * includes and redirects. Use it instead of matching "Permissive SPF" titles: `?all` shares them.
 */
export function spfAllowsAnySender(result: CheckResult): boolean {
	return result.findings.some((finding) => finding.category === 'spf' && finding.metadata?.allowsAnySender === true);
}

/**
 * Read the MTA-STS policy mode off a check result, or `undefined` when it was not
 * determined — no `_mta-sts` TXT record, or a policy file that could not be fetched
 * or parsed. `undefined` is NOT `none`: treating an unreadable policy as mode `none`
 * would be an affirmative claim from zero evidence.
 */
export function mtaStsPolicyMode(result: CheckResult): MtaStsPolicyMode | undefined {
	const value = result.metadata?.mtaStsMode;
	return typeof value === 'string' && MTA_STS_MODES.includes(value) ? (value as MtaStsPolicyMode) : undefined;
}

/**
 * A DMARC policy tag's value as PUBLISHED, with two distinct non-policy members.
 *
 * - `none` / `quarantine` / `reject` — the three RFC 9989 §4.7 policy values.
 * - `not-specified` — a DMARC record exists and OMITS this tag. A distinct fact
 *   from "no record at all", which reports `undefined` instead. Never collapse
 *   the two: an absent `sp=` means subdomains inherit `p=` (§4.7), whereas an
 *   absent record means nothing is published, and reporting either as `none`
 *   would invent an exposure that was never measured.
 * - `invalid` — the tag is published carrying a value outside the union. Also a
 *   MEASURED fact, and equally not `none`.
 */
export type DmarcPolicyValue = 'none' | 'quarantine' | 'reject' | 'not-specified' | 'invalid';

const DMARC_POLICY_VALUES: readonly string[] = ['none', 'quarantine', 'reject', 'not-specified', 'invalid'];

function dmarcPolicyMetadata(result: CheckResult, key: string): DmarcPolicyValue | undefined {
	const value = result.metadata?.[key];
	return typeof value === 'string' && DMARC_POLICY_VALUES.includes(value) ? (value as DmarcPolicyValue) : undefined;
}

/**
 * The DMARC `p=` tag on the record that was found, or `undefined` when no DMARC
 * record was found at all.
 *
 * ⚠️ This is the tag AS PUBLISHED on the record, which on an inherited result is
 * the ORGANIZATIONAL DOMAIN's `p=`, not the effective policy for the queried
 * name (that resolves through `sp=`). Pair it with
 * {@link dmarcRecordInheritedFromParent} before treating it as "this name's
 * policy". For the plain question "is this domain enforcing?", `controlPresent`
 * already answers it and is the cheaper oracle.
 */
export function dmarcPolicyTag(result: CheckResult): DmarcPolicyValue | undefined {
	return dmarcPolicyMetadata(result, 'dmarcPolicy');
}

/**
 * The DMARC `sp=` tag — the policy for EXISTING subdomains of the Organizational
 * Domain.
 *
 * RFC 9989 §4.7, verbatim: `sp` "applies only to existing subdomains of the
 * message's Organizational Domain in the DNS hierarchy and not to the
 * Organizational Domain itself." So `sp=none` says nothing whatsoever about the
 * apex policy, and a consumer must never read it as weakening `p=`.
 */
export function dmarcSubdomainPolicy(result: CheckResult): DmarcPolicyValue | undefined {
	return dmarcPolicyMetadata(result, 'dmarcSubdomainPolicy');
}

/**
 * The DMARC `np=` tag — the policy for NON-EXISTENT subdomains.
 *
 * RFC 9989 §4.7, verbatim: "If the 'np' tag is absent, the policy specified by
 * the 'sp' tag (if the 'sp' tag is present) or the policy specified by the 'p'
 * tag (if the 'sp' tag is not present) MUST be applied for non-existent
 * subdomains." That np -> sp -> p fallback is the CONSUMER's to apply; this
 * reader reports the tag, and `not-specified` means the chain falls through.
 * Resolving the chain inside the signal would destroy the evidence a consumer
 * needs to explain its own verdict.
 */
export function dmarcNonExistentSubdomainPolicy(result: CheckResult): DmarcPolicyValue | undefined {
	return dmarcPolicyMetadata(result, 'dmarcNonExistentSubdomainPolicy');
}

/**
 * Whether the found DMARC record publishes a `pct=` tag at all — `undefined`
 * when no record was found.
 *
 * PRESENCE, not value, and deliberately so. RFC 9989 Appendix A.6 ("Removal of
 * the `pct` Tag") removes it from the specification outright, so `pct=100` is as
 * out-of-spec as `pct=50`; a value-bearing signal would invite a consumer to
 * treat 100 as fine. It is also a boolean rather than the raw token because
 * top-level `metadata` does NOT pass through `sanitizeFindingMetadata`
 * (see {@link CheckResult.metadata}), and the raw token is subject-controlled.
 *
 * The SEPARATE question "is enforcement partial?" is already answered by
 * {@link findingsIndicatePartialEnforcement}, which the classifier sets for any
 * `pct<100`. This signal does not duplicate it.
 */
export function dmarcPctTagPresent(result: CheckResult): boolean | undefined {
	const value = result.metadata?.dmarcPctPresent;
	return typeof value === 'boolean' ? value : undefined;
}

/**
 * Whether the DMARC record was found ABOVE the queried name by the RFC 9989
 * §4.10 tree walk — i.e. the queried name is itself a subdomain inheriting its
 * Organizational Domain's record.
 *
 * A consumer reasoning about subdomain posture MUST gate on this: on an
 * inherited result the queried name is the subdomain, so `sp=` describes the
 * name in hand rather than a gap beneath it.
 */
export function dmarcRecordInheritedFromParent(result: CheckResult): boolean | undefined {
	const value = result.metadata?.dmarcInheritedFromParent;
	return typeof value === 'boolean' ? value : undefined;
}

/**
 * Derive the one-word verdict for a check result. Reads completion status and findings only,
 * never the score. `not_assessed` wins over everything: an unmeasured check has no verdict
 * about the target, whatever findings it carries.
 */
export function deriveCheckVerdict(result: CheckResult): CheckVerdict {
	if (!isCheckMeasured(result.checkStatus) || result.verdictWithheld === true) return 'not_assessed';
	const { findings } = result;
	if (findings.length > 0 && findings.every((f) => f.metadata?.assessment === 'not_assessed' || f.metadata?.inconclusive === true)) {
		return 'not_assessed';
	}
	if (!result.passed || findings.some((f) => f.severity !== 'info') || findingsIndicateMissingControl(findings)) return 'findings';
	return 'clean';
}

/** Return the result with its `verdict` (re)derived from its current state. Call after any override of `checkStatus`, `passed` or `findings`. */
export function withVerdict<T extends CheckResult>(result: T): T {
	return { ...result, verdict: deriveCheckVerdict(result) };
}

export function buildCheckResult(
	category: CheckCategory,
	findings: Finding[],
	controlPresent?: boolean,
	recordPresent?: boolean,
	metadata?: Record<string, unknown>,
): CheckResult {
	const normalizedFindings = findings.map(withConfidenceMetadata);
	const score = computeCategoryScore(normalizedFindings, category);
	const hasMissingControl = findingsIndicateMissingControl(normalizedFindings);
	const passed = score >= 50 && !hasMissingControl;
	return withVerdict({
		category,
		passed,
		score: hasMissingControl ? 0 : score,
		findings: normalizedFindings,
		// Only set when the caller provides a determination; left absent (undefined) otherwise so
		// consumers can distinguish "definitively absent" (false) from "not determined" (undefined).
		...(controlPresent === undefined ? {} : { controlPresent }),
		...(recordPresent === undefined ? {} : { recordPresent }),
		...(metadata === undefined ? {} : { metadata }),
	});
}

/**
 * Create a finding object with the given parameters.
 */
export function createFinding(
	category: CheckCategory,
	title: string,
	severity: Severity,
	detail: string,
	metadata?: Record<string, unknown>,
): Finding {
	// Sanitize detail with the shared structured-string sanitizer used by metadata,
	// so both LLM-facing channels stay in lockstep.
	const sanitized = sanitizeStructuredString(detail);
	// F7 (OWASP LLM01): `title` is the THIRD LLM-facing channel out of this function, and until
	// now the only unsanitized one -- despite production code interpolating fully
	// attacker-controlled DNS data into it. `checks/check-dkim.ts` builds
	// `Unknown DKIM key type: ${keyTypeMatch[1]}` from a `k=` capture on the scanned domain's raw
	// DKIM TXT record, so whoever controls a domain submitted for scanning controls that
	// substring verbatim. The title reaches an LLM through BOTH the prose report and the MCP
	// `structuredContent` findings array; sanitizing here covers both at once, rather than at one
	// emission site where the two channels can silently drift apart.
	const sanitizedTitle = sanitizeStructuredString(title);
	// F7 (OWASP LLM01): metadata reaches the LLM verbatim via the MCP
	// `structuredContent` channel, so sanitize attacker-influenceable STRING values
	// here at the chokepoint (control bytes, code-fence/markdown injection, over-long
	// strings) while preserving numeric/boolean/enum fields scoring & formatters rely
	// on. Generalizes the per-tool F7 opt-ins (`src/lib/sanitize-upstream.ts`).
	const sanitizedMetadata = sanitizeFindingMetadata(metadata);
	return {
		category,
		title: sanitizedTitle,
		severity,
		detail: sanitized,
		...(sanitizedMetadata ? { metadata: sanitizedMetadata } : {}),
	};
}
