// SPDX-License-Identifier: BUSL-1.1

/**
 * Generic scoring engine for @blackveil/dns-checks
 *
 * Accepts string keys (not concrete `CheckCategory`) so any consumer can plug in
 * their own check vocabulary. The existing `computeScanScore` (which uses `CheckResult[]`
 * and `CheckCategory`) is already a thin wrapper around this function.
 *
 * Three-tier formula:
 * - **Core** (default 75 pts): Weighted accumulation. `missingControls[key]=true` zeros the contribution.
 * - **Protective** (default 25 pts): Weighted accumulation. No missing control zeroing.
 * - **Hardening** (default 0 pts, retired in model 2.0.0): Binary pass/fail from `hardeningPassed` map. Only submitted keys count.
 * - **Email bonus**: default 0 (+5/+3/+2 by DMARC quality only when configured; configurable keys).
 * - **Provider modifier**: Average of providerConfidence values, centered at 0.5, clamped to -2..+2.
 *   Computed and returned for analytics only — NEVER applied to the overall score.
 * - **Critical penalty**: -criticalOverallPenalty (default 0) if findingSeverityCounts.critical > 0.
 * - **Critical gap ceiling**: If any non-transient criticalCategories key has missingControls=true,
 *   cap at criticalGapCeiling (default 64).
 * - **Partial-enforcement ceiling**: If any non-transient criticalCategories key has
 *   partialEnforcement=true and is NOT a missing control, cap at partialEnforcementCeiling
 *   (default 94 — the top of NIST display A). Applied after the critical gap ceiling, so the
 *   two compose as min(); a key the critical-gap ceiling already owns is never double-listed.
 *   Ordering this preserves for a critical DMARC: absent/none (64) < partial (≤94) < full reject.
 */

import type { CategoryTier } from '../types';
import type { ScoringConfig } from './config';
import { DEFAULT_SCORING_CONFIG } from './config';
import { scoreToGrade } from './engine';

/** Finding severity counts for summary generation and critical penalty. */
export interface FindingSeverityCounts {
	critical: number;
	high: number;
	medium: number;
	low: number;
	info: number;
}

/** Mapping of the three email-related keys to arbitrary category key names. */
export interface EmailBonusKeyMap {
	spf: string;
	dkim: string;
	dmarc: string;
}

/**
 * Generic scoring context — all inputs needed to compute a score.
 * Keys are arbitrary strings, not tied to `CheckCategory`.
 */
export interface GenericScoringContext {
	/** Category key → score (0–100). Absent keys default to 100. */
	categoryScores: Partial<Record<string, number>>;

	/** Category key → tier classification. Only keys present here participate in scoring. */
	tierMap: Record<string, CategoryTier>;

	/** Category key → importance weight. Must cover all keys in tierMap. */
	weights: Record<string, number>;

	/** Category keys that trigger the critical gap ceiling when missing. */
	criticalCategories: string[];

	/** Whether this context is eligible for the email bonus. */
	emailBonusEligible: boolean;

	/** Category key → true if the control is fundamentally missing (deterministic/verified). */
	missingControls: Record<string, boolean>;

	/**
	 * Category key → whether the control was OBSERVED working (`CheckResult.controlPresent`).
	 * A key is present only when the check DETERMINED the value; an undetermined or
	 * unsubmitted category is absent from the map, and absent is NOT `false`.
	 *
	 * Read only by the email bonus, which needs an AFFIRMATIVE reading and cannot get one
	 * from `missingControls` — see the bonus block below. Optional and additive: a caller
	 * that omits it keeps the pre-1.35.0 behaviour exactly.
	 */
	controlPresent?: Record<string, boolean>;

	/**
	 * Category key → true if the control is present and active but PARTIALLY enforced
	 * (structurally declared via `metadata.partialEnforcement: true` on a measured finding;
	 * never prose-inferred). Drives the partial-enforcement ceiling on criticalCategories
	 * keys. Optional: absent means no key is partially enforced.
	 */
	partialEnforcement?: Record<string, boolean>;

	/** Hardening category key → true if passed. Only submitted keys count. */
	hardeningPassed: Record<string, boolean>;

	/** Category key → true if the check suffered a transient failure (excluded from scoring). */
	transientFailures?: Record<string, boolean>;

	/** Override default email bonus keys (spf/dkim/dmarc) with custom category key names. */
	emailBonusKeys?: EmailBonusKeyMap;

	/** Category key → provider confidence (0–1). Averaged, centered at 0.5, clamped to -2..+2; reported only, never applied to the score. */
	providerConfidence?: Record<string, number>;

	/** Severity counts for summary generation and critical penalty. */
	findingSeverityCounts?: FindingSeverityCounts;
}

/** Tier breakdown showing earned points per tier. */
export interface TierBreakdown {
	core: number;
	protective: number;
	hardening: number;
}

/** Result of the generic scoring computation. */
export interface GenericScanScore {
	/** Overall score (0–100). */
	overall: number;

	/** Letter grade (A+ through F). */
	grade: string;

	/** Input category scores echoed back (with absent defaults filled to 100). */
	categoryScores: Record<string, number>;

	/** Human-readable summary. */
	summary: string;

	/** Points earned per tier. */
	tierBreakdown: TierBreakdown;

	/** Email bonus points added (0 under the default config since 2.0.0; an override can set 2, 3 or 5). */
	emailBonus: number;

	/** Category keys that triggered the critical gap ceiling. */
	criticalGaps: string[];

	/**
	 * Category keys that triggered the partial-enforcement ceiling. Disjoint from
	 * `criticalGaps` by construction — a missing control is never also "partial".
	 */
	partialEnforcementGaps: string[];

	/**
	 * Provider confidence modifier (-2 to +2). Reported for analytics; NOT applied to the overall score.
	 *
	 * @deprecated Computed but never added to any score. Removal at the next major.
	 */
	providerModifier: number;

	/** Critical penalty applied (0 or criticalOverallPenalty from config). */
	criticalPenalty: number;

	/**
	 * Category keys present in `tierMap` but absent or undefined in the caller's `categoryScores` —
	 * i.e. keys `categoryScores` filled to the neutral default of 100 rather than echoing
	 * a real measurement. That default is deliberate for the weighted-accumulation math
	 * (an unsubmitted category must not zero or otherwise skew a tier it didn't
	 * participate in), but it is NOT itself a measurement, and reading `categoryScores[key]
	 * === 100` as "this category passed perfectly" is the same fabricated-grade defect
	 * {@link displayGradeFor} exists to prevent one layer up — a direct caller of
	 * `computeGenericScore` has no other signal to tell the two apart. Check this list (or
	 * `categoryScores[key] !== undefined` on the ORIGINAL input) before treating a filled 100 as a
	 * pass. Always populated (possibly empty), so equality/length checks never see
	 * `undefined`.
	 */
	unmeasuredCategories: string[];
}

const DEFAULT_EMAIL_BONUS_KEYS: EmailBonusKeyMap = {
	spf: 'spf',
	dkim: 'dkim',
	dmarc: 'dmarc',
};

function clampPercent(score: number): number {
	return Math.max(0, Math.min(100, score));
}

function computeProviderModifier(providerConfidence: Record<string, number> | undefined): number {
	if (!providerConfidence) return 0;

	const values = Object.values(providerConfidence).filter(
		(v) => typeof v === 'number' && Number.isFinite(v),
	);
	if (values.length === 0) return 0;

	const clamped = values.map((v) => Math.max(0, Math.min(1, v)));
	const avg = clamped.reduce((sum, v) => sum + v, 0) / clamped.length;
	const centered = avg - 0.5;
	// Cap at ±2 to prevent cache-dependent confidence fluctuations from causing
	// visible score changes (was ±5, caused 93→91 swings on consecutive scans)
	return Math.max(-2, Math.min(2, Math.round(centered * 10)));
}

/**
 * Compute a score using the three-tier formula with arbitrary string keys.
 *
 * @param input - Scoring context with category scores, tier map, weights, etc.
 * @param config - Optional scoring config override (defaults to DEFAULT_SCORING_CONFIG).
 * @returns A GenericScanScore with overall score, grade, breakdown, and metadata.
 */
export function computeGenericScore(input: GenericScoringContext, config?: ScoringConfig): GenericScanScore {
	const cfg = config ?? DEFAULT_SCORING_CONFIG;
	const tierSplit = cfg.tierSplit;
	const thresholds = cfg.thresholds;

	const transient = input.transientFailures ?? {};
	const partial = input.partialEnforcement ?? {};
	const emailKeys = input.emailBonusKeys ?? DEFAULT_EMAIL_BONUS_KEYS;

	// --- Partition weights by tier, excluding transient failures ---
	const coreWeights: Record<string, number> = {};
	const protectiveWeights: Record<string, number> = {};
	const hardeningKeys: string[] = [];

	for (const [key, tier] of Object.entries(input.tierMap)) {
		if (transient[key]) continue;
		const weight = input.weights[key] ?? 0;
		if (tier === 'core') {
			coreWeights[key] = weight;
		} else if (tier === 'protective') {
			protectiveWeights[key] = weight;
		} else if (tier === 'hardening') {
			hardeningKeys.push(key);
		}
	}

	// --- Core tier accumulation ---
	const coreMax = Object.values(coreWeights).reduce((sum, w) => sum + w, 0);
	let coreEarned = 0;

	for (const [key, weight] of Object.entries(coreWeights)) {
		if (weight === 0) continue;
		const rawScore = clampPercent(input.categoryScores[key] ?? 100);
		const effectiveScore = input.missingControls[key] ? 0 : rawScore;
		coreEarned += (effectiveScore / 100) * weight;
	}

	const corePct = coreMax > 0 ? coreEarned / coreMax : 1;
	const corePoints = corePct * tierSplit.core;

	// --- Protective tier accumulation ---
	const protectiveMax = Object.values(protectiveWeights).reduce((sum, w) => sum + w, 0);
	let protectiveEarned = 0;

	for (const [key, weight] of Object.entries(protectiveWeights)) {
		if (weight === 0) continue;
		const rawScore = clampPercent(input.categoryScores[key] ?? 100);
		// Protective: NO missingControls zeroing
		protectiveEarned += (rawScore / 100) * weight;
	}

	const protectivePct = protectiveMax > 0 ? protectiveEarned / protectiveMax : 1;
	const protectivePoints = protectivePct * tierSplit.protective;

	// --- Hardening tier (binary pass/fail) ---
	// Only keys present in hardeningPassed count — absent hardening categories are ignored.
	// Since scoring model 2.0.0 no built-in category maps here and the default tierSplit gives
	// it 0 points; the tier survives for the published API and caller-supplied tier maps.
	// An empty tier contributes 0 without dividing (no NaN).
	//
	// Known asymmetry, deliberate for now: PARTIAL hardening transients renormalize within
	// the tier (the denominator shrinks to the measured keys), but a WHOLLY-unmeasured tier
	// forfeits its tierSplit.hardening points rather than redistributing them to core/
	// protective — a scan whose every hardening check failed transiently tops out at
	// 100 - tierSplit.hardening + email bonus. Redistributing would move scores on every
	// partially-degraded scan, which is a scoring-policy change (SCORING_MODEL_VERSION bump
	// + operator sign-off), not a consistency cleanup. Flagged as an open operator-decision
	// item; do not "fix" it in passing.
	const submittedHardeningKeys = hardeningKeys.filter((key) => key in input.hardeningPassed);
	const passedCount = submittedHardeningKeys.filter((key) => input.hardeningPassed[key]).length;
	const hardeningPoints = submittedHardeningKeys.length > 0
		? (passedCount / submittedHardeningKeys.length) * tierSplit.hardening
		: 0;

	// --- Base score ---
	const base = corePoints + protectivePoints + hardeningPoints;

	// --- Email bonus ---
	let emailBonus = 0;
	if (input.emailBonusEligible) {
		const spfKey = emailKeys.spf;
		const dkimKey = emailKeys.dkim;
		const dmarcKey = emailKeys.dmarc;

		const spfScore = input.categoryScores[spfKey] ?? 0;
		const spfStrong = !input.missingControls[spfKey] && spfScore >= thresholds.spfStrongThreshold;

		// DKIM leg — an AFFIRMATIVE reading where one is available (scoring model 1.35.0).
		//
		// This used to be `!input.missingControls[dkimKey]`: "nobody proved DKIM absent".
		// Because DKIM absence is a graded deficiency and never a missing control (it is
		// INFERRED from a selector wordlist — see check-dkim.ts), that key is effectively
		// never set, so the bonus flowed to every domain with no discoverable DKIM, and to
		// domains whose DKIM check never ran at all. Absence of proof is not the evidence a
		// REWARD should rest on; the same doctrine already governs `controlPresent`,
		// `spfAllQualifier` and `mtaStsPolicyMode` ("never synthesise an affirmative from
		// absent evidence"), and the SPF and DMARC legs here already demand a positive
		// measurement.
		//
		// Three states, deliberately distinguished:
		//   true      — an active DKIM key was observed        → the leg is satisfied
		//   false     — probes answered, no active key found   → NOT satisfied (the change)
		//   undefined — the check did not determine it         → fall back to the legacy rule
		//
		// `undefined` keeps the legacy reading on purpose. It covers a DKIM check that
		// abstained (all selector probes failed) and any consumer that does not populate this
		// map at all, and the repo's rule for an unmeasured category is to exclude it rather
		// than penalise it. Not-discovered is still not called "absent" anywhere: `dkim` keeps
		// its graded 50, no critical-gap ceiling fires, and only the 2–5 point bonus moves.
		const dkimEvidence = input.controlPresent?.[dkimKey];
		const dkimLegSatisfied = dkimEvidence === undefined ? !input.missingControls[dkimKey] : dkimEvidence;

		const dmarcScore = input.categoryScores[dmarcKey];
		const dmarcPresent = dmarcScore !== undefined && !input.missingControls[dmarcKey];

		if (spfStrong && dkimLegSatisfied && dmarcPresent) {
			if (dmarcScore >= 90) {
				emailBonus = thresholds.emailBonusFull;
			} else if (dmarcScore >= 70) {
				emailBonus = thresholds.emailBonusMid;
			} else {
				emailBonus = thresholds.emailBonusPartial;
			}
		}
	}

	// --- Provider confidence modifier (metadata only, excluded from score) ---
	// Computed and returned for analytics consumers but not applied to the overall
	// score. Cache-dependent providerConfidence values caused non-deterministic
	// scores on consecutive scans of the same domain with identical findings.
	const providerModifier = computeProviderModifier(input.providerConfidence);

	// --- Critical penalty ---
	const counts = input.findingSeverityCounts;
	const criticalPenalty = counts && counts.critical > 0 ? thresholds.criticalOverallPenalty : 0;

	// --- Assemble pre-ceiling score ---
	const preCeiling = clampPercent(Math.round(base) + emailBonus - criticalPenalty);

	// --- Critical gap ceiling ---
	const criticalGaps: string[] = [];
	for (const key of input.criticalCategories) {
		// A key marked both transient and missing is a contradiction — an unmeasured check
		// cannot prove absence — and unmeasured wins. The engine wrapper never produces the
		// combination (its missingControls population is measurement-gated); this guard is
		// defense-in-depth for direct computeGenericScore callers building their own maps.
		if (input.missingControls[key] && !transient[key]) {
			criticalGaps.push(key);
		}
	}
	const afterCriticalCeiling = criticalGaps.length > 0
		? Math.min(preCeiling, thresholds.criticalGapCeiling)
		: preCeiling;

	// --- Partial-enforcement ceiling (scoring model 1.26.0) ---
	// A critical category whose control is PRESENT and ACTIVE but stops short of its full
	// setting (DMARC p=quarantine, or any p= with pct<100) caps the overall at the top of
	// NIST display A: enforcing-but-not-reject can never print NIST display A+ (the 9-band grade can). Three guards, same shape
	// as the critical-gap loop above: transient wins (an unmeasured check cannot prove
	// partiality), and a key the critical-gap ceiling already owns is skipped — missing beats
	// partial, and listing it twice would misdescribe the evidence. Keyed on
	// criticalCategories, so a profile where the category is not critical (dmarc in
	// web_only / non_mail / minimal) is untouched by construction.
	//
	// `Number.isFinite` rather than `??`: `computeGenericScore` is a published API and a
	// consumer can hand-build a `ScoringConfig` whose `thresholds` predates this key
	// (undefined) or carries a coerced NaN — either must fall back to the default, not
	// silently disable the ceiling (`Math.min(x, undefined)` is NaN, and NaN propagates into
	// the grade).
	const partialCeiling = Number.isFinite(thresholds.partialEnforcementCeiling)
		? thresholds.partialEnforcementCeiling
		: DEFAULT_SCORING_CONFIG.thresholds.partialEnforcementCeiling;
	const partialEnforcementGaps: string[] = [];
	for (const key of input.criticalCategories) {
		if (partial[key] && !transient[key] && !input.missingControls[key]) {
			partialEnforcementGaps.push(key);
		}
	}
	const overall = partialEnforcementGaps.length > 0
		? Math.min(afterCriticalCeiling, partialCeiling)
		: afterCriticalCeiling;

	// --- Grade ---
	const grade = scoreToGrade(overall, config);

	// --- Summary ---
	const summary = buildSummary(counts, grade);

	// --- Populate category scores with absent defaults ---
	const filledScores: Record<string, number> = {};
	const unmeasuredCategories: string[] = [];
	for (const key of Object.keys(input.tierMap)) {
		if (input.categoryScores[key] === undefined) {
			unmeasuredCategories.push(key);
		}
		filledScores[key] = input.categoryScores[key] ?? 100;
	}
	// Also include any explicitly-provided scores not in tierMap
	for (const key of Object.keys(input.categoryScores)) {
		if (!(key in filledScores)) {
			const score = input.categoryScores[key];
			if (score !== undefined) filledScores[key] = score;
		}
	}

	return {
		overall,
		grade,
		categoryScores: filledScores,
		summary,
		tierBreakdown: {
			core: corePoints,
			protective: protectivePoints,
			hardening: hardeningPoints,
		},
		emailBonus,
		criticalGaps,
		partialEnforcementGaps,
		providerModifier,
		criticalPenalty,
		unmeasuredCategories,
	};
}

function buildSummary(counts: FindingSeverityCounts | undefined, grade: string): string {
	if (!counts) {
		return `Excellent! No security issues found. Grade: ${grade}`;
	}

	const { critical, high, medium, low } = counts;
	const totalNonInfo = critical + high + medium + low;

	if (totalNonInfo === 0) {
		return `Excellent! No security issues found. Grade: ${grade}`;
	}
	if (critical > 0) {
		return `${critical} critical issue(s) found requiring immediate attention. Grade: ${grade}`;
	}
	if (high > 0) {
		return `${high} high-severity issue(s) found. Grade: ${grade}`;
	}
	return `${totalNonInfo} issue(s) found. Grade: ${grade}`;
}
