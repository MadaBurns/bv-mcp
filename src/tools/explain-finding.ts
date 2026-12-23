// SPDX-License-Identifier: BUSL-1.1

/**
 * Explain Finding tool.
 * Provides static explanations for DNS security findings.
 * No AI binding required - uses a built-in knowledge base.
 */

import type { OutputFormat } from '../handlers/tool-args';
import { sanitizeOutputText } from '../lib/output-sanitize';

import {
	CATEGORY_FALLBACK_IMPACT,
	CATEGORY_TO_CHECKTYPE,
	DEFAULT_EXPLANATION,
	DETAIL_SIGNATURES,
	type DetailSignatureRule,
	EXPLANATIONS,
	type ExplanationTemplate,
	type ImpactNarrative,
	SEVERITY_FALLBACK_IMPACT,
	SPECIFIC_IMPACT_RULES,
} from './explain-finding-data';
import { EMAIL_CHECK_TYPES } from './explain-finding-email-data';

export interface ExplanationResult {
	checkType: string;
	status: string;
	details?: string;
	title: string;
	severity: string;
	explanation: string;
	impact?: string;
	adverseConsequences?: string;
	recommendation: string;
	references: string[];
	/**
	 * Id of the {@link DETAIL_SIGNATURES} rule that matched `details`, when one did.
	 * Absent means the answer came from the coarse checkType+status bucket, so the
	 * caller knows the guidance is general rather than finding-specific.
	 */
	matchedSignature?: string;
}

type ExplanationEntry = ExplanationTemplate;

/**
 * Statuses for which a finding-signature match must NOT be applied.
 *
 * A passing or informational result can still carry detail text that mentions a
 * mechanism ("SPF uses \"~all\" while DMARC is in monitoring mode (p=none)" is the
 * check's info-severity detail), and swapping in the corresponding defect
 * explanation would turn a clean result into a fabricated problem.
 */
const NON_ACTIONABLE_STATUSES = new Set(['pass', 'passed', 'ok', 'info', 'informational', 'n/a', 'na', 'skipped']);

/** Statuses that are finding severities: the caller's value is echoed back as `severity`. */
const SEVERITY_STATUSES = new Set(['critical', 'high', 'medium', 'low', 'info']);

/**
 * Answer for an email finding with no signature and no bucket entry. It asserts neither that a
 * record exists nor that it is missing, because a severity alone says neither.
 */
function emailSeverityFallback(checkType: string, severity: string): ExplanationTemplate {
	const label = checkType.replace(/_/g, ' ').replace('TLSRPT', 'TLS-RPT');
	return {
		title: `${label} Finding (${severity})`,
		severity,
		explanation: `A ${severity} ${label} finding was reported. The finding detail is the description of what was observed.`,
		recommendation: `Act on what the finding detail says, then run the ${label} check again.`,
		references: DEFAULT_EXPLANATION.references,
	};
}

/**
 * Find the finding signature matching a caller-supplied `details` string.
 *
 * This is the fix for the tool's core defect: `details` is documented as "the
 * additional detail from the check result" but was previously discarded, so a
 * lookup-limit SPF finding got the bucket's "multiple records / broad IP range"
 * remediation — confident, specific and wrong.
 *
 * @param checkType Check type (any case).
 * @param status Caller-supplied status or severity.
 * @param details Finding detail text; matching is skipped when absent/blank.
 * @returns The first matching rule, or undefined when nothing is recognised.
 */
export function resolveDetailSignature(
	checkType: string,
	status: string | undefined,
	details: string | undefined,
): DetailSignatureRule | undefined {
	const detail = details?.trim();
	if (!detail) return undefined;
	const normalizedType = checkType.toUpperCase();
	const normalizedStatus = status?.toLowerCase();

	for (const rule of DETAIL_SIGNATURES) {
		if (rule.checkType !== normalizedType) continue;
		if (normalizedStatus && NON_ACTIONABLE_STATUSES.has(normalizedStatus) && !(rule.appliesToInfo && normalizedStatus === 'info')) {
			continue;
		}
		if (rule.statuses && (!normalizedStatus || !rule.statuses.includes(normalizedStatus))) continue;
		if (!rule.pattern.test(detail)) continue;
		return rule;
	}

	return undefined;
}

function matchesRule(ruleValues: string[] | undefined, source: string): boolean {
	if (!ruleValues || ruleValues.length === 0) return true;
	return ruleValues.some((value) => source.includes(value));
}

function resolveSpecificNarrative(params: { checkType?: string; title?: string; detail?: string }): ImpactNarrative | undefined {
	const checkType = params.checkType?.toUpperCase();
	const title = params.title?.toLowerCase() ?? '';
	const detail = params.detail?.toLowerCase() ?? '';

	for (const rule of SPECIFIC_IMPACT_RULES) {
		if (rule.checkType && checkType && rule.checkType !== checkType) continue;
		if (!matchesRule(rule.titleIncludes, title)) continue;
		if (!matchesRule(rule.detailIncludes, detail)) continue;
		return {
			impact: rule.impact,
			adverseConsequences: rule.adverseConsequences,
		};
	}

	return undefined;
}

function getNarrativeFromEntry(entry: ExplanationEntry | undefined): ImpactNarrative | undefined {
	if (!entry) return undefined;
	if (!entry.impact && !entry.adverseConsequences) return undefined;
	return {
		impact: entry.impact,
		adverseConsequences: entry.adverseConsequences,
	};
}

/** Narrative from the `${checkType}_${suffix}` EXPLANATIONS entry; undefined when either part is empty or the entry has none. */
function lookupEntryNarrative(checkType: string | undefined, suffix: string | undefined): ImpactNarrative | undefined {
	if (!checkType || !suffix) return undefined;
	return getNarrativeFromEntry(EXPLANATIONS[`${checkType}_${suffix}`]);
}

/** Explicit explanation entry for the supplied check type first, then for the category-derived one. */
function lookupEntryNarrativeEither(
	checkType: string | undefined,
	derivedCheckType: string | undefined,
	suffix: string | undefined,
): ImpactNarrative | undefined {
	return lookupEntryNarrative(checkType, suffix) ?? lookupEntryNarrative(derivedCheckType, suffix);
}

/** Inputs of {@link resolveImpactNarrative}. */
interface ImpactNarrativeParams {
	checkType?: string;
	category?: string;
	status?: string;
	severity?: string;
	title?: string;
	detail?: string;
}

/** {@link ImpactNarrativeParams} plus the normalised forms every precedence tier reads. */
interface ImpactNarrativeContext {
	params: ImpactNarrativeParams;
	checkType: string | undefined;
	derivedCheckType: string | undefined;
	status: string | undefined;
	severity: string | undefined;
}

function buildImpactNarrativeContext(params: ImpactNarrativeParams): ImpactNarrativeContext {
	return {
		params,
		checkType: params.checkType?.toUpperCase(),
		derivedCheckType: deriveCheckType(params.category),
		status: params.status?.toUpperCase(),
		severity: params.severity?.toLowerCase(),
	};
}

function deriveCheckType(category: string | undefined): string | undefined {
	return category ? CATEGORY_TO_CHECKTYPE[category.toLowerCase()] : undefined;
}

// A recognised finding signature is the most precise source available: it
// describes THIS finding rather than the bucket it falls into, so it outranks
// even the exact TYPE_STATUS entry (whose narrative describes the bucket's
// enumerated example causes).
function signatureTier(ctx: ImpactNarrativeContext): ImpactNarrative | undefined {
	const signatureType = ctx.checkType ?? ctx.derivedCheckType;
	if (!signatureType) return undefined;
	const signature = resolveDetailSignature(signatureType, ctx.params.status ?? ctx.params.severity, ctx.params.detail);
	if (!signature?.template.impact) return undefined;
	return {
		impact: signature.template.impact,
		adverseConsequences: signature.template.adverseConsequences,
	};
}

function statusEntryTier(ctx: ImpactNarrativeContext): ImpactNarrative | undefined {
	return lookupEntryNarrativeEither(ctx.checkType, ctx.derivedCheckType, ctx.status);
}

// Title/detail-aware specific rules are MORE precise than the generic
// per-(type,severity) EXPLANATIONS entries, so they resolve before the
// severity-keyed lookup.
function specificRuleTier(ctx: ImpactNarrativeContext): ImpactNarrative | undefined {
	return resolveSpecificNarrative({
		checkType: ctx.checkType ?? ctx.derivedCheckType,
		title: ctx.params.title,
		detail: ctx.params.detail,
	});
}

function severityEntryTier(ctx: ImpactNarrativeContext): ImpactNarrative | undefined {
	return lookupEntryNarrativeEither(ctx.checkType, ctx.derivedCheckType, ctx.severity?.toUpperCase());
}

function categoryFallbackTier(ctx: ImpactNarrativeContext): ImpactNarrative | undefined {
	const fallbackType = [ctx.checkType, ctx.derivedCheckType].find((type) => {
		return type && CATEGORY_FALLBACK_IMPACT[type];
	});
	return fallbackType ? CATEGORY_FALLBACK_IMPACT[fallbackType] : undefined;
}

function severityFallbackTier(ctx: ImpactNarrativeContext): ImpactNarrative | undefined {
	return ctx.severity ? SEVERITY_FALLBACK_IMPACT[ctx.severity] : undefined;
}

/** Narrative sources, most precise first. The first tier that yields a narrative wins. */
const IMPACT_NARRATIVE_TIERS: Array<(ctx: ImpactNarrativeContext) => ImpactNarrative | undefined> = [
	signatureTier,
	statusEntryTier,
	specificRuleTier,
	severityEntryTier,
	categoryFallbackTier,
	severityFallbackTier,
];

/**
 * Resolve impact/adverse-consequence narrative for a finding context.
 * Uses explicit explanation entries first, then category, then severity fallback.
 */
export function resolveImpactNarrative(params: ImpactNarrativeParams): ImpactNarrative {
	const ctx = buildImpactNarrativeContext(params);
	for (const tier of IMPACT_NARRATIVE_TIERS) {
		const narrative = tier(ctx);
		if (narrative) return narrative;
	}
	return {};
}

export function explainFinding(checkType: string, status: string, details?: string): ExplanationResult {
	const normalizedType = checkType.toUpperCase();
	const key = `${normalizedType}_${status.toUpperCase()}`;

	// Exact checkType_STATUS lookup only. We deliberately do NOT fall back across
	// status families (e.g. a "high" severity finding must not resolve a "_FAIL"
	// entry): FAIL/MISSING entries assert the control is ABSENT, whereas a severity
	// finding usually means the control is PRESENT but weak — mapping between them
	// would surface a confident falsehood (e.g. "No DKIM Records Found" for a
	// weak-key finding). Known severity-status content is provided by explicit
	// TYPE_SEVERITY entries in EXPLANATIONS; unknown combinations fall to DEFAULT.
	const baseEntry: ExplanationTemplate | undefined = EXPLANATIONS[key];

	// `details` is the caller's disambiguator within the bucket. When it names a
	// signature we recognise, that signature REPLACES the bucket wording wholesale
	// (title, explanation, impact, consequences, recommendation, references) — a
	// partial merge would leave bucket narrative describing a different defect.
	const signature = resolveDetailSignature(normalizedType, status, details);

	// Severity keeps tracking the caller's status (via the bucket entry) rather
	// than the signature, so a signature can serve the same defect reported at
	// different severities without contradicting the status echoed back.
	const lowerStatus = status.toLowerCase();
	const isEmail = EMAIL_CHECK_TYPES.has(normalizedType);
	const severity = SEVERITY_STATUSES.has(lowerStatus) && (baseEntry || signature || isEmail) ? lowerStatus : (baseEntry?.severity ?? DEFAULT_EXPLANATION.severity);

	let entry: ExplanationTemplate;
	if (signature) {
		entry = { ...signature.template, severity };
	} else if (details?.trim() && (baseEntry?.genericExplanation || baseEntry?.genericRecommendation)) {
		// Detail supplied but unrecognised: fall back to wording that asserts no
		// specific cause. Abstaining beats inventing one — the bucket's default
		// text names example causes that may have nothing to do with this finding.
		entry = {
			...baseEntry,
			explanation: baseEntry.genericExplanation ?? baseEntry.explanation,
			recommendation: baseEntry.genericRecommendation ?? baseEntry.recommendation,
		};
	} else {
		entry = baseEntry ?? (isEmail && SEVERITY_STATUSES.has(lowerStatus) ? emailSeverityFallback(normalizedType, lowerStatus) : DEFAULT_EXPLANATION);
	}

	// A signature speaks for itself: borrowing the bucket's impact would describe a different finding.
	const narrative = signature ? {} : resolveImpactNarrative({ checkType: normalizedType, status, detail: details });

	// Fields are copied explicitly rather than spread: `genericExplanation` /
	// `genericRecommendation` are authoring inputs, not part of the tool's output
	// contract, and must not leak into structuredContent.
	return {
		checkType: normalizedType,
		status,
		details,
		title: entry.title,
		severity,
		explanation: entry.explanation,
		recommendation: entry.recommendation,
		references: entry.references,
		impact: entry.impact ?? narrative.impact,
		adverseConsequences: entry.adverseConsequences ?? narrative.adverseConsequences,
		...(signature ? { matchedSignature: signature.id } : {}),
	};
}

export function formatExplanation(result: ExplanationResult, format: OutputFormat = 'full'): string {
	if (format === 'compact') {
		const lines = [
			`${result.title} (${result.checkType} | ${result.status})`,
			sanitizeOutputText(result.explanation, 200),
			`Recommendation: ${sanitizeOutputText(result.recommendation, 200)}`,
		];
		return lines.join('\n');
	}

	const lines = [`## ${result.title}`, `**Check Type:** ${result.checkType} | **Status:** ${result.status}`, ''];

	lines.push(`### What this means`, result.explanation, '');

	if (result.impact) {
		lines.push(`### Potential Impact`, result.impact, '');
	}

	if (result.adverseConsequences) {
		lines.push(`### Adverse Consequences`, result.adverseConsequences, '');
	}

	lines.push(`### Recommendation`, result.recommendation, '', `### References`, ...result.references.map((reference) => `- ${reference}`));
	return lines.join('\n');
}
