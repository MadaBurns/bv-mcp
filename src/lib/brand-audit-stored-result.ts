// SPDX-License-Identifier: BUSL-1.1

/**
 * How the brand-audit readers (status, report, discovery findings) speak for a result that a
 * background job stored earlier.
 *
 * A reader wraps the stored `CheckResult` in one summary finding. Building that wrapper with
 * `buildCheckResult` alone scores the wrapper, not the audit, so an audit holding a high finding read
 * "Clean, 100/100". The wrapper follows the stored result here, and has no verdict when there is none.
 */

import { sanitizeFindingMetadata, sanitizeMetadataValue } from '@blackveil/dns-checks/scoring';
import { BRAND_DISCOVERY_CATEGORY as CATEGORY } from './brand-audit-category';
import { buildCheckResult, withVerdict, type CheckResult, type Finding, type Severity } from './scoring';
import { isCompletedCheck } from './ungraded-display';
import { withholdCleanVerdict } from './unmeasured-result';

export function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Parse a stored JSON column; null when it is empty or malformed. */
export function parseStoredJson(json: string | null | undefined): unknown {
	if (!json) return null;
	try {
		return JSON.parse(json);
	} catch {
		return null;
	}
}

/** The parsed value as a `CheckResult`, or null when it does not have that shape. */
export function asStoredResult(value: unknown): CheckResult | null {
	return isRecord(value) && Array.isArray(value.findings) ? (value as unknown as CheckResult) : null;
}

/**
 * Sanitize a stored result for embedding in a reader's finding.
 *
 * `createFinding` drops containers nested deeper than `MAX_META_DEPTH`, counted
 * from the metadata it is given. Passing the stored result through it starts the
 * count four levels too early, which emptied the discovery depth summary, the
 * performance steps and the graph evidence. Each stored finding therefore gets
 * its own count, the same bound it had when it was created. Strings are
 * sanitized exactly as before. Attach the return value AFTER `createFinding`.
 */
export function sanitizeStoredResult(stored: unknown): unknown {
	if (!isRecord(stored) || !Array.isArray(stored.findings)) return sanitizeMetadataValue(stored);
	const { findings, ...rest } = stored;
	return {
		...(sanitizeMetadataValue(rest) as Record<string, unknown>),
		findings: findings.map((finding: unknown) => {
			if (!isRecord(finding) || !isRecord(finding.metadata)) return sanitizeMetadataValue(finding);
			const { metadata, ...fields } = finding;
			return { ...(sanitizeMetadataValue(fields) as Record<string, unknown>), metadata: sanitizeFindingMetadata(metadata) };
		}),
	};
}

const SEVERITIES: readonly Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

/**
 * The worst severity the stored results found, for the reader's own finding. A finding that only says "could not look"
 * does not count. Pair it with `missingControl: false`: the reader never says a control is absent, whatever its text holds.
 */
export function storedSeverity(results: readonly CheckResult[]): Severity {
	const found = new Set(results.flatMap((r) => r.findings.filter((f) => f?.metadata?.inconclusive !== true).map((f) => f?.severity)));
	return SEVERITIES.find((severity) => found.has(severity)) ?? 'info';
}

/** A reader's answer without a verdict: the job is still going, it failed, or it measured nothing. */
export function withoutVerdict(finding: Finding): CheckResult {
	return withVerdict({ ...buildCheckResult(CATEGORY, [finding]), score: 0, passed: false, checkStatus: 'error', partial: true });
}

/**
 * Give the reader's answer the verdict of the worst measured stored result. `expected` is how many
 * targets the audit has: when some gave no measurement, a clean verdict is withheld.
 */
export function followStoredResults(finding: Finding, results: readonly CheckResult[], expected: number): CheckResult {
	const measured = results.filter(isCompletedCheck);
	if (measured.length === 0) return withoutVerdict(finding);
	const followed = withVerdict({
		...buildCheckResult(CATEGORY, [finding]),
		score: Math.min(...measured.map((r) => (Number.isFinite(r.score) ? r.score : 0))),
		passed: measured.every((r) => r.passed === true),
	});
	return measured.length < expected ? withholdCleanVerdict({ ...followed, partial: true }) : followed;
}

/** Groups in the order a reader should look at them. `unclassified` = found by a discovery run, which does not classify. */
export const CANDIDATE_GROUPS = [
	'impersonation',
	'impersonationSurface',
	'shadowIt',
	'indeterminate',
	'consolidated',
	'vendorDependency',
	'unclassified',
] as const;
export type CandidateGroup = (typeof CANDIDATE_GROUPS)[number];

/** Domains named per group in a multi-target answer. The per-target report lists them all. */
const MAX_NAMED_PER_GROUP = 10;

export interface CandidateGroupSummary {
	candidateCounts: Partial<Record<CandidateGroup, number>>;
	/** At most {@link MAX_NAMED_PER_GROUP} names per group; `candidateCounts` has the full number. */
	candidateDomains: Partial<Record<CandidateGroup, string[]>>;
}

/** Which domains a stored result found, by group. */
export function summarizeCandidates(result: CheckResult): CandidateGroupSummary {
	const summary: CandidateGroupSummary = { candidateCounts: {}, candidateDomains: {} };
	for (const finding of result.findings) {
		const metadata = finding?.metadata;
		if (typeof metadata?.candidate !== 'string') continue;
		const bucket = CANDIDATE_GROUPS.find((group) => group === metadata.bucket) ?? 'unclassified';
		const group = metadata.relationshipType === 'authorized_vendor_dependency' ? 'vendorDependency' : bucket;
		const domains = (summary.candidateDomains[group] ??= []);
		if (domains.length < MAX_NAMED_PER_GROUP) domains.push(metadata.candidate);
		summary.candidateCounts[group] = (summary.candidateCounts[group] ?? 0) + 1;
	}
	return summary;
}
