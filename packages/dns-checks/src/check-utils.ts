// SPDX-License-Identifier: BUSL-1.1

import type { CheckCategory, CheckResult, Finding } from './types';
import { withVerdict } from './scoring/model';
import { sanitizeStructuredString } from './scoring/metadata-sanitize';

// Re-export scoring functions from the single source of truth (scoring/model.ts). `createFinding` is one of them:
// a second copy here once left finding titles unsanitized for every check in this package.
export { buildCheckResult, computeCategoryScore, createFinding, deriveCheckVerdict, inferFindingConfidence, withVerdict } from './scoring/model';

/** Build a retryable, non-cacheable result for a control that could not be measured. */
export function buildNotAssessedResult(category: CheckCategory, finding: Finding, status: 'error' | 'timeout' = 'error'): CheckResult {
	return withVerdict({ category, findings: [finding], score: 0, passed: false, partial: true, checkStatus: status });
}

// ── Output sanitization (inlined from src/lib/output-sanitize.ts) ──────────

/**
 * Sanitize DNS-sourced data before it enters finding detail strings.
 * Uses the shared metadata/detail structured-string sanitizer so both finding
 * channels stay in lockstep. Does NOT truncate — DNS data in findings can be
 * longer than display output.
 */
export function sanitizeDnsData(input: string): string {
	return sanitizeStructuredString(input);
}

/**
 * Check whether a discovered domain is the same as or a subdomain of a seed domain.
 * Used to filter out same-organization assets from shadow-IT discovery.
 * Both inputs are normalized (lowercased, trailing dots stripped).
 */
export function isSubdomainOf(discovered: string, seed: string): boolean {
	const d = discovered.toLowerCase().replace(/\.$/, '');
	const s = seed.toLowerCase().replace(/\.$/, '');
	return d === s || d.endsWith(`.${s}`);
}
