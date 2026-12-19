// SPDX-License-Identifier: BUSL-1.1

/**
 * brand_audit_single — synchronous brand-portfolio audit for a single target.
 *
 * Composes three existing pieces:
 *   1. `discoverBrandDomains` (with all 8 signals by default) — finds candidate
 *      domains plausibly related to the target.
 *   2. `checkRdapLookup` per candidate (concurrency=10) — populates registrar
 *      and registrant for the classifier.
 *   3. `classifyCandidate` — buckets each candidate into one of:
 *        consolidated | shadowIt | indeterminate | impersonation
 *      and stamps `relationshipType` so real off-primary registrar sprawl is
 *      separated from authorized vendor dependencies.
 *
 * Returns a `CheckResult` with one finding per candidate (bucket carried in
 * metadata + severity) plus a summary finding that aggregates per-bucket counts.
 *
 * Severity-by-bucket mapping (the audit's risk lens, not the discoverer's):
 *   consolidated   → info     (owned/operated by the brand — no action)
 *   indeterminate  → low      (insufficient evidence — review queue)
 *   shadowIt       → medium   (owned/controlled domain on off-primary registrar)
 *   impersonation  → high     (low confidence + no infra share — likely typo-squat)
 */

import { buildCheckResult, createFinding, withVerdict, type CheckResult } from '../lib/scoring';
import { createRejectedRequestBuilder } from './async-start-error-result';
import { runBrandAuditPipeline, type BrandAuditPipelineDeps, type BrandAuditPipelineOptions } from '../lib/brand-audit-pipeline';

/**
 * brand-audit findings emit under the existing `brand_discovery` category to
 * avoid adding a new CheckCategory to the scoring union. Adding one shifts the
 * hardening-tier denominator (every domain's perfect-pass score drops by 1)
 * for zero scoring benefit — this tool's value is the bucket classification,
 * not a score contribution. The bucket lives in `metadata.bucket`.
 */
import { BRAND_DISCOVERY_CATEGORY as CATEGORY } from '../lib/brand-audit-category';

export type BrandAuditSingleOptions = BrandAuditPipelineOptions;

/** Quota-check signature — the orchestrator calls this once per audit with `count=1`. */
export type EnforceBrandAuditQuota = (count: number) => Promise<{ allowed: boolean; remaining?: number; limit?: number; retryAfterMs?: number }>;

export interface BrandAuditSingleDeps extends BrandAuditPipelineDeps {
	enforceQuota?: EnforceBrandAuditQuota;
}

/**
 * The sync budget expired before the audit finished, so nothing was measured. That is an
 * abstention (#1196), not a clean pass: `checkStatus: 'timeout'` + score 0 / passed false /
 * partial true is the shape pinned by test/audits/check-abstention-shape.audit.test.ts.
 * `'timeout'` (not `'error'`) so scan_domain's transient-zero retry never re-runs an audit
 * that was already handed off. The finding carries `inconclusive` + `errorKind` and
 * deliberately NOT `missingControl` — a probe that never completed cannot claim absence.
 */
function buildAsyncHandoffResult(target: string, deadlineMs?: number): CheckResult {
	return withVerdict({
		...buildCheckResult(CATEGORY, [
			createFinding(
				CATEGORY,
				'Brand audit requires async processing',
				'info',
				'This brand audit exceeded the synchronous MCP response budget. Use brand_audit_batch_start, then poll brand_audit_status and fetch the final report with brand_audit_get_report.',
				{
					asyncHandoff: true,
					timedOut: true,
					target,
					recommendedTool: 'brand_audit_batch_start',
					...(typeof deadlineMs === 'number' ? { deadlineMs } : {}),
					inconclusive: true,
					errorKind: 'timeout',
					notAssessed: 'sync_budget_exhausted',
				},
			),
		]),
		score: 0,
		passed: false,
		checkStatus: 'timeout',
		partial: true,
	} as CheckResult);
}

/**
 * Run a brand audit on a single target.
 *
 * Programmer-error throws (invalid seed domain) propagate from `discoverBrandDomains`.
 * Discovery failures surface as a `missingControl: true` summary finding with zero candidates.
 */
const rejectedRequest = createRejectedRequestBuilder(CATEGORY, 'Brand-audit');

/**
 * Consume one quota unit. Returns the refusal result when the unit is denied,
 * `null` when it was granted (or no quota is wired).
 */
async function chargeQuotaUnit(enforce: EnforceBrandAuditQuota | undefined, target: string): Promise<CheckResult | null> {
	if (!enforce) return null;
	const verdict = await enforce(1);
	if (verdict.allowed) return null;
	const retryHint = typeof verdict.retryAfterMs === 'number' ? ` retry after ${Math.ceil(verdict.retryAfterMs / 1000)}s` : '';
	return rejectedRequest('quotaExceeded', `Monthly quota of ${verdict.limit ?? 0} targets reached for this principal.${retryHint}`, {
		target,
		limit: verdict.limit ?? 0,
		remaining: verdict.remaining ?? 0,
		retryAfterMs: verdict.retryAfterMs,
	});
}

export async function brandAuditSingle(
	target: string,
	options: BrandAuditSingleOptions = {},
	deps: BrandAuditSingleDeps = {},
): Promise<CheckResult> {
	const enforce = deps.enforceQuota;
	const canHandOff =
		options.timeoutBehavior === 'async_handoff' && typeof options.deadlineMs === 'number' && Number.isFinite(options.deadlineMs);

	// The quota coordinator has no refund primitive, so a unit charged up front for
	// a call that then hands off to `brand_audit_batch_start` (which charges again
	// for the same target) is lost. When a handoff is possible the charge is
	// therefore DEFERRED until the pipeline has finished inside the sync budget.
	// Without a handoff path nothing can double-charge, so charge up front and
	// refuse before any work runs.
	if (!canHandOff) {
		const refused = await chargeQuotaUnit(enforce, target);
		if (refused) return refused;
	}

	if (canHandOff) {
		const now = options.now ?? Date.now;
		const delayMs = Math.max(0, (options.deadlineMs as number) - now());
		const controller = options.signal ? null : new AbortController();
		const pipelineOptions = controller ? { ...options, signal: controller.signal } : options;
		let timeoutId: ReturnType<typeof setTimeout> | undefined;
		let handedOff = false;
		const timeout = new Promise<CheckResult>((resolve) => {
			timeoutId = setTimeout(() => {
				handedOff = true;
				controller?.abort(new Error('brand_audit_single sync budget exhausted'));
				resolve(buildAsyncHandoffResult(target, options.deadlineMs));
			}, delayMs);
		});
		let result: CheckResult;
		try {
			result = await Promise.race([runBrandAuditPipeline(target, pipelineOptions, deps), timeout]);
		} finally {
			if (timeoutId) clearTimeout(timeoutId);
		}
		// A handoff is uncharged (the batch start that follows is the one charge); a
		// thrown pipeline never reaches here, so a failed audit is uncharged too. A
		// completed result is released only against a granted unit.
		if (handedOff) return result;
		return (await chargeQuotaUnit(enforce, target)) ?? result;
	}

	return runBrandAuditPipeline(target, options, deps);
}
