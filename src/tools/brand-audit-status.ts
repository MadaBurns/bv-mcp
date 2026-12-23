// SPDX-License-Identifier: BUSL-1.1

/**
 * brand_audit_status — read-only progress check for an enqueued brand audit.
 *
 * Reads `brand_audits` + `brand_audit_targets` from BRAND_AUDIT_DB. Owner-scoped:
 * an audit row is only visible to its owner (owner_id === principalId). A request
 * for someone else's auditId returns `notFound`, NOT `accessDenied` — defending
 * against ID enumeration. Worker code never confirms the existence of an audit
 * the caller doesn't own.
 *
 * Returns a `CheckResult` whose summary metadata carries:
 *   { auditId, status, progress: 'N/M', completed, total, targets: [{ target, status, error? }] }
 *
 * A finished audit takes the verdict of its stored results, and its targets name the domains found.
 * One that is still going, or that failed, has no verdict and no score.
 */

import { logError } from '../lib/log';
import { createFinding, type CheckResult } from '../lib/scoring';
import type { BrandAuditStatus } from '../lib/db/brand-audit-schema';
import { publicBrandAuditTargetError, TARGET_DEADLINE_ERROR } from '../lib/brand-audit-target-error';
import {
	asStoredResult,
	followStoredResults,
	parseStoredJson,
	storedSeverity,
	summarizeCandidates,
} from '../lib/brand-audit-stored-result';
import { isCompletedCheck } from '../lib/ungraded-display';
import { createRejectedRequestBuilder } from './async-start-error-result';
import { BRAND_AUDIT_TARGET_DEADLINE_MS, targetRunningSince } from '../lib/brand-audit-reaper';
import type { BrandAuditStepStore } from '../lib/brand-audit-step-store';

import { BRAND_DISCOVERY_CATEGORY as CATEGORY } from '../lib/brand-audit-category';

export interface BrandAuditStatusDeps {
	db: D1Database;
	now?: () => number;
	/** Step store for registrar complement pipeline steps. When omitted, stage is not reported. */
	stepStore?: BrandAuditStepStore;
}

interface BrandAuditRow {
	id: string;
	owner_id: string;
	status: BrandAuditStatus;
	total_targets: number;
	completed_targets: number;
	format: string;
	created_at: number;
	updated_at: number;
	completed_at: number | null;
}

interface BrandAuditTargetRow {
	audit_id: string;
	target: string;
	status: BrandAuditStatus;
	created_at: number;
	completed_at: number | null;
	error: string | null;
	pdf_r2_key: string | null;
	result_json: string | null;
}

const errorResult = createRejectedRequestBuilder<'invalidInput' | 'notFound' | 'readFailure'>(CATEGORY, 'Brand audit status');

export async function brandAuditStatus(
	auditId: string,
	ownerId: string,
	deps: BrandAuditStatusDeps,
): Promise<CheckResult> {
	if (typeof auditId !== 'string' || auditId.trim().length === 0) {
		return errorResult('invalidInput', 'auditId is required.');
	}

	let audit: BrandAuditRow | null = null;
	let targets: BrandAuditTargetRow[] = [];
	try {
		audit = (await deps.db
			.prepare(
				'SELECT id, owner_id, status, total_targets, completed_targets, format, created_at, updated_at, completed_at FROM brand_audits WHERE id = ? LIMIT 1',
			)
			.bind(auditId)
			.first()) as BrandAuditRow | null;

		if (audit && audit.owner_id === ownerId) {
			const all = await deps.db
				.prepare(
					'SELECT audit_id, target, status, created_at, completed_at, error, pdf_r2_key, result_json FROM brand_audit_targets WHERE audit_id = ? ORDER BY created_at ASC, target ASC',
				)
				.bind(auditId)
				.all<BrandAuditTargetRow>();
			targets = all.results ?? [];
		}
	} catch (err) {
		logError(err instanceof Error ? err : String(err), { category: 'brand_audit_status', details: { stage: 'read' } });
		return errorResult(
			'readFailure',
			'Failed to read brand audit row.',
			{ auditId },
		);
	}

	if (!audit || audit.owner_id !== ownerId) {
		return errorResult('notFound', `No brand audit found with id ${auditId}.`, { auditId });
	}

	const now = (deps.now ?? Date.now)();

	// Dead-zone closure (2026-05-21 brand-beta.example.com hang). A `running` target whose
	// row is older than BRAND_AUDIT_TARGET_DEADLINE_MS is past the point where
	// the consumer could have flipped it itself — its worker was killed before
	// the catch handler ran (CPU-saturated tier-1 brands starve the abort-fire
	// macrotask). The cron reaper would catch it eventually, but the customer
	// polling this endpoint shouldn't have to wait an extra cron tick. We:
	//   1. Surface it as `failed` in the response so the customer sees terminal
	//      progress immediately.
	//   2. Fire a best-effort UPDATE so the next reader (and the reaper) see
	//      consistent state. Failure is swallowed — the next reaper tick or
	//      polling read will retry the same flip.
	// A stuck target that already holds a result lost only its second pass. Its
	// first result stands, so it reads as completed; the cron reaper restores the
	// row, because it also has to queue the PDF that waited for that pass.
	const deadZoneTargets: BrandAuditTargetRow[] = [];
	const renderedTargets = targets.map((t) => {
		const hasResultJson = typeof t.result_json === 'string' && t.result_json.length > 0;
		const isPastDeadline = t.status === 'running' && now - targetRunningSince(t) > BRAND_AUDIT_TARGET_DEADLINE_MS;
		const isStuck = isPastDeadline && !hasResultJson;
		if (isStuck) {
			deadZoneTargets.push(t);
		}
		let renderedStatus: BrandAuditStatus = t.status;
		if (isStuck) {
			renderedStatus = 'failed';
		} else if ((audit.status === 'completed' || isPastDeadline) && t.status !== 'failed' && hasResultJson) {
			renderedStatus = 'completed';
		}
		return {
			row: t,
			status: renderedStatus,
			// A `running` row's completed_at is the consumer's claim stamp, not a completion time.
			completedAt:
				renderedStatus === 'completed'
					? (t.completed_at ?? audit.completed_at)
					: renderedStatus === 'running'
						? null
						: t.completed_at,
			synthesisedError: isStuck ? TARGET_DEADLINE_ERROR : null,
		};
	});

	// Fire-and-forget persistence of synthesised failures. We await each UPDATE
	// (single-row D1 writes are sub-50ms typically) so the next read by anyone
	// — customer, reaper, brand_audit_get_report — observes the corrected
	// state. We swallow throws because the response payload is the durability
	// contract for the polling customer; persistence catches up on subsequent
	// reads / the next reaper tick.
	if (deadZoneTargets.length > 0) {
		for (const t of deadZoneTargets) {
			try {
				await deps.db
					.prepare(
						"UPDATE brand_audit_targets SET status = 'failed', error = ?, completed_at = ? WHERE audit_id = ? AND target = ? AND status = 'running'",
					)
					.bind(
						`read-path: target stuck >${Math.floor(BRAND_AUDIT_TARGET_DEADLINE_MS / 60_000)}min; consumer cap did not flip status`,
						now,
						t.audit_id,
						t.target,
					)
					.run();
			} catch {
				// Best-effort — see comment above.
			}
		}
	}
	const targetStatusCounts = {
		queued: renderedTargets.filter((t) => t.status === 'queued').length,
		running: renderedTargets.filter((t) => t.status === 'running').length,
		completed: renderedTargets.filter((t) => t.status === 'completed').length,
		failed: renderedTargets.filter((t) => t.status === 'failed').length,
	};

	// Batch-level aggregation (2026-05-21 production fix). When read-path
	// synthesis has flipped every target out of queued/running, the
	// `brand_audits` row's `status` and `completed_targets` are stale because
	// the orchestrator that would have updated them was killed by the same
	// consumer cap that stranded the targets. Recompute the rendered batch
	// state and persist (best-effort) so subsequent reads, get_report's
	// aggregate mode, and the cron reaper all see consistent state. Without
	// this the customer polling `brand_audit_status` sees per-target failures
	// inside `targetStatusCounts` but a top-level `status: 'running'` forever.
	let renderedAuditStatus: BrandAuditStatus = audit.status;
	let renderedCompletedTargets = audit.completed_targets;
	let renderedAuditCompletedAt = audit.completed_at;
	const allTerminal =
		targets.length > 0 && targetStatusCounts.queued === 0 && targetStatusCounts.running === 0;
	const batchStillProvisional = audit.status === 'queued' || audit.status === 'running';
	if (allTerminal) {
		// The consumer counts a failed target as done and closes the audit as 'completed'. Say what the targets say.
		renderedCompletedTargets = targetStatusCounts.completed;
		renderedAuditStatus = targetStatusCounts.completed > 0 ? 'completed' : 'failed';
	}
	if (allTerminal && batchStillProvisional) {
		renderedAuditCompletedAt = now;
		try {
			await deps.db
				.prepare(
					"UPDATE brand_audits SET status = ?, completed_targets = ?, completed_at = ?, updated_at = ? WHERE id = ? AND status IN ('queued', 'running')",
				)
				.bind(renderedAuditStatus, renderedCompletedTargets, renderedAuditCompletedAt, now, audit.id)
				.run();
		} catch {
			// Best-effort — next reader retries the flip.
		}
	}

	const progress = `${renderedCompletedTargets}/${audit.total_targets}`;
	const ageMs = Math.max(0, now - audit.created_at);
	const updatedAgeMs = Math.max(0, now - audit.updated_at);
	const warnings: string[] = [];
	if (targetStatusCounts.queued > 0 && updatedAgeMs > 300_000) {
		warnings.push(`Audit has ${targetStatusCounts.queued} queued target(s) and has not updated for ${updatedAgeMs}ms.`);
	}
	// Registrar complement stage: scan all targets' step-store entries and compute
	// the coarsest stage that describes the audit's registrar-view readiness. Strategy:
	//   deep_ready — at least one target has registrar_complement_full completed
	//   fast_ready — at least one target has registrar_complement_fast completed (and no full)
	// For a single-target audit (the common case) this is unambiguous. For
	// multi-target audits this represents the most advanced stage reached by
	// any target, giving callers an early "some data ready" signal without
	// waiting for all targets to complete deep analysis.
	let registrarStage: 'fast_ready' | 'deep_ready' | undefined;
	if (deps.stepStore && targets.length > 0) {
		for (const t of targets) {
			const fullRegistrar = await deps.stepStore.get(auditId, t.target, 'registrar_complement_full');
			if (fullRegistrar?.status === 'completed') {
				registrarStage = 'deep_ready';
				break; // deep_ready is the highest stage — no need to check further
			}
			const fastRegistrar = await deps.stepStore.get(auditId, t.target, 'registrar_complement_fast');
			if (fastRegistrar?.status === 'completed') {
				registrarStage = 'fast_ready'; // may be upgraded to deep_ready by a later target
			}
		}
	}

	// Only a finished audit has something to read, so a poll of a running one parses nothing.
	const storedResults = renderedTargets.map(({ row, status }) =>
		renderedAuditStatus === 'completed' && status === 'completed' ? asStoredResult(parseStoredJson(row.result_json)) : null,
	);
	const readableResults = storedResults.filter((r): r is CheckResult => r !== null);

	const summary = createFinding(
		CATEGORY,
		`Brand audit ${auditId}: ${renderedAuditStatus} (${progress})`,
		storedSeverity(readableResults),
		`status=${renderedAuditStatus} progress=${progress} format=${audit.format} created=${new Date(audit.created_at).toISOString()} updatedAgeMs=${updatedAgeMs}`,
		{
			summary: true,
			missingControl: false,
			auditId: audit.id,
			status: renderedAuditStatus,
			progress,
			completed: renderedCompletedTargets,
			total: audit.total_targets,
			format: audit.format,
			createdAt: audit.created_at,
			updatedAt: audit.updated_at,
			completedAt: renderedAuditCompletedAt,
			ageMs,
			updatedAgeMs,
			targetStatusCounts,
			warnings,
			targets: renderedTargets.map(({ row, status, completedAt, synthesisedError }, i) => {
				const stored = storedResults[i];
				return {
					target: row.target,
					status,
					createdAt: row.created_at,
					completedAt,
					error: synthesisedError ?? publicBrandAuditTargetError(row.error),
					hasPdf: row.pdf_r2_key !== null,
					...(stored ? { measured: isCompletedCheck(stored), ...summarizeCandidates(stored) } : {}),
				};
			}),
			...(registrarStage !== undefined ? { stage: registrarStage } : {}),
		},
	);

	return followStoredResults(summary, readableResults, renderedTargets.length);
}
