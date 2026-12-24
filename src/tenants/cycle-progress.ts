// SPDX-License-Identifier: BUSL-1.1

import type { TenantDbHandle } from './tenant-resolver';

/**
 * Count durable completions, including DLQ markers but excluding partial writes.
 *
 * The per-scan findings count also matches `f.domain = s.domain`. Every writer stores
 * the scan's domain on its findings, and that predicate lets SQLite use the
 * base-schema `idx_findings_domain_severity` when `idx_findings_scan_id` is missing.
 * Without it, each scan in the cycle is a full scan of `findings`. This query runs
 * for every 25th saved scan and at the end of a cycle; without the index each run costs
 * O(cycle scans × findings table).
 * Measured on prod 2026-09-24 at 240 scans / ~100k findings: 9.0 s and 24.0M rows
 * read per call, which stalled the weekly cycle at 240/500 (SQ-167). With the
 * domain predicate and no scan_id index: 62 ms and 52k rows.
 */
const COMPLETED_SCANS_SQL = `
	SELECT COUNT(*) AS completed_total FROM scans s
	WHERE s.cycle_id = ?
	  AND (SELECT COUNT(*) FROM findings f WHERE f.scan_id = s.id AND f.domain = s.domain) >= COALESCE(s.finding_count, 0)
`;
const SYNC_COMPLETED_SQL = 'UPDATE tenant_cycles SET completed_total = MAX(completed_total, ?) WHERE id = ? AND sub_tenant_id = ?';

/**
 * Synchronize instead of incrementing so redelivery and an ambiguous registry
 * write cannot count a domain twice. MAX prevents an older concurrent snapshot
 * from reducing progress. The registry is shared by every tenant and the cycle id can
 * come from a request body, so the write is limited to the tenant's own cycle. Missing cycles (ad hoc scans) remain a harmless no-op.
 * Errors propagate: queue redelivery or the scheduled sweep will retry safely.
 */
export async function synchronizeCycleProgress(
	registry: D1Database | undefined,
	tenantDb: TenantDbHandle,
	tenantId: string,
	cycleId: string,
): Promise<void> {
	if (!registry) return;
	const row = await tenantDb.prepare(COMPLETED_SCANS_SQL).bind(cycleId).first<{ completed_total: number }>();
	await registry
		.prepare(SYNC_COMPLETED_SQL)
		.bind(row?.completed_total ?? 0, cycleId, tenantId)
		.run();
}

/** How many saved scans pass between two full recounts while a cycle is still filling. */
export const CYCLE_RECOUNT_EVERY = 25;
const CYCLE_TOTALS_SQL = 'SELECT expected_total, errored_total FROM tenant_cycles WHERE id = ? AND sub_tenant_id = ?';
const SAVED_SCANS_SQL = 'SELECT COUNT(*) AS saved FROM scans WHERE cycle_id = ?';

/**
 * The per-message form of {@link synchronizeCycleProgress}. The full recount reads
 * every scan and its findings, so running it after every message costs the square of
 * the list. It runs only when this index-only row count says it can matter: every
 * {@link CYCLE_RECOUNT_EVERY}th saved scan, or once every domain that can still
 * report has a row (the errored ones never will).
 *
 * Call it only after this message's scan and findings are saved. Consumers run side
 * by side, and the one that finishes last must count its own row and see the full total.
 * A skipped recount is covered by a later one or by the scheduled sweep.
 */
export async function synchronizeCycleProgressIfDue(
	registry: D1Database | undefined,
	tenantDb: TenantDbHandle,
	tenantId: string,
	cycleId: string,
): Promise<void> {
	if (!registry) return;
	const [cycle, count] = await Promise.all([
		registry.prepare(CYCLE_TOTALS_SQL).bind(cycleId, tenantId).first<{ expected_total: number; errored_total: number }>(),
		tenantDb.prepare(SAVED_SCANS_SQL).bind(cycleId).first<{ saved: number }>(),
	]);
	if (!cycle) return; // An ad hoc scan has no cycle row.
	const saved = count?.saved ?? 0;
	if (saved % CYCLE_RECOUNT_EVERY !== 0 && saved < cycle.expected_total - cycle.errored_total) return;
	await synchronizeCycleProgress(registry, tenantDb, tenantId, cycleId);
}
