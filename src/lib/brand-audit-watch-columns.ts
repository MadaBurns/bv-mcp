// SPDX-License-Identifier: BUSL-1.1

/**
 * True when D1 refused a statement because `brand_audit_watches` lacks the quota
 * columns (scripts/brand-audit/sql/0002_watch_quota_identity.sql not applied
 * yet). Narrow on purpose: any other failure must still surface.
 */
export function isMissingWatchQuotaColumn(err: unknown): boolean {
	return err instanceof Error && /no (such )?column.*\bquota_(principal_id|tier|resume_at)\b/i.test(err.message);
}
