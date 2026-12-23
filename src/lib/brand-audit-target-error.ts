// SPDX-License-Identifier: BUSL-1.1

/** Client text for a target that ran out of time. */
export const TARGET_DEADLINE_ERROR = 'Audit target exceeded its deadline.';

/** Target rows can contain diagnostic text from a queue worker, including rows written by older versions. */
export function publicBrandAuditTargetError(error: string | null | undefined): string | null {
	if (!error) return null;
	if (
		error === 'discovery timed out' ||
		/^(?:read-path|reaper): target stuck >/.test(error) ||
		/^(?:brand_audit_single|discover_brand_domains) budget exceeded/.test(error)
	) {
		return TARGET_DEADLINE_ERROR;
	}
	return 'Audit target processing failed.';
}
