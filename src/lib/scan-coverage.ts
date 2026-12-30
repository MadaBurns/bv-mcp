// SPDX-License-Identifier: BUSL-1.1

/** A completed SPF check can still have missing evidence from nested lookups. */
export function hasUnreadSpfTargets(scan: { unreadSpfTargets?: unknown }): boolean {
	return Array.isArray(scan.unreadSpfTargets) && scan.unreadSpfTargets.length > 0;
}
