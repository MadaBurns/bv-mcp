// SPDX-License-Identifier: BUSL-1.1

/** A completed SPF check can still have missing evidence from nested lookups. */
export function hasUnreadSpfTargets(scan: { unreadSpfTargets?: unknown }): boolean {
	return Array.isArray(scan.unreadSpfTargets) && scan.unreadSpfTargets.length > 0;
}

/** A saved scan leaves the names out when SPF was read in full. Anything else but a list of names is not from a scan. */
export function isUnreadSpfMarker(value: unknown): boolean {
	return value === undefined || (Array.isArray(value) && value.every((name) => typeof name === 'string' && name.trim() !== ''));
}
