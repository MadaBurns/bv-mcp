// SPDX-License-Identifier: BUSL-1.1

/** A completed SPF check can still have missing evidence from nested lookups. */
export function hasUnreadSpfTargets(scan: { unreadSpfTargets?: unknown }): boolean {
	return Array.isArray(scan.unreadSpfTargets) && scan.unreadSpfTargets.length > 0;
}

/** A DNS name as a scan writes it: dot-separated labels, without a dot at the end. */
export function isDnsName(value: unknown): boolean {
	return typeof value === 'string' && value.length <= 253 && /^[\p{L}\p{N}_-]{1,63}(\.[\p{L}\p{N}_-]{1,63})*$/u.test(value);
}

/** A saved scan leaves the names out when SPF was read in full. Anything else but a list of names is not from a scan. */
export function isUnreadSpfMarker(value: unknown): boolean {
	return value === undefined || (Array.isArray(value) && value.every(isDnsName));
}
