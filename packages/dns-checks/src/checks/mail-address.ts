// SPDX-License-Identifier: BUSL-1.1

/**
 * True for a mailbox address: one `@`, no whitespace, a non-empty local part, and a dot inside the host.
 *
 * Accepts exactly what `/^[^\s@]+@[^\s@]+\.[^\s@]+$/` accepts. That regex retries every dot of the host,
 * so a scanned record holding a long run of dots makes it quadratic; this reads the string once.
 */
export function isMailAddress(value: string): boolean {
	const at = value.indexOf('@');
	if (at <= 0 || value.includes('@', at + 1) || /\s/.test(value)) return false;
	const host = value.slice(at + 1);
	const dot = host.indexOf('.', 1);
	return dot > 0 && dot < host.length - 1;
}
