// SPDX-License-Identifier: BUSL-1.1

/**
 * What a completed check could not read. Such a check has a score and findings, but a finding
 * missing from it may only be one it could not look up. A comparison of two scans must not call
 * that finding resolved, and must still report what the check did read.
 */

import type { Finding } from '@blackveil/dns-checks/scoring';

/** The selectors or names a check could not read, or `'all'` when it does not say which. */
export type UnreadParts = 'all' | readonly string[];

type Observation = Pick<Finding, 'category' | 'title' | 'metadata'>;

const namesIn = (value: unknown): UnreadParts => (Array.isArray(value) ? value.filter((name) => typeof name === 'string') : 'all');

/** What one note says was not read this time, or null when it says nothing of the kind. */
function unreadBy({ category, metadata }: Observation): UnreadParts | null {
	switch (category) {
		case 'subdomain_takeover':
			// A target DNS can never judge does not count, because no later sweep judges it either.
			if (metadata?.errorKind === 'timeout' || metadata?.ctIndexFallback === 'failed') return 'all';
			return metadata?.reason === 'names_not_checked' ? namesIn(metadata.uncheckedNames) : null;
		case 'dkim':
			return metadata?.inconclusive === true && metadata.selectorsUnmeasured !== undefined ? namesIn(metadata.selectorsUnmeasured) : null;
		case 'dane':
		case 'dane_https':
			// These titles do not name the host.
			return metadata?.inconclusive === true && metadata.errorKind === 'dns_error' ? 'all' : null;
		default:
			return null;
	}
}

/** What each check of a scan could not read, by category. A check that read everything has no entry. */
export function unreadParts(findings: readonly Observation[]): Map<string, UnreadParts> {
	const parts = new Map<string, UnreadParts>();
	for (const finding of findings) {
		const found = unreadBy(finding);
		if (found === null || found.length === 0) continue;
		const known = parts.get(finding.category) ?? [];
		parts.set(finding.category, found === 'all' || known === 'all' ? 'all' : [...known, ...found]);
	}
	return parts;
}

/** `Weak RSA key: selector1` is the issue `Weak RSA key` at the subject `selector1`. */
export function splitTitle(title: string): { issue: string; subject: string | null } {
	const at = typeof title === 'string' ? title.lastIndexOf(': ') : -1;
	return at === -1 ? { issue: title, subject: null } : { issue: title.slice(0, at), subject: title.slice(at + 2) };
}

/**
 * True when `finding` is about something that a scan of `domain` with these unread parts could not
 * look up. A swept name is given in full or relative to the domain; the title always has it in full.
 */
export function isUnread(
	{ category, title }: Pick<Finding, 'category' | 'title'>,
	parts: ReadonlyMap<string, UnreadParts>,
	domain: string,
): boolean {
	const names = parts.get(category);
	if (names === undefined || names === 'all') return names === 'all';
	const name = splitTitle(title).subject?.split(' → ')[0];
	return name !== undefined && names.some((unread) => name === unread || name === `${unread}.${domain}`);
}
