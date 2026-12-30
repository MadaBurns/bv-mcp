// SPDX-License-Identifier: BUSL-1.1

/**
 * What a completed check could not read. Such a check has a score and findings, but a finding
 * missing from it may only be one it could not look up. A comparison of two scans must not call
 * that finding resolved, and must still report what the check did read.
 */

import { KNOWN_SUBDOMAINS } from '@blackveil/dns-checks';
import type { CheckResult, Finding } from '@blackveil/dns-checks/scoring';
import { sanitizeOutputText } from './output-sanitize';

/** Stands for the names a takeover sweep takes from the certificate index. The built-in names are swept without it. */
const INDEX_NAMES = '*';

const MAX_LISTED_NAMES = 5;
const MAX_NAME_CHARS = 253;

/** What an SPF check cannot judge while the record behind an include or redirect is unread. The rest it reads from the domain's own record. */
const SPF_BEHIND_INCLUDES: readonly string[] = [
	'Permissive SPF: +all',
	'Permissive SPF: every IPv4 address',
	'Permissive SPF: every IPv6 address',
	'Circular SPF include detected',
	'Too many DNS lookups',
	'SPF lookup budget near limit',
	'SPF include points to a name without SPF',
	'SPF redirect points to a name without SPF',
	'SPF redirect target allows any sender: +all',
	'SPF redirect target allows any sender: ?all',
	'SPF record configured',
];

type Observation = Pick<Finding, 'category' | 'title' | 'metadata'>;
type CheckNotes = Pick<CheckResult, 'category' | 'metadata'>;

const namesIn = (value: unknown): string[] => (Array.isArray(value) ? value.filter((name) => typeof name === 'string') : []);

/** The selectors, swept names or finding titles that one note says could not be judged this time. */
function unreadBy({ category, title, metadata }: Observation): string[] {
	switch (category) {
		case 'subdomain_takeover':
			if (metadata?.reason === 'names_not_checked') return namesIn(metadata.uncheckedNames);
			return metadata?.ctIndexFallback === 'failed' ? [INDEX_NAMES] : [];
		case 'dkim':
			return metadata?.inconclusive === true ? namesIn(metadata.selectorsUnmeasured) : [];
		case 'dane':
		case 'dane_https':
			// Whether a pin is signed is all that this lookup decides; every other DANE finding was read.
			return title === 'DNSSEC status not determined' ? ['DANE without DNSSEC'] : [];
		default:
			return [];
	}
}

/**
 * What each check of a scan could not read, by category. A check that read everything has no entry.
 * SPF names what it could not read on the check, not in a finding, so `checks` is needed for it.
 */
export function unreadParts(findings: readonly Observation[], checks: readonly CheckNotes[] = []): Map<string, string[]> {
	const parts = new Map<string, string[]>();
	for (const finding of findings) {
		const found = unreadBy(finding);
		if (found.length > 0) parts.set(finding.category, [...new Set([...(parts.get(finding.category) ?? []), ...found])]);
	}
	if (unreadSpfTargets(checks).length > 0) parts.set('spf', [...SPF_BEHIND_INCLUDES]);
	return parts;
}

/**
 * The names an SPF check could not look up. Read from the check's metadata, not from `partial`: a
 * scan's post-processing rebuilds a check without that flag and keeps the metadata.
 */
export function unreadSpfTargets(checks: readonly CheckNotes[]): string[] {
	const spf = checks.find((check) => check.category === 'spf');
	return namesIn(spf?.metadata?.unreadableTargets).map((name) => sanitizeOutputText(name, MAX_NAME_CHARS));
}

/** One sentence that says what an SPF check could not read, or null when it read everything. */
export function unreadSpfNote(checks: readonly CheckNotes[]): string | null {
	return unreadSpfNoteFor(unreadSpfTargets(checks));
}

/** {@link unreadSpfNote} for names that {@link unreadSpfTargets} gave. */
export function unreadSpfNoteFor(names: readonly string[]): string | null {
	if (names.length === 0) return null;
	const more = names.length > MAX_LISTED_NAMES ? ` and ${names.length - MAX_LISTED_NAMES} more` : '';
	const listed = names.slice(0, MAX_LISTED_NAMES).join(', ');
	return `SPF was only partly checked: the DNS lookup did not complete for ${listed}${more}. Which servers that allows is unknown.`;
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
	parts: ReadonlyMap<string, readonly string[]>,
	domain: string,
): boolean {
	const name = splitTitle(title).subject?.split(' → ')[0];
	const inDomain = (label: string) => name === `${label}.${domain}`;
	return (parts.get(category) ?? []).some((unread) => {
		if (unread === INDEX_NAMES) return name !== undefined && !KNOWN_SUBDOMAINS.some(inDomain);
		return title === unread || name === unread || inDomain(unread);
	});
}
