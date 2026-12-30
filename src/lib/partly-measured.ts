// SPDX-License-Identifier: BUSL-1.1

/**
 * What a completed check could not read. Such a check has a score and findings, but a finding
 * missing from it may only be one it could not look up. A comparison of two scans must not call
 * that finding resolved, and must still report what the check did read.
 */

import { KNOWN_SUBDOMAINS } from '@blackveil/dns-checks';
import type { CheckResult, Finding } from '@blackveil/dns-checks/scoring';
import { sanitizeOutputText } from './output-sanitize';
import { isDnsName } from './scan-coverage';

/** Stands for the names a takeover sweep takes from the certificate index. The built-in names are swept without it. */
const INDEX_NAMES = '*';

const MAX_LISTED_NAMES = 5;
const MAX_NAME_CHARS = 253;

type Observation = Pick<Finding, 'category' | 'title' | 'metadata'>;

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

/** What each check of a scan could not read, by category. A check that read everything has no entry. */
export function unreadParts(findings: readonly Observation[]): Map<string, string[]> {
	const parts = new Map<string, string[]>();
	for (const finding of findings) {
		const found = unreadBy(finding);
		if (found.length > 0) parts.set(finding.category, [...new Set([...(parts.get(finding.category) ?? []), ...found])]);
	}
	return parts;
}

/**
 * The names an SPF check could not look up. Read from the check's metadata, not from `partial`: a
 * scan's post-processing rebuilds a check without that flag and keeps the metadata. A record can
 * name anything, so a target that is no DNS name is given as `unknown`.
 */
export function unreadSpfTargets(checks: readonly Pick<CheckResult, 'category' | 'metadata'>[]): string[] {
	const spf = checks.find((check) => check.category === 'spf');
	const names = namesIn(spf?.metadata?.unreadableTargets).map((target) => {
		const name = sanitizeOutputText(target, MAX_NAME_CHARS + 1).replace(/\.$/, '');
		return isDnsName(name) ? name : 'unknown';
	});
	return [...new Set(names)];
}

/** One sentence that says what an SPF check could not read, or null when it read everything. */
export function unreadSpfNote(checks: readonly Pick<CheckResult, 'category' | 'metadata'>[]): string | null {
	return unreadSpfNoteFor(unreadSpfTargets(checks));
}

/** {@link unreadSpfNote} for names that {@link unreadSpfTargets} gave. */
export function unreadSpfNoteFor(names: readonly string[]): string | null {
	if (names.length === 0) return null;
	const more = names.length > MAX_LISTED_NAMES ? ` and ${names.length - MAX_LISTED_NAMES} more` : '';
	const listed = names.slice(0, MAX_LISTED_NAMES).join(', ');
	return `SPF was only partly checked: the DNS lookup did not complete for ${listed}${more}. Which servers that allows is unknown.`;
}

/** The SPF faults that an include, redirect or host can cause. The check reads every other one from the domain's own record. */
const SPF_FAULTS_BEHIND_NAMES =
	/^(Permissive SPF: (\+all|every IPv[46] address)$|Circular SPF include|Too many DNS lookups|SPF lookup budget|SPF (include|redirect) (points to|target allows))/;

/**
 * True when a scan that could not read all of SPF may have missed this finding, so that it may be
 * older than that scan. It does not say what the cause is: use it to mark a finding, never to leave one out.
 */
export function mayHaveBeenUnread({ category, title, detail }: Pick<Finding, 'category' | 'title' | 'detail'>): boolean {
	if (category !== 'spf' || !SPF_FAULTS_BEHIND_NAMES.test(title)) return false;
	// The domain's own `+all` is reported whatever its includes answer.
	return title !== 'Permissive SPF: +all' || detail.includes(' leads to ');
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
