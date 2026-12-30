// SPDX-License-Identifier: BUSL-1.1

/**
 * What a completed check could not read. Such a check has a score and findings, but a finding
 * missing from it may only be one it could not look up. A comparison of two scans must not call
 * that finding resolved, and must still report what the check did read.
 */

import { findOpenSpf, KNOWN_SUBDOMAINS, type SpfTargetObservation } from '@blackveil/dns-checks';
import type { CheckResult, Finding } from '@blackveil/dns-checks/scoring';
import { sanitizeOutputText } from './output-sanitize';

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
 * scan's post-processing rebuilds a check without that flag and keeps the metadata.
 */
export function unreadSpfTargets(checks: readonly Pick<CheckResult, 'category' | 'metadata'>[]): string[] {
	const spf = checks.find((check) => check.category === 'spf');
	return namesIn(spf?.metadata?.unreadableTargets).map((name) => sanitizeOutputText(name, MAX_NAME_CHARS) || 'unknown');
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

/** The SPF faults that a record behind an include or redirect can cause. The check reads every other one from the domain's own record. */
const SPF_FAULTS_BEHIND_NAMES =
	/^(Permissive SPF: (\+all|every IPv[46] address)$|Circular SPF include|Too many DNS lookups|SPF lookup budget|SPF (include|redirect) (points to|target allows))/;

/** True when the domain's own record opens every address of `family`, whatever its includes, redirect and hosts answer. */
function ownRangesOpen(record: string, targets: readonly string[], domain: string, family: string): boolean {
	const observed = new Map<string, SpfTargetObservation>(targets.map((target) => [target, { status: 'record', record: 'v=spf1 -all' }]));
	observed.set(domain, { status: 'record', record });
	return findOpenSpf(domain, observed)?.by === family;
}

/** The hosts that an own `a` or `mx` term opens every address of a family for, such as `a:host.example/0`. */
function ownOpenHosts(terms: readonly string[], domain: string, families: string): string[] {
	return terms.flatMap((term) => {
		const match = /^\+?(?:a|mx)(?::([^/]+))?(?:\/(\d+))?(?:\/\/(\d+))?$/.exec(term);
		const opens = (family: string, prefix?: string) => families.includes(family) && prefix !== undefined && Number(prefix) === 0;
		return match && (opens('4', match[2]) || opens('6', match[3])) ? [(match[1] ?? domain).replace(/\.$/, '')] : [];
	});
}

/** What {@link restsOnUnreadSpf} knows of the two scans. */
interface SpfReadings {
	domain: string;
	/** The names that the earlier scan could not look up. */
	before: unknown;
	/** The names that the later scan could not look up. */
	now?: unknown;
	/** The domain's own record in the later scan. When it is not known in full, a finding that needs it counts as missed. */
	ownRecord?: string;
}

/**
 * True when the earlier scan may have missed this SPF finding of the later scan, because of a name
 * it could not look up. False when it had read what the finding is about, so that the finding is a
 * change of the domain. A name that is unread in both scans shows nothing in either, so it is not a cause.
 */
export function restsOnUnreadSpf({ title, detail, metadata }: Finding, { domain, before, now, ownRecord }: SpfReadings): boolean {
	const lower = (value: unknown) => namesIn(value).map((name) => name.toLowerCase());
	const names = lower(before);
	if (names.length === 0 || !SPF_FAULTS_BEHIND_NAMES.test(title)) return false;
	const apex = domain.toLowerCase();
	const record = ownRecord?.endsWith('...') ? undefined : ownRecord;
	const terms = record?.toLowerCase().split(/\s+/) ?? [];

	const path = / leads to (.+), whose record /.exec(detail)?.[1].toLowerCase().split(', then ');
	const target = / (?:target|redirects to) ([^\s,]+)/.exec(detail)?.[1].toLowerCase();
	// The later scan read each record that the finding names.
	if ([...(path ?? []), target].some((name) => name !== undefined && names.includes(name))) return true;
	// Any other `+all` is the domain's own, or in a record that the earlier scan had read or did not need.
	if (title === 'Permissive SPF: +all') return false;

	const stillUnread = lower(now);
	const openHosts = ownOpenHosts(terms, apex, '46');
	// `include:x a:x/0` looks up x twice, and the list does not say which of the two stayed unread.
	const usedTwice = (name: string) =>
		openHosts.includes(name) && terms.some((term) => /^[+?~-]?(?:include:|redirect=)(.+)$/.exec(term)?.[1] === name);
	const mayShow = (name: string) => !stillUnread.includes(name) || usedTwice(name);
	const causes = names.filter(mayShow);
	if (causes.length === 0) return false;

	// `includeDomains` and `redirectDomain` are what the domain's own record names.
	const own = [...namesIn(metadata?.includeDomains), ...namesIn([metadata?.redirectDomain])];
	const family = /every IPv([46]) address$/.exec(title)?.[1];
	if (family !== undefined) {
		if (path !== undefined || record === undefined) return true;
		if (ownRangesOpen(record, own, apex, family)) return false;
		// Then an own host opens it, or, when there is none, ranges that an include completes.
		const hosts = ownOpenHosts(terms, apex, family).filter(mayShow);
		return hosts.length === 0 || hosts.some((host) => causes.includes(host));
	}

	// The rest is about the names a record leads to, and an unread address (`a/0`) hides none of those.
	if (Array.isArray(metadata?.includeDomains) && own.length === 0) return false;
	if (title.startsWith('Circular')) return !terms.some((term) => term.replace(/^[+?~-]/, '') === `include:${apex}`);
	const limit = title.startsWith('Too many') ? 11 : title.startsWith('SPF lookup budget') ? 9 : undefined;
	if (limit !== undefined)
		return terms.filter((term) => /^[+?~-]?(?:(?:include|exists):|(?:a|mx|ptr)(?:[:/]|$))/.test(term)).length < limit;
	// A name further down does not say which record names it.
	return target === undefined || !own.includes(target);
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
