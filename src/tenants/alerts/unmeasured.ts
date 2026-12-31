// SPDX-License-Identifier: BUSL-1.1

/**
 * Which finding changes a cycle comparison may report when a check did not complete in
 * one of the compared scans.
 *
 * A check that timed out or errored contributes no findings, so comparing it with a
 * week in which it ran reports every finding as `lost`, then as `gained` a week later,
 * although the domain never changed. The same failure also moves findings of OTHER
 * checks whose wording or severity rests on it (no MX answer means no "this domain
 * takes no mail" downgrade, for example). {@link DEPENDENCIES} lists those.
 *
 * So a finding is compared with what the latest earlier scan that could judge it said,
 * and only when the current scan can judge it. A change made while a check was failing
 * is thereby reported in the first cycle that measures the check again, not lost.
 *
 * A dependent check is still measured, so its rule covers only what the missing check
 * can move. A real change elsewhere in the dependent check is reported as usual.
 */

import { partsBehind, WHOLE_CHECK } from '../../lib/partly-measured';
import type { FindingRow } from './diff';

interface Dependency {
	/** Checks whose failure moves findings of `check`. */
	on: readonly string[];
	check: string;
	/**
	 * Title prefixes that come and go with the failure. A severity change is covered as
	 * well, because a dependency can regrade a finding under an unchanged title; an empty
	 * list covers only that. Omitted: the whole check rests on the failed one.
	 */
	titles?: readonly string[];
}

/**
 * `test/tenants/alerts/unmeasured-dependencies.spec.ts` fails single lookups under the real
 * checks, so a reworded title or a new dependency between them shows up there.
 */
const DEPENDENCIES: readonly Dependency[] = [
	// BIMI works only under an enforcing DMARC policy, and its absence is worded by it.
	{ on: ['dmarc'], check: 'bimi' },
	// ~all is judged against the DMARC policy, and so is a shared sending platform.
	{ on: ['dmarc'], check: 'spf', titles: ['SPF soft fail (~all)', 'SPF record configured'] },
	// A DANE pin is only as good as the DNSSEC signature over it.
	{ on: ['dnssec'], check: 'dane' },
	{ on: ['dnssec'], check: 'dane_https' },
	// MTA-STS is judged against the MX hosts, and its absence is reported together with TLS-RPT's.
	{ on: ['mx', 'tlsrpt'], check: 'mta_sts' },
	// An undiscovered DKIM selector is reworded when MX names a provider known to sign.
	{ on: ['mx'], check: 'dkim', titles: ['No DKIM records found', 'DKIM selector not discovered', 'DKIM provider signing unverified'] },
	// scan/provider-inference.ts files this SPF finding from MX and DKIM evidence, and from
	// the SPF findings that the DMARC policy decides.
	{ on: ['mx', 'dkim', 'dmarc'], check: 'spf', titles: ['Outbound email provider inferred'] },
	// scan/cdn-heuristics.ts attributes the web origin from the nameservers.
	{ on: ['ns'], check: 'http_security', titles: ['HTTP origin attributed to'] },
	// scan/mail-applicability.ts regrades these on "takes no mail" (MX) and "sends no mail" (SPF).
	...['dmarc', 'tlsrpt', 'subdomailing'].map((check) => ({ on: ['mx'], check, titles: [] })),
	...['dkim', 'mta_sts'].map((check) => ({ on: ['spf'], check, titles: [] })),
];

/** Rows that only describe the probe. They come and go with a failed lookup. */
const PROBE_NOTES: ReadonlySet<string> = new Set([
	'Some DKIM selectors could not be looked up',
	'Wildcard DKIM record could not be read',
	'Similar DKIM key-strength findings consolidated',
	'DNSSEC status not determined',
	'Some mail servers could not be checked for DANE',
	'Mail hosts only partly checked',
	'HTTPS redirect chain not assessable',
	'HTTP to HTTPS redirect not assessed',
]);

/**
 * One stored scan of a domain: its findings, and what it did not measure. An entry is a category,
 * or `<category>:<part>` for one part of a check that read the others: a DKIM selector, or a DANE or website finding.
 */
export interface StoredScan {
	findings: readonly FindingRow[];
	unmeasured: ReadonlySet<string>;
}

/** One part of a check (`dane:<title>`) rests on what the check rests on. */
const dependenciesOf = (category: string) => DEPENDENCIES.filter(({ check }) => check === category.split(':')[0]);

/** Stored when some mail hosts were not read, so that a DANE finding may be missing. */
const MAIL_HOSTS = `dane:${WHOLE_CHECK}`;

/** What else a finding rests on: the parts of its check that it is about, and for one part the check itself. */
function partNeeds(category: string, title: string): string[] {
	if (category.includes(':')) return [category.split(':')[0]];
	return partsBehind(category, title).map((part) => `${category}:${part}`);
}

/** The check that files a finding, and the part of it that the finding is about. */
const ownNeeds = ({ category, title }: FindingRow): string[] => [category, ...partNeeds(category, title)];

/** The checks that must have completed for a scan to say whether this finding is there. */
function presenceNeeds(category: string, title: string): string[] {
	const moving = dependenciesOf(category).filter(({ titles }) => titles === undefined || titles.some((prefix) => title.startsWith(prefix)));
	return [category, ...partNeeds(category, title), ...moving.flatMap(({ on }) => on)];
}

/** The checks that must have completed for a scan to say how severe a finding of `category` is. */
const severityNeeds = (category: string, title = ''): string[] => [
	category,
	...partNeeds(category, title),
	...dependenciesOf(category).flatMap(({ on }) => on),
];

const completed = (needs: readonly string[], scan: StoredScan): boolean => !needs.some((category) => scan.unmeasured.has(category));

/** Severe enough to tell a customer about although no earlier scan could have shown it. */
const isSerious = ({ severity }: FindingRow): boolean => severity === 'critical' || severity === 'high';

const sameFinding = (a: FindingRow, b: FindingRow): boolean => a.category === b.category && a.title === b.title;

/**
 * Problems stored for a check, or for a part of one, that is also listed as unmeasured. Only a
 * check that completed in part stores any (a takeover sweep that missed names, a DANE fault on
 * one of two hosts). What it did see is there, whatever it missed; its `info` rows only describe
 * the probe.
 */
const sightings = (scan: StoredScan): FindingRow[] =>
	scan.findings.filter((row) => row.severity !== 'info' && !completed(ownNeeds(row), scan));

/** What is known about one finding: its occurrences, and whether their severities can be trusted. */
interface Known {
	rows: FindingRow[];
	graded: boolean;
}

/** `count` occurrences, with the severities of `graded` as far as those go and of `others` beyond. */
const regrade = (graded: FindingRow[], others: FindingRow[], count: number): FindingRow[] => [
	...graded.slice(0, count),
	...others.slice(graded.length, count),
];

/** Update what is known about `finding` with one later scan. A scan that could not judge it changes nothing. */
function learn(known: Known | undefined, scan: StoredScan, finding: FindingRow): Known | undefined {
	const rows = scan.findings.filter((row) => sameFinding(row, finding));
	if (completed(severityNeeds(finding.category, finding.title), scan)) return { rows, graded: true };
	if (completed(presenceNeeds(finding.category, finding.title), scan)) {
		const before = known?.rows ?? [];
		return { rows: regrade(before, rows, rows.length), graded: known?.graded === true && rows.length <= before.length };
	}
	const seen = sightings(scan).filter((row) => sameFinding(row, finding));
	return seen.length > 0 && seen.length >= (known?.rows.length ?? 0) ? { rows: seen, graded: true } : known;
}

/**
 * True while an older scan of the domain can still add to the comparison: the current scan
 * judges something that none of the `earlier` scans could judge.
 */
export function needsOlderScan(current: StoredScan, earlier: readonly StoredScan[]): boolean {
	const categories = new Set([...earlier.flatMap((scan) => [...scan.unmeasured]), ...DEPENDENCIES.map(({ check }) => check)]);
	const unanswered = (needs: string[]) => completed(needs, current) && !earlier.some((scan) => completed(needs, scan));
	for (const category of categories) {
		const titles = ['', ...dependenciesOf(category).flatMap((dependency) => dependency.titles ?? [])];
		if (unanswered(severityNeeds(category)) || titles.some((title) => unanswered(presenceNeeds(category, title)))) return true;
	}
	const seenNow = sightings(current);
	const countIn = (rows: FindingRow[], finding: FindingRow) => rows.filter((row) => sameFinding(row, finding)).length;
	return seenNow.some(
		(row) =>
			!earlier.some(
				(scan) => completed(presenceNeeds(row.category, row.title), scan) || countIn(sightings(scan), row) >= countIn(seenNow, row),
			),
	);
}

/**
 * The findings of one domain to compare: what was known before the current scan, and what is
 * known with it. `earlier` holds the domain's earlier scans, newest first, back to where
 * {@link needsOlderScan} is satisfied. Without any earlier scan every finding is new; a check
 * that no earlier scan measured has nothing to compare with and adds nothing, except a serious
 * SPF or website problem. One entry for each such problem is new, in the first scan that shows it.
 */
export function comparableFindings(current: StoredScan, earlier: readonly StoredScan[]): { current: FindingRow[]; baseline: FindingRow[] } {
	const out = { current: [] as FindingRow[], baseline: [] as FindingRow[] };
	const findings = new Map<string, FindingRow>();
	for (const scan of [current, ...earlier]) {
		for (const row of scan.findings) {
			if (row.severity === 'info' && PROBE_NOTES.has(row.title)) continue;
			findings.set(JSON.stringify([row.category, row.title]), row);
		}
	}
	for (const finding of findings.values()) {
		let before: Known | undefined = earlier.length === 0 ? { rows: [], graded: true } : undefined;
		for (const scan of [...earlier].reverse()) before = learn(before, scan, finding);
		// A selector, mail host or plain address no earlier scan could read, beside others that were read: a fault first seen there is news.
		const part = partNeeds(finding.category, finding.title);
		if (
			!before &&
			finding.severity !== 'info' &&
			earlier.some(
				(scan) =>
					completed([finding.category], scan) &&
					(finding.category === 'dkim' || finding.category === 'ssl'
						? !completed(part, scan)
						: part.includes(MAIL_HOSTS) && scan.unmeasured.has(MAIL_HOSTS)),
			)
		) {
			before = { rows: [], graded: true };
		}
		// One unread include leaves all of SPF unmeasured, for as long as it fails. So does a redirect whose end is hidden for the website.
		const seenNow = current.findings.filter((row) => sameFinding(row, finding));
		if (!before && (finding.category === 'spf' || finding.category === 'ssl') && seenNow.some(isSerious)) {
			before = { rows: seenNow.slice(1), graded: true };
		}
		const after = learn(before, current, finding);
		if (!after || (!before && !sightings(current).some((row) => sameFinding(row, finding)))) continue;
		out.current.push(...after.rows);
		// A severity first judged now is not a change of the finding reported without one.
		const known = before?.rows ?? [];
		out.baseline.push(...(before?.graded === false && after.graded ? regrade(after.rows, known, known.length) : known));
	}
	return out;
}
