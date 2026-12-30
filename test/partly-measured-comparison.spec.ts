// SPDX-License-Identifier: BUSL-1.1

/** A finding that the current scan could not read is not resolved: not in drift, not in the weekly alert. */

import { describe, expect, it } from 'vitest';
import { createFinding, type CheckCategory, type CheckResult, type Finding, type ScanScore } from '@blackveil/dns-checks/scoring';
import { comparableFindings, needsOlderScan } from '../src/tenants/alerts/unmeasured';
import { toTenantScanSnapshot } from '../src/tenants/scan-snapshot';
import { computeDrift, formatDriftReport } from '../src/tools/analyze-drift';
import type { ScanDomainResult } from '../src/tools/scan-domain';

const unread = { inconclusive: true, errorKind: 'dns_error' };
const weak = (selector: string) => createFinding('dkim', `Weak RSA key: ${selector}`, 'critical', 'x');
const strong = (selector: string) => createFinding('dkim', `Strong RSA key: ${selector}`, 'info', 'x');
const notRead = (...selectors: string[]) =>
	createFinding('dkim', 'Some DKIM selectors could not be looked up', 'info', 'x', { ...unread, selectorsUnmeasured: selectors });
const namesNotChecked = createFinding('subdomain_takeover', '1 of 15 names were not checked', 'info', 'x', {
	...unread,
	reason: 'names_not_checked',
	uncheckedNames: ['app'],
});
const dangling = (name: string) =>
	createFinding('subdomain_takeover', `Dangling CNAME: ${name}.example.com → gone.herokuapp.com`, 'high', 'x');
const dnssecUnread = (category: CheckCategory) => createFinding(category, 'DNSSEC status not determined', 'info', 'x', unread);
const CASES: [CheckCategory, Finding, Finding][] = [
	['dane', createFinding('dane', 'DANE without DNSSEC', 'high', 'x'), dnssecUnread('dane')],
	['dane_https', createFinding('dane_https', 'DANE without DNSSEC', 'high', 'x'), dnssecUnread('dane_https')],
	['dkim', weak('selector2'), notRead('selector2')],
	['subdomain_takeover', dangling('app'), namesNotChecked],
];

const score = (category: CheckCategory, overall: number, categoryScore: number, findings: Finding[]) =>
	({ overall, grade: 'B', categoryScores: { [category]: categoryScore }, findings, summary: '' }) as unknown as ScanScore;

const stored = (category: CheckCategory, findings: Finding[], metadata?: CheckResult['metadata']) => {
	const snapshot = toTenantScanSnapshot({
		score: score(category, 80, 80, findings),
		checks: [{ category, passed: true, score: 80, findings, metadata }],
	} as unknown as ScanDomainResult);
	return {
		unmeasured: new Set(snapshot.unmeasured),
		findings: snapshot.findings.map(({ category: c, title, severity }) => ({ domain: 'example.com', category: c, title, severity })),
	} as unknown as Parameters<typeof comparableFindings>[0];
};

describe.each(CASES)('%s with an unread lookup', (category, issue, note) => {
	it('is not an improvement in drift', () => {
		const report = computeDrift('example.com', score(category, 80, 75, [issue]), score(category, 85, 100, [note]));
		expect(report.improvements).toEqual([]);
		expect(report.categoryDeltas).toEqual({});
		expect(report.classification).toBe('stable');
	});

	it('is an improvement once the lookup answers and the issue is gone', () => {
		const report = computeDrift('example.com', score(category, 80, 75, [issue]), score(category, 85, 100, []));
		expect(report.improvements.map((f) => f.title)).toEqual([issue.title]);
		expect(report.classification).toBe('improving');
	});

	it('changes nothing in the weekly comparison', () => {
		const { current, baseline } = comparableFindings(stored(category, [note]), [stored(category, [issue])]);
		const rows = (list: typeof current) => list.map((row) => `${row.title} ${row.severity}`).sort();
		expect(rows(current)).toEqual(rows(baseline));
	});
});

type Row = Parameters<typeof comparableFindings>[0]['findings'][number];
const rowsOf = (list: readonly Row[]) => list.map((row) => `${row.severity} ${row.title}`).sort();
/** What the weekly alert would call gained and lost, for DKIM findings given newest first. */
const weekly = (now: Finding[], ...before: Finding[][]) => {
	const { current, baseline } = comparableFindings(
		stored('dkim', now),
		before.map((findings) => stored('dkim', findings)),
	);
	const [after, earlier] = [rowsOf(current), rowsOf(baseline)];
	return { gained: after.filter((row) => !earlier.includes(row)), lost: earlier.filter((row) => !after.includes(row)) };
};
const drift = (before: Finding[], after: Finding[], from = 60, to = 80) =>
	computeDrift('example.com', score('dkim', from, from, before), score('dkim', to, to, after));
const NOTHING = { gained: [], lost: [] };

describe('one unread DKIM selector beside others that were read', () => {
	it('sends no note about the unread selector as a change', () => {
		expect(weekly([strong('selector1'), notRead('k1')], [strong('selector1')])).toEqual(NOTHING);
		expect(weekly([strong('selector1')], [strong('selector1'), notRead('k1')])).toEqual(NOTHING);
	});

	it('still reports a fix on a selector that was read, however long another one fails', () => {
		const before = [weak('selector1'), notRead('selector2')];
		const after = [strong('selector1'), notRead('selector2')];
		expect(weekly(after, before, before).lost).toEqual(['critical Weak RSA key: selector1']);
		const report = drift(before, after);
		expect(report.improvements.map((f) => f.title)).toEqual(['Weak RSA key: selector1']);
		expect(report.classification).toBe('improving');
	});

	it('reports a fault on a selector that no earlier scan could read', () => {
		const partial = [strong('selector1'), notRead('selector2')];
		expect(weekly([strong('selector1'), weak('selector2')], partial, partial).gained).toEqual(['critical Weak RSA key: selector2']);
	});

	it('reports a new fault of another kind, and one on a selector that was read', () => {
		const before = [strong('selector1'), strong('selector2')];
		expect(weekly([weak('selector1'), notRead('selector2')], before).gained).toEqual(['critical Weak RSA key: selector1']);
		expect(drift(before, [weak('selector1'), notRead('selector2')], 90, 60).classification).toBe('regressing');
	});
});

describe('a real change beside an unread selector or name', () => {
	const malformed = (selector: string) => createFinding('dkim', `Malformed DKIM key: ${selector}`, 'high', 'x');
	const small = (selector: string) => createFinding('dkim', `Weak RSA key: ${selector}`, 'high', 'x');

	it('reports a new fault that reads like the one on the unread selector', () => {
		for (const fault of [malformed, weak]) {
			const before = [fault('selector2'), strong('selector1')];
			const after = [fault('selector1'), notRead('selector2')];
			expect(weekly(after, before)).toEqual({
				gained: rowsOf([fault('selector1')] as unknown as Row[]),
				lost: ['info Strong RSA key: selector1'],
			});
			const report = drift(before, after, 60, 60);
			expect(report.regressions.map((f) => f.title)).toEqual([fault('selector1').title]);
			expect(report.improvements).toEqual([]);
		}
	});

	it('reports one selector fixed and another newly weak', () => {
		const before = [small('selector1'), notRead('selector2')];
		const after = [strong('selector1'), small('selector2')];
		expect(weekly(after, before)).toEqual({
			gained: ['high Weak RSA key: selector2', 'info Strong RSA key: selector1'],
			lost: ['high Weak RSA key: selector1'],
		});
	});

	it('reports nothing when the whole check fails in the week after a selector was not read', () => {
		const { current, baseline } = comparableFindings({ findings: [], unmeasured: new Set(['dkim']) }, [
			stored('dkim', [strong('selector1'), notRead('selector2')]),
			stored('dkim', [strong('selector1'), weak('selector2')]),
		]);
		expect(rowsOf(current)).toEqual(rowsOf(baseline));
	});

	it('matches an unread name exactly, whether the sweep gives it in full or relative to the domain', () => {
		const skipped = (name: string) =>
			createFinding('subdomain_takeover', '1 of 15 names were not checked', 'info', 'x', {
				...unread,
				reason: 'names_not_checked',
				uncheckedNames: [name],
			});
		const fixed = (host: string, unreadName: string) =>
			computeDrift(
				'example.com',
				score('subdomain_takeover', 80, 75, [dangling(host)]),
				score('subdomain_takeover', 85, 100, [skipped(unreadName)]),
			).improvements.length;
		expect(fixed('shop', 'shop.example.com')).toBe(0);
		expect(fixed('api.eu', 'api')).toBe(1);
		expect(fixed('api.eu', 'eu')).toBe(1);
	});
});

describe('a check that was read only in part, week after week', () => {
	const indexDown = createFinding('subdomain_takeover', 'No dangling CNAME records found', 'info', 'x', { ctIndexFallback: 'failed' });
	const mailUnread = createFinding('dane', 'Some mail servers could not be checked for DANE', 'info', 'x', unread);
	const signedUnknown = dnssecUnread('dane');
	const weeklyDane = (now: Finding[], ...before: Finding[][]) => {
		const { current, baseline } = comparableFindings(
			stored('dane', now),
			before.map((findings) => stored('dane', findings)),
		);
		return { now: rowsOf(current), before: rowsOf(baseline) };
	};

	it('reports a fix on a built-in name while the certificate index does not answer', () => {
		const run = (host: string) =>
			computeDrift(
				'example.com',
				score('subdomain_takeover', 80, 75, [dangling(host), indexDown]),
				score('subdomain_takeover', 85, 100, [indexDown]),
			);
		expect(run('app').improvements.map((f) => f.title)).toEqual([dangling('app').title]);
		expect(run('app').categoryDeltas).toHaveProperty('subdomain_takeover');
		expect(run('shop').improvements).toEqual([]);
	});

	it('reports a DANE fix while another mail server cannot be read', () => {
		const fault = createFinding('dane', 'DANE without DNSSEC', 'high', 'x');
		const [before, after] = [[fault, mailUnread], [mailUnread]];
		const report = computeDrift('example.com', score('dane', 80, 70, before), score('dane', 85, 95, after));
		expect(report.improvements.map((f) => f.title)).toEqual([fault.title]);
		expect(weeklyDane(after, before)).toEqual({ now: [], before: ['high DANE without DNSSEC'] });
	});

	it('reports a pin published while its DNSSEC status is unknown, and no note as a change', () => {
		const none = createFinding('dane', 'No DANE TLSA for MX servers', 'medium', 'x');
		const report = computeDrift('example.com', score('dane', 80, 85, [none]), score('dane', 85, 100, [signedUnknown]));
		expect(report.improvements.map((f) => f.title)).toEqual([none.title]);
		expect(weeklyDane([signedUnknown], [none])).toEqual({ now: [], before: ['medium No DANE TLSA for MX servers'] });
	});

	it('does not call an unsigned pin new or fixed around a week in which its DNSSEC status was unknown', () => {
		const fault = createFinding('dane', 'DANE without DNSSEC', 'high', 'x');
		for (const { now, before } of [
			weeklyDane([signedUnknown], [fault]),
			weeklyDane([fault], [signedUnknown], [fault]),
			weeklyDane([fault], [signedUnknown]),
		]) {
			expect(now).toEqual(before);
		}
	});

	it('reports a DANE fault seen on one mail server while the DNSSEC status of another is unknown', () => {
		const fault = createFinding('dane', 'DANE without DNSSEC', 'high', 'x');
		const partial = [fault, signedUnknown];
		expect(weeklyDane(partial, [])).toEqual({ now: ['high DANE without DNSSEC'], before: [] });
		// Reported once: not again while the other host stays unknown, nor when it answers.
		for (const { now, before } of [weeklyDane(partial, partial, []), weeklyDane([fault], partial, [])]) expect(now).toEqual(before);
	});

	it('looks past two weeks that failed in different ways', () => {
		const fault = createFinding('dane', 'DANE without DNSSEC', 'high', 'x');
		const dnssecDown = { findings: [], unmeasured: new Set(['dnssec']) };
		for (const [first, last, expected] of [
			[[], [fault], { now: ['high DANE without DNSSEC'], before: [] }],
			[[fault], [], { now: [], before: ['high DANE without DNSSEC'] }],
		] as [Finding[], Finding[], { now: string[]; before: string[] }][]) {
			const now = stored('dane', last);
			const recent = [stored('dane', [signedUnknown]), dnssecDown];
			expect(needsOlderScan(now, recent)).toBe(true);
			const all = [...recent, stored('dane', first)];
			expect(needsOlderScan(now, all)).toBe(false);
			const { current, baseline } = comparableFindings(now, all);
			expect({ now: rowsOf(current), before: rowsOf(baseline) }).toEqual(expected);
		}
	});

	it('does not call an old DANE fault new after weeks that failed in different ways', () => {
		const fault = createFinding('dane', 'DANE without DNSSEC', 'high', 'x');
		const seen = stored('dane', [fault, signedUnknown]);
		const dnssecDown = { findings: stored('dane', [fault]).findings, unmeasured: new Set(['dnssec']) };
		const bothDown = { findings: seen.findings, unmeasured: new Set([...seen.unmeasured, 'dnssec']) };
		const read = stored('dane', [fault]);
		for (const [now, recent] of [
			[bothDown, [dnssecDown]],
			[seen, [stored('dane', [signedUnknown]), dnssecDown]],
		] as const) {
			expect(needsOlderScan(now, recent)).toBe(true);
			const { current, baseline } = comparableFindings(now, [...recent, read]);
			expect(rowsOf(current)).toEqual(rowsOf(baseline));
		}
	});

	it('keeps the points of a DKIM fix beside a selector that could not be read', () => {
		const report = drift([weak('selector1'), weak('selector2')], [strong('selector1'), notRead('selector2')]);
		expect(report.improvements.map((f) => f.title)).toEqual(['Weak RSA key: selector1']);
		expect(report.classification).toBe('improving');
	});
});

describe('drift when part of the score change was not measured', () => {
	const scan = (overall: number, categoryScores: Record<string, number>, findings: Finding[]) =>
		({ overall, grade: 'B', categoryScores, findings, summary: '' }) as unknown as ScanScore;

	it('calls a real improvement elsewhere improving', () => {
		const open = createFinding('spf', 'Permissive SPF: +all', 'critical', 'x');
		const report = computeDrift(
			'example.com',
			scan(55, { spf: 0, dkim: 60 }, [open, weak('selector2')]),
			scan(86, { spf: 100, dkim: 100 }, [notRead('selector2')]),
		);
		expect(report.improvements.map((f) => f.title)).toEqual([open.title]);
		expect(report.classification).toBe('improving');
	});

	it('calls a domain stable when only a check that did not run moved the score', () => {
		const withDkim = scan(79, { spf: 100, dkim: 50 }, []);
		const without = scan(83, { spf: 100 }, []);
		expect(computeDrift('example.com', withDkim, without).classification).toBe('stable');
		expect(computeDrift('example.com', without, withDkim).classification).toBe('stable');
	});

	it('goes by the total when a pasted baseline has no category scores', () => {
		const bare = (overall: number) => ({ overall, grade: 'B', findings: [], summary: '' }) as unknown as ScanScore;
		const now = scan(70, { spf: 100, dkim: 60 }, [notRead('selector2')]);
		expect(computeDrift('example.com', bare(90), now).classification).toBe('regressing');
		expect(computeDrift('example.com', bare(50), now).classification).toBe('improving');
	});

	it('accepts a pasted finding without a title', () => {
		const untitled = { category: 'dkim', severity: 'high', detail: 'x' } as unknown as Finding;
		const now = scan(80, { dkim: 80 }, [notRead('selector2')]);
		expect(() => computeDrift('example.com', scan(80, { dkim: 80 }, [untitled]), now)).not.toThrow();
	});

	it('still reports a takeover fix while another name keeps failing', () => {
		const report = computeDrift(
			'example.com',
			scan(80, { subdomain_takeover: 75 }, [dangling('old'), namesNotChecked]),
			scan(85, { subdomain_takeover: 100 }, [namesNotChecked]),
		);
		expect(report.improvements.map((f) => f.title)).toEqual([dangling('old').title]);
		expect(report.classification).toBe('improving');
	});
});

describe('SPF with an unread include', () => {
	const open = createFinding('spf', 'Permissive SPF: every IPv4 address', 'critical', 'x');
	const softFail = createFinding('spf', 'SPF soft fail (~all)', 'low', 'x');
	const configured = createFinding('spf', 'SPF record configured', 'info', 'x');
	const spfCheck = (findings: Finding[], unreadableTargets?: string[]) =>
		({ category: 'spf', passed: true, score: 95, findings, metadata: { spfAll: '~all', unreadableTargets } }) as CheckResult;
	const storedSpf = (findings: Finding[], unreadableTargets?: string[]) =>
		stored('spf', findings, spfCheck(findings, unreadableTargets).metadata);
	const compare = (before: Finding[], after: Finding[], unreadableTargets?: string[]) =>
		computeDrift('example.com', score('spf', 70, 0, before), score('spf', 85, 95, after), undefined, [spfCheck(after, unreadableTargets)]);

	it('does not call the fault behind it resolved in drift, and says what was not read', () => {
		const report = compare([open, softFail], [softFail], ['b.example']);
		expect(report.improvements).toEqual([]);
		expect(report.categoryDeltas).toEqual({});
		expect(report.classification).toBe('stable');
		expect(report.unreadSpfTargets).toEqual(['b.example']);
		for (const format of ['full', 'compact'] as const) {
			expect(formatDriftReport(report, format)).toMatch(/SPF was only partly checked.*b\.example/);
		}
	});

	it('still calls the fault resolved once every include was read', () => {
		const report = compare([open, softFail], [softFail]);
		expect(report.improvements.map((f) => f.title)).toEqual([open.title]);
		expect(report.classification).toBe('improving');
		expect(report).not.toHaveProperty('unreadSpfTargets');
		expect(formatDriftReport(report)).not.toContain('partly checked');
	});

	it('still reports a fix in the domain\'s own record', () => {
		const report = compare([createFinding('spf', "No 'all' mechanism", 'medium', 'x'), open], [softFail], ['b.example']);
		expect(report.improvements.map((f) => f.title)).toEqual(["No 'all' mechanism"]);
	});

	it('changes nothing in the weekly comparison until the include is read again', () => {
		const rows = (now: Parameters<typeof comparableFindings>[0], ...before: Parameters<typeof comparableFindings>[0][]) => {
			const { current, baseline } = comparableFindings(now, before);
			return { now: rowsOf(current), before: rowsOf(baseline) };
		};
		const partial = storedSpf([configured], ['b.example']);
		expect([...partial.unmeasured]).toContain(`spf:${open.title}`);
		const held = rows(partial, storedSpf([open]));
		expect(held.now).toEqual(held.before);
		expect(rows(storedSpf([configured]), partial, storedSpf([open]))).toEqual({
			now: ['info SPF record configured'],
			before: [`critical ${open.title}`],
		});
	});
});
