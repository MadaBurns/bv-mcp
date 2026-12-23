// SPDX-License-Identifier: BUSL-1.1

/** A finding that the current scan could not read is not resolved: not in drift, not in the weekly alert. */

import { describe, expect, it } from 'vitest';
import { createFinding, type CheckCategory, type Finding, type ScanScore } from '@blackveil/dns-checks/scoring';
import { comparableFindings } from '../src/tenants/alerts/unmeasured';
import { toTenantScanSnapshot } from '../src/tenants/scan-snapshot';
import { computeDrift } from '../src/tools/analyze-drift';
import type { ScanDomainResult } from '../src/tools/scan-domain';

const unread = { inconclusive: true, errorKind: 'dns_error' };
const CASES: [CheckCategory, Finding, Finding][] = [
	['dane', createFinding('dane', 'DANE without DNSSEC', 'high', 'x'), createFinding('dane', 'DNSSEC status not determined', 'info', 'x', unread)],
	['dane_https', createFinding('dane_https', 'DANE without DNSSEC', 'high', 'x'), createFinding('dane_https', 'DNSSEC status not determined', 'info', 'x', unread)],
	['dkim', createFinding('dkim', 'Weak DKIM key: old', 'high', 'x'), createFinding('dkim', 'Some DKIM selectors could not be looked up', 'info', 'x', unread)],
	[
		'subdomain_takeover',
		createFinding('subdomain_takeover', 'Dangling CNAME: a.example.com', 'high', 'x'),
		createFinding('subdomain_takeover', 'Some names were not checked', 'info', 'x', { ...unread, reason: 'names_not_checked' }),
	],
];

const score = (category: CheckCategory, overall: number, categoryScore: number, findings: Finding[]) =>
	({ overall, grade: 'B', categoryScores: { [category]: categoryScore }, findings, summary: '' }) as unknown as ScanScore;

const stored = (category: CheckCategory, findings: Finding[]) => {
	const snapshot = toTenantScanSnapshot({
		score: score(category, 80, 80, findings),
		checks: [{ category, passed: true, score: 80, findings }],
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

it('does not send a note about an unread selector as a new finding', () => {
	const healthy = createFinding('dkim', 'DKIM configured', 'info', 'x');
	const { current, baseline } = comparableFindings(stored('dkim', [healthy, CASES[2][2]]), [stored('dkim', [healthy])]);
	expect(current).toEqual(baseline);
});
