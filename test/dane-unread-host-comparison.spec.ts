// SPDX-License-Identifier: BUSL-1.1

/** An unsigned TLSA record at one of two mail hosts, found by the real check, around a scan in which that host's lookup fails. */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { IN_MEMORY_CACHE } from '../src/lib/cache';
import { handleToolsCall } from '../src/handlers/tools';
import { buildStructuredScanResult, scanDomain } from '../src/tools/scan-domain';
import { compareBaseline } from '../src/tools/compare-baseline';
import { validateFix } from '../src/tools/validate-fix';
import { comparableFindings, needsOlderScan, type StoredScan } from '../src/tenants/alerts/unmeasured';
import { toTenantScanSnapshot } from '../src/tenants/scan-snapshot';
import type { DriftReport } from '../src/tools/analyze-drift';
import { createDohResponse, httpResponse, setupFetchMock } from './helpers/dns-mock';

const { restore } = setupFetchMock();
const TYPES: Record<string, number> = { A: 1, NS: 2, MX: 15, TXT: 16, TLSA: 52 };
const UNSIGNED = 'DANE without DNSSEC';
const NO_PIN = 'No DANE TLSA for MX servers';
const NOTE = 'Some mail servers could not be checked for DANE';

beforeEach(() => {
	IN_MEMORY_CACHE.clear();
	vi.spyOn(AbortSignal, 'timeout').mockImplementation(() => new AbortController().signal);
});
afterEach(() => {
	vi.restoreAllMocks();
	restore();
});

/** What the TLSA question for each mail host gets: a pin, no record, or no answer. */
type Pin = 'pin' | 'none' | 'timeout';
interface Mail {
	mx1?: Pin;
	mx2: Pin;
	signed?: boolean;
}
const FAULT: Mail = { mx2: 'pin' };
const UNREAD: Mail = { mx2: 'timeout' };
const GONE: Mail = { mx2: 'none' };
const SIGNED: Mail = { mx2: 'pin', signed: true };

function mockMail({ mx1 = 'none', mx2, signed = false }: Mail) {
	const pins: Record<string, Pin> = { '_25._tcp.mx1.example.net': mx1, '_25._tcp.mx2.example.net': mx2 };
	const zone: Record<string, string[]> = {
		'example.com TXT': ['"v=spf1 ip4:192.0.2.0/24 -all"'],
		'example.com NS': ['ns1.example.com.', 'ns2.example.com.'],
		'example.com MX': ['10 mx1.example.net.', '20 mx2.example.net.'],
		'example.com A': ['192.0.2.1'],
		'mx1.example.net A': ['192.0.2.11'],
		'mx2.example.net A': ['192.0.2.12'],
	};
	globalThis.fetch = vi.fn().mockImplementation(async (input: string | URL | Request) => {
		const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
		const name = url.searchParams.get('name')?.replace(/\.$/, '');
		if (!name) return url.pathname === '/robots.txt' ? httpResponse('', 404) : httpResponse('OK');
		const asked = url.searchParams.get('type') ?? 'A';
		const label = Object.keys(TYPES).find((key) => key === asked || String(TYPES[key]) === asked) ?? asked;
		const type = TYPES[label] ?? Number(asked);
		const pin = label === 'TLSA' ? pins[name] : undefined;
		if (pin === 'timeout') throw new DOMException('too slow', 'TimeoutError');
		const answers = pin === 'pin' ? [`3 1 1 ${'ab'.repeat(32)}`] : (zone[`${name} ${label}`] ?? []);
		return createDohResponse(
			[{ name, type }],
			answers.map((data) => ({ name, type, TTL: 300, data })),
			{ ad: signed && name.endsWith('example.net') },
		);
	});
}

const scan = (mail: Mail) => {
	mockMail(mail);
	return scanDomain('example.com', undefined, { forceRefresh: true });
};
const daneTitles = async (mail: Mail) =>
	(await scan(mail)).checks.find(({ category }) => category === 'dane')?.findings.map(({ title }) => title);

const drift = async (before: Mail, after: Mail) => {
	const baseline = JSON.stringify(buildStructuredScanResult(await scan(before)));
	mockMail(after);
	const result = await handleToolsCall({ name: 'analyze_drift', arguments: { domain: 'example.com', baseline, force_refresh: true } });
	const report = result.structuredContent as unknown as DriftReport;
	return { report, fixed: report.improvements.filter(({ category }) => category === 'dane').map(({ title }) => title) };
};
/** The verdict on the DANE check alone: the scans here leave other checks unmeasured. */
const policy = async (mail: Mail) => {
	const result = await scan(mail);
	const checks = result.checks.filter(({ category }) => category === 'dane');
	return compareBaseline(
		{ ...result, checks, score: { ...result.score, findings: result.score.findings.filter(({ category }) => category === 'dane') } },
		{ max_high_findings: 0 },
	);
};
const validate = (mail: Mail) => {
	mockMail(mail);
	return validateFix('example.com', 'dane');
};
const stored = async (mail: Mail): Promise<StoredScan> => {
	const snapshot = toTenantScanSnapshot(await scan(mail));
	return {
		unmeasured: new Set(snapshot.unmeasured),
		findings: snapshot.findings.map(({ category, title, severity }) => ({ domain: 'example.com', category, title, severity })),
	};
};
/** The high DANE rows that the weekly alert would call gained and lost. Earlier scans are given newest first. */
const weekly = async (now: Mail, ...before: Mail[]) => {
	const current = await stored(now);
	const earlier: StoredScan[] = [];
	for (const mail of before) earlier.push(await stored(mail));
	const compared = comparableFindings(current, earlier);
	const rows = (list: typeof compared.current) =>
		list.filter((row) => row.category === 'dane' && row.severity === 'high').map(({ title }) => title);
	const [after, known] = [rows(compared.current), rows(compared.baseline)];
	return { gained: after.filter((row) => !known.includes(row)), lost: known.filter((row) => !after.includes(row)) };
};
const NOTHING = { gained: [], lost: [] };

describe('an unsigned TLSA record at a mail host whose lookup then fails', () => {
	it('is found by the first scan, and the second one says that it did not read every host', async () => {
		expect(await daneTitles(FAULT)).toContain(UNSIGNED);
		const titles = await daneTitles(UNREAD);
		expect(titles).toContain(NOTE);
		expect(titles).not.toContain(UNSIGNED);
	});

	it('does not turn a failed policy baseline into a passed one', async () => {
		expect((await policy(FAULT)).passed).toBe(false);
		expect(await policy(UNREAD)).toMatchObject({ passed: null, inconclusiveRules: ['max_high_findings'] });
	});

	it('is not fixed for validate_fix', async () => {
		// The other host still publishes a pin, so nothing else keeps the verdict from `fixed`.
		expect((await validate({ mx1: 'pin', mx2: 'timeout', signed: true })).verdict).not.toBe('fixed');
		const result = await validate(UNREAD);
		expect(result.verdict).toBe('partial');
		expect(result.hint).toContain('Some checks could not complete. Retry to verify them.');
	});

	it('is not fixed in drift, and its points do not count', async () => {
		const { report, fixed } = await drift(FAULT, UNREAD);
		expect(fixed).toEqual([]);
		expect(report.categoryDeltas.dane?.delta ?? 0).toBeLessThanOrEqual(0);
		expect(report.classification).not.toBe('improving');
	});

	it('is neither lost nor new in the weekly comparison, however long the host fails', async () => {
		const [fault, unread] = [await stored(FAULT), await stored(UNREAD)];
		expect(await weekly(UNREAD, FAULT)).toEqual(NOTHING);
		expect(await weekly(FAULT, UNREAD, FAULT)).toEqual(NOTHING);
		expect(await weekly(UNREAD, UNREAD, FAULT)).toEqual(NOTHING);
		expect(needsOlderScan(fault, [unread])).toBe(true);
		expect(needsOlderScan(fault, [unread, fault])).toBe(false);
	});
});

describe('a DANE change that was read', () => {
	it.each([
		['the record is gone', GONE],
		['the zone is signed', SIGNED],
	] as const)('is fixed everywhere when %s', async (_what, after) => {
		expect((await policy(after)).passed).toBe(true);
		expect((await drift(FAULT, after)).fixed).toContain(UNSIGNED);
		expect((await weekly(after, FAULT)).lost).toEqual([UNSIGNED]);
		// Also when a week in between did not read the host.
		expect((await weekly(after, UNREAD, FAULT)).lost).toEqual([UNSIGNED]);
	});

	it('is fixed for validate_fix once every host is read', async () => {
		expect((await validate(FAULT)).verdict).toBe('not_fixed');
		const { verdict, hint } = await validate({ mx1: 'pin', mx2: 'pin', signed: true });
		expect(verdict).not.toBe('not_fixed');
		expect(hint ?? '').not.toContain('Some checks could not complete');
	});

	it('is new when it first shows after weeks in which the host failed', async () => {
		expect((await weekly(FAULT, UNREAD, GONE)).gained).toEqual([UNSIGNED]);
		expect((await weekly(FAULT, UNREAD, UNREAD)).gained).toEqual([UNSIGNED]);
		expect((await drift(UNREAD, FAULT)).report.regressions.map(({ title }) => title)).toContain(UNSIGNED);
	});

	it('is a fix of a missing record when one host publishes a signed one, whatever the other says', async () => {
		expect((await drift(GONE, { mx1: 'pin', mx2: 'timeout', signed: true })).fixed).toEqual([NO_PIN]);
	});
});
