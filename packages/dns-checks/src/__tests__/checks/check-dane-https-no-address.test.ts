// SPDX-License-Identifier: BUSL-1.1

import { describe, it, expect, vi } from 'vitest';
import { checkDANEHTTPS } from '../../checks/check-dane-https';
import type { DNSQueryFunction, RawDNSQueryFunction, RawDNSResponse } from '../../types';

const A = 1;
const CNAME = 5;
const AAAA = 28;
const NOT_APPLICABLE_TITLE = 'DANE for HTTPS not applicable (no web address)';

/** A queryDNS that records every lookup and answers no TLSA. */
function recordingQueryDNS(): { queryDNS: DNSQueryFunction; calls: Array<{ name: string; type: string }> } {
	const calls: Array<{ name: string; type: string }> = [];
	const queryDNS: DNSQueryFunction = vi.fn(async (name: string, type: string) => {
		calls.push({ name, type });
		return [];
	});
	return { queryDNS, calls };
}

type RawAnswer = RawDNSResponse | Error;

/** A rawQueryDNS answering A and AAAA from the table; an Error entry is thrown. */
function rawResolver(byType: { A: RawAnswer; AAAA?: RawAnswer }): { rawQueryDNS: RawDNSQueryFunction; types: string[] } {
	const types: string[] = [];
	const rawQueryDNS: RawDNSQueryFunction = vi.fn(async (_name: string, type: string) => {
		types.push(type);
		const answer = type === 'A' ? byType.A : type === 'AAAA' ? byType.AAAA : undefined;
		if (answer === undefined) throw new Error(`unexpected raw ${type} lookup`);
		if (answer instanceof Error) throw answer;
		return answer;
	});
	return { rawQueryDNS, types };
}

function tlsaLookups(calls: Array<{ name: string; type: string }>): string[] {
	return calls.filter((c) => c.type === 'TLSA').map((c) => c.name);
}

describe('checkDANEHTTPS — domain with no web address', () => {
	it.each([
		{ label: 'NOERROR with no A and no AAAA', a: { AD: false, Status: 0, Answer: [] }, aaaa: { AD: false, Status: 0, Answer: [] } },
		{ label: 'NXDOMAIN for A and AAAA', a: { AD: false, Status: 3 }, aaaa: { AD: false, Status: 3 } },
		{
			label: 'a CNAME that ends in no address',
			a: { AD: false, Status: 0, Answer: [{ type: CNAME, data: 'parked.example.net.' }] },
			aaaa: { AD: false, Status: 0, Answer: [{ type: CNAME, data: 'parked.example.net.' }] },
		},
	])('does not send the TLSA lookup and reports not applicable ($label)', async ({ a, aaaa }) => {
		const { queryDNS, calls } = recordingQueryDNS();
		const { rawQueryDNS, types } = rawResolver({ A: a, AAAA: aaaa });

		const result = await checkDANEHTTPS('example.com', queryDNS, { rawQueryDNS });

		expect(tlsaLookups(calls)).toEqual([]);
		expect(types).toEqual(['A', 'AAAA']);
		expect(result.category).toBe('dane_https');
		expect(result.findings).toHaveLength(1);
		expect(result.findings[0]).toMatchObject({ category: 'dane_https', title: NOT_APPLICABLE_TITLE, severity: 'info' });
		expect(result.findings[0].detail).toContain('was not made');
		expect(result.findings.some((f) => f.title === 'No DANE TLSA for HTTPS')).toBe(false);
		// Completed and scored, not an abstention.
		expect(result.score).toBe(100);
		expect(result.passed).toBe(true);
		expect(result.checkStatus).toBeUndefined();
		expect(result.partial).toBeUndefined();
		// The TLSA RRset was never observed, so its presence is not determined.
		expect(result.recordPresent).toBeUndefined();
		for (const finding of result.findings) expect(finding.metadata?.missingControl).not.toBe(true);
	});
});

describe('checkDANEHTTPS — the TLSA lookup is still sent', () => {
	async function runExpectingTlsa(rawQueryDNS: RawDNSQueryFunction | undefined) {
		const { queryDNS, calls } = recordingQueryDNS();
		const result = await checkDANEHTTPS('example.com', queryDNS, rawQueryDNS ? { rawQueryDNS } : undefined);
		expect(tlsaLookups(calls)).toEqual(['_443._tcp.example.com']);
		expect(result.findings.map((f) => f.title)).toEqual(['No DANE TLSA for HTTPS']);
		expect(result.score).toBe(95);
		expect(result.recordPresent).toBe(false);
		return result;
	}

	it('when the domain has an A record (AAAA is not asked)', async () => {
		const { rawQueryDNS, types } = rawResolver({ A: { AD: false, Status: 0, Answer: [{ type: A, data: '192.0.2.1' }] } });
		await runExpectingTlsa(rawQueryDNS);
		expect(types).toEqual(['A']);
	});

	it('when the domain has only an AAAA record', async () => {
		const { rawQueryDNS } = rawResolver({
			A: { AD: false, Status: 0, Answer: [] },
			AAAA: { AD: false, Status: 0, Answer: [{ type: AAAA, data: '2001:db8::1' }] },
		});
		await runExpectingTlsa(rawQueryDNS);
	});

	it.each([
		{ label: 'SERVFAIL', status: 2 },
		{ label: 'REFUSED', status: 5 },
	])('when the A lookup answers $label (not a measured absence)', async ({ status }) => {
		const { rawQueryDNS, types } = rawResolver({ A: { AD: false, Status: status } });
		await runExpectingTlsa(rawQueryDNS);
		// An unanswered lookup is asked once more.
		expect(types).toEqual(['A', 'A']);
	});

	it('when the A answer carries no response code (an adapter without an rcode channel)', async () => {
		const { rawQueryDNS, types } = rawResolver({ A: { AD: false } });
		await runExpectingTlsa(rawQueryDNS);
		expect(types).toEqual(['A']);
	});

	it.each([
		{ label: 'answers SERVFAIL', aaaa: { AD: false, Status: 2 } as RawAnswer },
		{ label: 'answers REFUSED', aaaa: { AD: false, Status: 5 } as RawAnswer },
		{ label: 'throws', aaaa: new Error('DNS query timeout') as RawAnswer },
		{ label: 'carries no response code', aaaa: { AD: false } as RawAnswer },
	])('when A is empty but the AAAA lookup $label', async ({ aaaa }) => {
		const { rawQueryDNS } = rawResolver({ A: { AD: false, Status: 0, Answer: [] }, AAAA: aaaa });
		await runExpectingTlsa(rawQueryDNS);
	});

	it('when the A lookup throws (no answer is not "no address")', async () => {
		const { rawQueryDNS, types } = rawResolver({ A: new Error('DNS query timeout') });
		await runExpectingTlsa(rawQueryDNS);
		expect(types).toEqual(['A']);
	});

	it('when no rawQueryDNS is supplied', async () => {
		await runExpectingTlsa(undefined);
	});
});
