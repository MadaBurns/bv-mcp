// SPDX-License-Identifier: BUSL-1.1

import { afterEach, describe, expect, it, vi } from 'vitest';
import { RecordType } from '../src/lib/dns';
import type { DelegationConsistencyEvidence } from '../src/lib/authoritative-dns-infra/delegation-types';
import { createDohResponse, setupFetchMock } from './helpers/dns-mock';

const { restore } = setupFetchMock();
afterEach(() => restore());

function mockCoreNsDns() {
	globalThis.fetch = vi.fn(async (input: string | URL | Request) => {
		const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
		const name = (url.searchParams.get('name') ?? '').replace(/\.$/, '').toLowerCase();
		const type = url.searchParams.get('type');
		if (type === 'NS') {
			return createDohResponse(
				[{ name: 'example.com', type: RecordType.NS }],
				[
					{ name: 'example.com', type: RecordType.NS, TTL: 300, data: 'ns1.provider-a.com.' },
					{ name: 'example.com', type: RecordType.NS, TTL: 300, data: 'ns2.provider-b.net.' },
				],
			);
		}
		if (type === 'SOA') {
			return createDohResponse(
				[{ name: 'example.com', type: RecordType.SOA }],
				[{ name: 'example.com', type: RecordType.SOA, TTL: 300, data: 'ns1.provider-a.com. hostmaster.example.com. 1 3600 900 604800 300' }],
			);
		}
		if (type === 'A' && !name.startsWith('_bv-probe-')) {
			return createDohResponse([{ name, type: RecordType.A }], [{ name, type: RecordType.A, TTL: 300, data: '192.0.2.53' }]);
		}
		return createDohResponse([{ name, type: type === 'AAAA' ? RecordType.AAAA : RecordType.A }], []);
	});
}

// One server answered with defects the full check would score; the other was cut.
const partialEvidence: DelegationConsistencyEvidence = {
	hostname: 'example.com',
	parentZone: 'com',
	checkedAt: '2026-08-07T00:00:00.000Z',
	parentNameservers: ['a.gtld-servers.net'],
	parentDelegationNs: ['ns1.provider-a.com', 'ns2.provider-b.net'],
	parentObservations: [{ nameserver: 'a.gtld-servers.net', delegationNs: ['ns1.provider-a.com', 'ns2.provider-b.net'], rcode: 0 }],
	childObservations: [
		{ nameserver: 'ns1.provider-a.com', aaFlag: true, publishedNs: ['ns1.provider-a.com'], rcode: 0 },
		{ nameserver: 'ns2.provider-b.net', error: 'child_query_failed' },
	],
	glue: [{ nameserver: 'ns1.example.com', parentIpv4: [], parentIpv6: [] }],
	partial: true,
};

async function check(evidence: unknown) {
	mockCoreNsDns();
	const probeFetch = vi.fn(async () => new Response(JSON.stringify(evidence)));
	const { checkNs } = await import('../src/tools/check-ns');
	return checkNs(
		'example.com',
		undefined,
		{
			scannedLabel: 'example.com',
			registrableDomain: 'example.com',
			isApex: true,
			zoneApex: 'example.com',
			apexNsRecords: [],
			delegationStatus: 'apex',
		},
		{ infraProbe: { fetch: probeFetch as unknown as typeof globalThis.fetch } },
	);
}

describe('checkNs with partial delegation evidence', () => {
	it('keeps the core score, says the check was cut short and names who did not answer', async () => {
		const result = await check(partialEvidence);
		expect(result.score).toBe(100);
		expect(result.metadata).toMatchObject({
			delegationEvidenceMode: 'partial',
			delegationAnswered: ['ns1.provider-a.com'],
			delegationUnanswered: ['ns2.provider-b.net'],
		});
		expect(result.findings.find((finding) => finding.title === 'Nameservers properly configured')?.detail).toContain('cut short');
		expect(result.findings.some((finding) => finding.title === 'Parent/child delegation and glue are consistent')).toBe(false);
		expect(result.findings.some((finding) => finding.severity === 'high')).toBe(false);
	});

	it('rejects a partial marker that is not a boolean', async () => {
		const result = await check({ ...partialEvidence, partial: 'yes' });
		expect(result.metadata?.delegationEvidenceMode).toBe('probe_unavailable');
	});
});
