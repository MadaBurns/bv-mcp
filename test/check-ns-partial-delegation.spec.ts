// SPDX-License-Identifier: BUSL-1.1

/** A cut probe keeps the defects it proved, never gives a clean verdict, and never blames a server it did not hear. */

import { afterEach, describe, expect, it, vi } from 'vitest';
import type { DelegationConsistencyEvidence } from '../src/lib/authoritative-dns-infra/delegation-types';
import { delegationProbeWorker, mockCoreNsDns, NS1, NS2, type ChildState } from './helpers/delegation-probe';
import { setupFetchMock } from './helpers/dns-mock';

const HEALTHY = 'Nameservers properly configured';
const CONSISTENT = 'Parent/child delegation and glue are consistent';
const LAME = 'Delegated nameserver is not authoritative';

const { restore } = setupFetchMock();
afterEach(() => {
	vi.useRealTimers();
	restore();
});

async function checkWith(infraProbe: { fetch: typeof fetch }) {
	mockCoreNsDns();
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
		{ infraProbe },
	);
}

const checkEvidence = (evidence: unknown) =>
	checkWith({ fetch: vi.fn(async () => new Response(JSON.stringify(evidence))) as unknown as typeof fetch });

describe('checkNs with partial delegation evidence', () => {
	it.each([1_000, 1_150])('keeps the score of a lame server when each of the four stages takes %i ms', async (stageMs) => {
		vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
		let settled = false;
		const pending = checkWith(delegationProbeWorker({ [NS1]: 'lame', [NS2]: 'healthy' }, { stageMs })).finally(() => {
			settled = true;
		});
		while (!settled) await vi.advanceTimersByTimeAsync(50);
		const result = await pending;

		// Only the slower run passes the probe's own limit. Both proved the same defect.
		expect(result.metadata?.delegationEvidenceMode).toBe(stageMs === 1_000 ? 'direct_dns_tcp' : 'partial');
		expect(result.score).toBe(75);
		expect(result.metadata?.delegationFailedChecks).toEqual(['authoritative_aa']);
		expect(result.findings.find((finding) => finding.title === LAME)).toMatchObject({ severity: 'high' });
		expect(result.findings.some((finding) => finding.title === HEALTHY)).toBe(false);
	});

	it('scores a lame server that answered beside one that hung, and does not blame the hung one', async () => {
		const result = await checkWith(delegationProbeWorker({ [NS1]: 'lame', [NS2]: 'hung' }, { deadlineMs: 50 }));
		expect(result.score).toBe(75);
		expect(result.metadata).toMatchObject({
			delegationEvidenceMode: 'partial',
			delegationAnswered: [NS1],
			delegationUnanswered: [NS2],
		});
		const lame = result.findings.find((finding) => finding.title === LAME);
		expect(lame?.metadata?.nonAuthoritativeNameservers).toEqual([NS1]);
		expect(lame?.detail).not.toContain(NS2);
		expect(result.findings.some((finding) => finding.title === HEALTHY)).toBe(false);
	});

	it.each<Record<string, ChildState>>([
		{ [NS1]: 'healthy', [NS2]: 'hung' },
		{ [NS1]: 'hung', [NS2]: 'hung' },
	])('gives a healthy domain neither a defect nor a clean verdict when a server is not heard: %j', async (children) => {
		const result = await checkWith(delegationProbeWorker(children, { deadlineMs: 50 }));
		expect(result.score).toBe(100);
		expect(result.metadata?.delegationEvidenceMode).toBe('partial');
		expect(result.metadata?.delegationUnanswered).toEqual(Object.keys(children).filter((server) => children[server] === 'hung'));
		expect(result.findings.filter((finding) => finding.severity !== 'info')).toEqual([]);
		expect(result.findings.some((finding) => finding.title === CONSISTENT)).toBe(false);
		expect(result.findings.find((finding) => finding.title === HEALTHY)?.detail).toContain('cut short');
		expect(result.partial).toBe(true);
	});

	// One server answered with a name server set that differs from the parent's; the other was cut.
	const mismatchEvidence: DelegationConsistencyEvidence = {
		hostname: 'example.com',
		parentZone: 'com',
		checkedAt: '2026-08-07T00:00:00.000Z',
		parentNameservers: ['a.gtld-servers.net'],
		parentDelegationNs: [NS1, NS2],
		parentObservations: [{ nameserver: 'a.gtld-servers.net', delegationNs: [NS1, NS2], rcode: 0 }],
		childObservations: [
			{ nameserver: NS1, aaFlag: true, publishedNs: [NS1], rcode: 0 },
			{ nameserver: NS2, error: 'child_query_failed' },
		],
		glue: [{ nameserver: NS1, parentIpv4: ['192.0.2.53'], parentIpv6: [] }],
		partial: true,
	};

	it('scores a name server set that a server which answered proved to differ', async () => {
		const result = await checkEvidence(mismatchEvidence);
		expect(result.score).toBe(75);
		expect(result.metadata).toMatchObject({ delegationEvidenceMode: 'partial', delegationFailedChecks: ['parent_child_ns_match'] });
		expect(result.findings.find((finding) => finding.title === 'Parent and child NS sets do not match')).toMatchObject({
			severity: 'high',
		});
		// Said once, and the unfinished answer is not one to cache.
		expect(result.findings.filter((finding) => finding.detail.includes('cut short'))).toHaveLength(1);
		expect(result.partial).toBe(true);
	});

	it('leaves a check that finished cacheable and without the note', async () => {
		const result = await checkWith(delegationProbeWorker({ [NS1]: 'healthy', [NS2]: 'healthy' }));
		expect(result.metadata?.delegationEvidenceMode).toBe('direct_dns_tcp');
		expect(result.partial).toBeUndefined();
		expect(result.findings.some((finding) => finding.detail.includes('cut short'))).toBe(false);
	});

	it('rejects a partial marker that is not a boolean', async () => {
		const result = await checkEvidence({ ...mismatchEvidence, partial: 'yes' });
		expect(result.metadata?.delegationEvidenceMode).toBe('probe_unavailable');
	});
});
