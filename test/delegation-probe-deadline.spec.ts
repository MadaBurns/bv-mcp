// SPDX-License-Identifier: BUSL-1.1

import { describe, expect, it } from 'vitest';
import { probeDelegationConsistency, PROBE_DEADLINE_MS } from '../src/lib/authoritative-dns-infra/delegation-probe';
import { INFRA_PROBE_TIMEOUT_MS } from '../src/lib/authoritative-dns-infra/probe-client';
import type { DirectDnsResponse } from '../src/lib/authoritative-dns-infra/dns-tcp';
import { RecordType } from '../src/lib/dns-types';

const never = <T>() => new Promise<T>(() => {});

function response(overrides: Partial<DirectDnsResponse>): DirectDnsResponse {
	return { aa: false, rcode: 0, answers: [], authority: [], additional: [], ...overrides };
}

const referral = response({
	authority: [
		{ name: 'example.com', type: RecordType.NS, data: 'ns1.example.com' },
		{ name: 'example.com', type: RecordType.NS, data: 'ns2.provider.net' },
	],
	additional: [{ name: 'ns1.example.com', type: RecordType.A, data: '192.0.2.53' }],
});
const childAnswer = response({ aa: true, answers: referral.authority });
const parents = async (name: string, type: string) => (name === 'com' && type === 'NS' ? ['a.gtld-servers.net', 'b.gtld-servers.net'] : []);
const answerAll = async (server: string) => (server.endsWith('gtld-servers.net') ? referral : childAnswer);

describe('probeDelegationConsistency overall deadline', () => {
	it("finishes inside its caller's time limit", () => {
		expect(PROBE_DEADLINE_MS).toBeLessThan(INFRA_PROBE_TIMEOUT_MS);
	});

	it('is not marked partial when every server answers', async () => {
		const evidence = await probeDelegationConsistency('example.com', { recursiveQuery: parents, directQuery: answerAll, deadlineMs: 500 });
		expect(evidence.partial).toBeUndefined();
	});

	it('returns partial evidence that keeps the fast server and names the slow one as unanswered', async () => {
		const evidence = await probeDelegationConsistency('example.com', {
			recursiveQuery: parents,
			directQuery: async (server) => (server === 'ns2.provider.net' ? never<DirectDnsResponse>() : answerAll(server)),
			deadlineMs: 50,
		});
		expect(evidence.partial).toBe(true);
		expect(evidence.childObservations).toEqual([
			expect.objectContaining({ nameserver: 'ns1.example.com', aaFlag: true }),
			{ nameserver: 'ns2.provider.net', error: 'child_query_failed' },
		]);
	});

	it('marks the parent nameserver lookup as failed when it is cut', async () => {
		const evidence = await probeDelegationConsistency('example.com', {
			recursiveQuery: () => never<string[]>(),
			directQuery: answerAll,
			deadlineMs: 50,
		});
		expect(evidence.partial).toBe(true);
		expect(evidence.errors).toContain('parent_ns_lookup_failed');
		expect(evidence.parentDelegationNs).toEqual([]);
	});

	it('keeps a cut parent as an unanswered entry and draws no glue conclusion', async () => {
		const evidence = await probeDelegationConsistency('example.com', {
			recursiveQuery: parents,
			directQuery: async (server) => (server === 'b.gtld-servers.net' ? never<DirectDnsResponse>() : answerAll(server)),
			deadlineMs: 50,
		});
		expect(evidence.partial).toBe(true);
		expect(evidence.parentObservations[1]).toEqual({ nameserver: 'b.gtld-servers.net', error: 'parent_query_failed' });
		expect(evidence.glue).toEqual([]);
		// The deadline has passed, so the children were never asked. They must not be missing from the list.
		expect(evidence.childObservations).toEqual([
			{ nameserver: 'ns1.example.com', error: 'child_query_failed' },
			{ nameserver: 'ns2.provider.net', error: 'child_query_failed' },
		]);
	});

	it('leaves current glue addresses unknown when only that lookup is cut', async () => {
		const evidence = await probeDelegationConsistency('example.com', {
			recursiveQuery: async (name, type) => (name === 'ns1.example.com' ? never<string[]>() : parents(name, type)),
			directQuery: answerAll,
			deadlineMs: 50,
		});
		expect(evidence.partial).toBe(true);
		expect(evidence.glue).toEqual([{ nameserver: 'ns1.example.com', parentIpv4: ['192.0.2.53'], parentIpv6: [] }]);
	});
});

describe('brand nameserver verification reading partial evidence', () => {
	const run = async (slow: string[]) => {
		const evidence = await probeDelegationConsistency('example.com', {
			recursiveQuery: parents,
			directQuery: async (server) =>
				slow.includes(server)
					? never<DirectDnsResponse>()
					: server.endsWith('gtld-servers.net')
						? response({
								authority: [
									{ name: 'example.com', type: RecordType.NS, data: 'ns1.brand.com' },
									{ name: 'example.com', type: RecordType.NS, data: 'ns2.brand.com' },
								],
							})
						: response({ aa: true, answers: [{ name: 'example.com', type: RecordType.NS, data: 'ns1.brand.com' }] }),
			deadlineMs: 50,
		});
		const { assessBrandDelegation } = await import('../src/lib/brand-nameserver-verification');
		return assessBrandDelegation('example.com', 'brand.com', evidence).status;
	};

	it('does not read unanswered brand servers as a refusal', async () => {
		expect(await run(['ns1.brand.com', 'ns2.brand.com'])).toBe('unavailable');
	});

	it('still verifies on a brand server that did answer', async () => {
		expect(await run(['ns2.brand.com'])).toBe('verified');
	});
});
