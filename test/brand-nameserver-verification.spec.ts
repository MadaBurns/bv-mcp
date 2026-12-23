// SPDX-License-Identifier: BUSL-1.1

/**
 * Nameserver evidence is ownership proof only when the parent zone delegates the candidate to the brand's
 * nameservers AND one of them answers authoritatively for it. Anything the probe could not settle is
 * `unavailable`, which counts neither for nor against ownership.
 */

import { describe, expect, it, vi } from 'vitest';
import type { DelegationConsistencyEvidence } from '../src/lib/authoritative-dns-infra/delegation-types';
import {
	assessBrandDelegation,
	claimsBrandNameservers,
	MAX_NAMESERVER_PROBES,
	NAMESERVER_PROBE_BUDGET_MS,
	verifyBrandNameservers,
} from '../src/lib/brand-nameserver-verification';

const BRAND = 'example.com';
const CANDIDATE = 'candidate.example.net';
const NS = ['ns1.example.com', 'ns2.example.com'];

function evidence(overrides: Partial<DelegationConsistencyEvidence> = {}): DelegationConsistencyEvidence {
	return {
		hostname: CANDIDATE,
		parentZone: 'example.net',
		checkedAt: '2026-01-01T00:00:00.000Z',
		parentNameservers: ['a.parent.example'],
		parentDelegationNs: NS,
		parentObservations: [{ nameserver: 'a.parent.example', delegationNs: NS, rcode: 0 }],
		childObservations: NS.map((nameserver) => ({ nameserver, aaFlag: true, publishedNs: NS, rcode: 0 })),
		glue: [],
		...overrides,
	};
}

/** Answers each probe with evidence for the hostname it was asked about. */
function probe(overrides: Partial<DelegationConsistencyEvidence> = {}) {
	return vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
		const { hostname } = JSON.parse(String(init?.body)) as { hostname: string };
		return Response.json(evidence({ hostname, ...overrides }));
	});
}

describe('assessBrandDelegation', () => {
	it('verifies a zone the parent delegates to the brand and a brand nameserver serves', () => {
		expect(assessBrandDelegation(CANDIDATE, BRAND, evidence())).toEqual({ status: 'verified', nameservers: NS });
	});

	it('needs only one of the brand nameservers to answer', () => {
		const childObservations = [
			{ nameserver: NS[0], error: 'child_query_failed' },
			{ nameserver: 'NS2.example.com.', aaFlag: true, publishedNs: NS, rcode: 0 },
		];
		expect(assessBrandDelegation(CANDIDATE, BRAND, evidence({ childObservations }))).toEqual({ status: 'verified', nameservers: [NS[1]] });
	});

	it.each<[string, Partial<DelegationConsistencyEvidence>]>([
		['the parent delegates part of the set elsewhere', { parentDelegationNs: [NS[0], 'ns1.other.example'] }],
		['the parent delegates to another operator, whatever its servers publish', { parentDelegationNs: ['ns1.other.example'] }],
		[
			'every brand nameserver answers without authority',
			{ childObservations: NS.map((nameserver) => ({ nameserver, aaFlag: false, publishedNs: NS, rcode: 0 })) },
		],
		[
			'every brand nameserver refuses the zone',
			{ childObservations: NS.map((nameserver) => ({ nameserver, aaFlag: false, publishedNs: [], rcode: 5 })) },
		],
		[
			'a brand nameserver answers with authority but without the zone',
			{ childObservations: [{ nameserver: NS[0], aaFlag: true, publishedNs: [], rcode: 0 }] },
		],
		[
			'every parent server says the name does not exist',
			{
				parentDelegationNs: [],
				parentObservations: ['a.parent.example', 'b.parent.example'].map((nameserver) => ({ nameserver, delegationNs: [], rcode: 3 })),
				childObservations: [],
			},
		],
	])('does not confirm when %s', (_name, overrides) => {
		expect(assessBrandDelegation(CANDIDATE, BRAND, evidence(overrides))).toEqual({ status: 'not_confirmed' });
	});

	it('ignores an authoritative answer from a server the parent does not delegate to', () => {
		const childObservations = [
			...NS.map((nameserver) => ({ nameserver, aaFlag: false, publishedNs: [], rcode: 5 })),
			{ nameserver: 'ns9.example.com', aaFlag: true, publishedNs: NS, rcode: 0 },
		];
		expect(assessBrandDelegation(CANDIDATE, BRAND, evidence({ childObservations })).status).toBe('not_confirmed');
	});

	it.each<[string, Partial<DelegationConsistencyEvidence>]>([
		['the parent zone gave no delegation', { parentDelegationNs: [] }],
		['no parent server was asked', { parentDelegationNs: [], parentObservations: [] }],
		[
			'one parent server says the name does not exist and the other stayed silent',
			{
				parentDelegationNs: [],
				parentObservations: [
					{ nameserver: 'a.parent.example', delegationNs: [], rcode: 3 },
					{ nameserver: 'b.parent.example', error: 'parent_query_failed' },
				],
			},
		],
		[
			'one parent server says the name does not exist and the other failed',
			{
				parentDelegationNs: [],
				parentObservations: [
					{ nameserver: 'a.parent.example', delegationNs: [], rcode: 3 },
					{ nameserver: 'b.parent.example', delegationNs: [], rcode: 2 },
				],
			},
		],
		['no brand nameserver was asked', { childObservations: [] }],
		[
			'one brand nameserver refused and the other stayed silent',
			{
				childObservations: [
					{ nameserver: NS[0], aaFlag: false, rcode: 5 },
					{ nameserver: NS[1], error: 'child_query_failed' },
				],
			},
		],
		[
			'a brand nameserver fails to answer the question',
			{ childObservations: NS.map((nameserver) => ({ nameserver, aaFlag: false, rcode: 2 })) },
		],
		['the answer is about another name', { hostname: 'other.example.net' }],
	])('is unavailable when %s', (_name, overrides) => {
		expect(assessBrandDelegation(CANDIDATE, BRAND, evidence(overrides))).toEqual({ status: 'unavailable' });
	});

	it('does not read a nameserver a DNS provider runs for its customers as the provider brand', () => {
		const parentDelegationNs = ['ada.ns.cloudflare.com', 'bob.ns.cloudflare.com'];
		const childObservations = parentDelegationNs.map((nameserver) => ({
			nameserver,
			aaFlag: true,
			publishedNs: parentDelegationNs,
			rcode: 0,
		}));
		expect(assessBrandDelegation(CANDIDATE, 'cloudflare.com', evidence({ parentDelegationNs, childObservations })).status).toBe(
			'not_confirmed',
		);
	});
});

describe('claimsBrandNameservers', () => {
	it('selects candidates whose nameserver evidence names the brand, and no others', () => {
		expect(claimsBrandNameservers([{ signal: 'ns', metadata: { matchType: 'in_bailiwick' } }], BRAND)).toBe(true);
		expect(claimsBrandNameservers([{ signal: 'ns', metadata: { matchType: 'set_overlap' } }], BRAND)).toBe(false);
		expect(claimsBrandNameservers([{ signal: 'dkim_key_reuse' }], BRAND)).toBe(false);
		expect(claimsBrandNameservers(undefined, BRAND)).toBe(false);
	});

	it('selects a graph candidate that shares a nameserver only when the nameserver is the brand one', () => {
		const graph = (signalValue: string) => [
			{ signal: 'ns' as const, tier: 1 as const, metadata: { signalTypes: ['ns'], signalType: 'ns', signalValue } },
		];
		expect(claimsBrandNameservers(graph('ns1.example.com'), BRAND)).toBe(true);
		expect(claimsBrandNameservers(graph('ns1.other.example'), BRAND)).toBe(false);
	});
});

describe('verifyBrandNameservers', () => {
	it('asks the existing delegation route about each candidate', async () => {
		const fetchProbe = probe();
		const results = await verifyBrandNameservers(['a.example.net', 'b.example.net'], BRAND, { infraProbe: { fetch: fetchProbe } });
		expect([...results.values()].map((result) => result.status)).toEqual(['verified', 'verified']);
		expect(fetchProbe.mock.calls.map(([url]) => url)).toEqual(Array(2).fill('https://infra-probe.internal/probe/delegation-consistency'));
	});

	it('is unavailable without the binding', async () => {
		expect((await verifyBrandNameservers([CANDIDATE], BRAND)).get(CANDIDATE)).toEqual({ status: 'unavailable' });
	});

	it('repeats an unanswered probe once', async () => {
		const answer = probe();
		const recovering = vi.fn(answer).mockRejectedValueOnce(new Error('connection lost'));
		expect((await verifyBrandNameservers([CANDIDATE], BRAND, { infraProbe: { fetch: recovering } })).get(CANDIDATE)?.status).toBe(
			'verified',
		);
		expect(recovering).toHaveBeenCalledTimes(2);

		const failing = vi.fn(async () => new Response('unavailable', { status: 503 }));
		expect((await verifyBrandNameservers([CANDIDATE], BRAND, { infraProbe: { fetch: failing } })).get(CANDIDATE)?.status).toBe(
			'unavailable',
		);
		expect(failing).toHaveBeenCalledTimes(2);
	});

	it('makes at most 16 probe calls, repeats included, and leaves the rest unavailable', async () => {
		expect(MAX_NAMESERVER_PROBES).toBe(16);
		const names = Array.from({ length: 21 }, (_, index) => `c${String(index).padStart(2, '0')}.example.net`);
		const fetchProbe = probe();
		const results = await verifyBrandNameservers(names, BRAND, { infraProbe: { fetch: fetchProbe } });
		expect(fetchProbe).toHaveBeenCalledTimes(16);
		expect(names.filter((name) => results.get(name)?.status === 'unavailable')).toEqual(names.slice(16));

		// 15 first calls, two of them lost, leave room for one repeat.
		const lossy = vi.fn(probe());
		lossy.mockRejectedValueOnce(new Error('lost'));
		lossy.mockImplementationOnce(probe());
		lossy.mockRejectedValueOnce(new Error('lost'));
		const repeated = await verifyBrandNameservers(names.slice(0, 15), BRAND, { infraProbe: { fetch: lossy } });
		expect(lossy).toHaveBeenCalledTimes(16);
		expect(names.filter((name) => repeated.get(name)?.status === 'unavailable')).toEqual([names[2]]);
	});

	it('asks no more often than the request has calls left', async () => {
		const fetchProbe = probe();
		await verifyBrandNameservers(['a.example.net', 'b.example.net'], BRAND, { infraProbe: { fetch: fetchProbe }, maxProbes: 1 });
		expect(fetchProbe).toHaveBeenCalledTimes(1);
		await verifyBrandNameservers(['a.example.net'], BRAND, { infraProbe: { fetch: fetchProbe }, maxProbes: 0 });
		expect(fetchProbe).toHaveBeenCalledTimes(1);
	});

	it('keeps asking when the probe answers but the domains themselves are broken', async () => {
		const broken = ['a.example.net', 'b.example.net', 'c.example.net', 'd.example.net'];
		const answer = vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
			const { hostname } = JSON.parse(String(init?.body)) as { hostname: string };
			const childObservations = NS.map((nameserver) => ({ nameserver, aaFlag: false, rcode: 2 }));
			return Response.json(evidence({ hostname, ...(broken.includes(hostname) ? { childObservations } : {}) }));
		});
		const results = await verifyBrandNameservers([...broken, 'e.example.net'], BRAND, { infraProbe: { fetch: answer } });
		expect(results.get('e.example.net')?.status).toBe('verified');
		expect(broken.map((name) => results.get(name)?.status)).toEqual(Array(4).fill('unavailable'));
		// Five first calls and one repeat for each broken domain.
		expect(answer).toHaveBeenCalledTimes(9);
	});

	it('stops after three failed calls in a row', async () => {
		const down = vi.fn(async () => new Response('unavailable', { status: 502 }));
		const names = Array.from({ length: 10 }, (_, index) => `c${index}.example.net`);
		await verifyBrandNameservers(names, BRAND, { infraProbe: { fetch: down } });
		expect(down).toHaveBeenCalledTimes(3);
	});

	it.each<[string, Partial<DelegationConsistencyEvidence>]>([
		[
			'no parent server can be reached',
			{
				parentDelegationNs: [],
				childObservations: [],
				parentObservations: [{ nameserver: 'a.parent.example', error: 'parent_query_failed' }],
			},
		],
		[
			'the parent zone cannot be looked up',
			{ parentDelegationNs: [], childObservations: [], parentNameservers: [], parentObservations: [], errors: ['parent_ns_lookup_failed'] },
		],
	])('stops after three answers in a row that say %s', async (_name, overrides) => {
		const cutOff = probe(overrides);
		const names = Array.from({ length: 20 }, (_, index) => `c${index}.example.net`);
		await verifyBrandNameservers(names, BRAND, { infraProbe: { fetch: cutOff } });
		expect(cutOff).toHaveBeenCalledTimes(3);
	});

	it('asks in name order, whatever order discovery found the domains in', async () => {
		const fetchProbe = probe();
		await verifyBrandNameservers(['c.example.net', 'a.example.net', 'b.example.net'], BRAND, { infraProbe: { fetch: fetchProbe } });
		const asked = fetchProbe.mock.calls.map(([, init]) => (JSON.parse(String(init?.body)) as { hostname: string }).hostname);
		expect(asked).toEqual(['a.example.net', 'b.example.net', 'c.example.net']);
	});

	it('starts no probe that could outlive the audit deadline or the probe time limit', async () => {
		const fetchProbe = probe();
		const late = await verifyBrandNameservers([CANDIDATE], BRAND, { infraProbe: { fetch: fetchProbe }, deadlineMs: 1_000, now: () => 0 });
		expect(late.get(CANDIDATE)?.status).toBe('unavailable');
		expect(fetchProbe).not.toHaveBeenCalled();

		let clock = 0;
		const slow = vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
			clock += NAMESERVER_PROBE_BUDGET_MS;
			return fetchProbe(url, init);
		});
		const results = await verifyBrandNameservers(['a.example.net', 'b.example.net'], BRAND, {
			infraProbe: { fetch: slow },
			now: () => clock,
		});
		expect([...results.values()].map((result) => result.status)).toEqual(['verified', 'unavailable']);
		expect(slow).toHaveBeenCalledTimes(1);
	});

	it('starts no probe once the audit is cancelled', async () => {
		const fetchProbe = probe();
		await verifyBrandNameservers([CANDIDATE], BRAND, { infraProbe: { fetch: fetchProbe }, signal: AbortSignal.abort() });
		expect(fetchProbe).not.toHaveBeenCalled();
	});
});
