// SPDX-License-Identifier: BUSL-1.1

/** The probe Worker's own delegation handler over simulated name servers, plus the public DNS answers that agree with it. */

import { vi } from 'vitest';
import type { DelegationProbeDependencies } from '../../src/lib/authoritative-dns-infra/delegation-probe';
import type { DirectDnsResponse } from '../../src/lib/authoritative-dns-infra/dns-tcp';
import { RecordType } from '../../src/lib/dns';
import { handleDelegationConsistencyProbe } from '../../src/workers/infra-probe';
import { createDohResponse } from './dns-mock';

export const NS1 = 'ns1.example.com';
export const NS2 = 'ns2.provider-b.net';
const PARENT = 'a.gtld-servers.net';
const NS1_ADDRESS = '192.0.2.53';

/** `healthy` answers with authority, `lame` answers without it, `hung` never answers. */
export type ChildState = 'healthy' | 'lame' | 'hung';

const response = (overrides: Partial<DirectDnsResponse>): DirectDnsResponse => ({
	aa: false,
	rcode: 0,
	answers: [],
	authority: [],
	additional: [],
	...overrides,
});

/** A `BV_INFRA_PROBE` stand-in whose four stages (parent list, referral, children, glue) each take `stageMs`. */
export function delegationProbeWorker(
	children: Record<string, ChildState>,
	{ stageMs = 0, deadlineMs }: { stageMs?: number; deadlineMs?: number } = {},
): { fetch: typeof fetch } {
	const stage = <T>(value: T) =>
		stageMs > 0 ? new Promise<T>((resolve) => setTimeout(() => resolve(value), stageMs)) : Promise.resolve(value);
	const dependencies: DelegationProbeDependencies = {
		deadlineMs,
		recursiveQuery: (name, type) => stage(type === 'NS' ? [PARENT] : name === NS1 && type === 'A' ? [NS1_ADDRESS] : []),
		directQuery: (server, zone) => {
			const delegation = [NS1, NS2].map((data) => ({ name: zone, type: RecordType.NS, data }));
			if (server === PARENT) {
				return stage(response({ authority: delegation, additional: [{ name: NS1, type: RecordType.A, data: NS1_ADDRESS }] }));
			}
			if (children[server] === 'hung') return new Promise(() => {});
			return stage(response({ aa: children[server] === 'healthy', answers: delegation }));
		},
	};
	return {
		fetch: ((input: RequestInfo | URL, init?: RequestInit) =>
			handleDelegationConsistencyProbe(new Request(input, init), dependencies)) as typeof fetch,
	};
}

/** Public DNS answers for a zone whose core name server check finds nothing wrong. */
export function mockCoreNsDns(): void {
	globalThis.fetch = vi.fn(async (input: string | URL | Request) => {
		const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
		const name = (url.searchParams.get('name') ?? '').replace(/\.$/, '').toLowerCase();
		const type = url.searchParams.get('type');
		if (type === 'NS') {
			return createDohResponse(
				[{ name, type: RecordType.NS }],
				[NS1, NS2].map((server) => ({ name, type: RecordType.NS, TTL: 300, data: `${server}.` })),
			);
		}
		if (type === 'SOA') {
			return createDohResponse(
				[{ name, type: RecordType.SOA }],
				[{ name, type: RecordType.SOA, TTL: 300, data: `${NS1}. hostmaster.example.com. 1 3600 900 604800 300` }],
			);
		}
		if (type === 'A' && !name.startsWith('_bv-probe-')) {
			return createDohResponse([{ name, type: RecordType.A }], [{ name, type: RecordType.A, TTL: 300, data: NS1_ADDRESS }]);
		}
		return createDohResponse([{ name, type: type === 'AAAA' ? RecordType.AAAA : RecordType.A }], []);
	});
}
