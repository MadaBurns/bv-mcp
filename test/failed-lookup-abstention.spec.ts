// SPDX-License-Identifier: BUSL-1.1

/**
 * A lookup that failed (thrown, SERVFAIL, REFUSED) must not read as "does not exist":
 * the check abstains or names the lookup, and the result stays out of the cache.
 */

import { describe, it, expect, afterEach, vi } from 'vitest';
import { setupFetchMock, createDohResponse } from './helpers/dns-mock';
import { dnskeyRecord, dsRecord } from './helpers/dnssec-fixtures';
import { RecordType } from '../src/lib/dns-types';

const { restore } = setupFetchMock();
afterEach(() => restore());

type Answer = string[] | 'servfail' | 'reject';

/** Route each DoH query by name, type and whether validation is off. Unrouted queries are NOERROR + empty. */
function mockDns(route: (name: string, type: keyof typeof RecordType, cd: boolean) => Answer | undefined) {
	globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
		const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
		const name = url.searchParams.get('name') ?? '';
		const type = url.searchParams.get('type') as keyof typeof RecordType;
		const answer = route(name, type, url.searchParams.get('cd') === '1') ?? [];
		if (answer === 'reject') return Promise.reject(new Error('connection refused'));
		const code = RecordType[type];
		if (answer === 'servfail') return Promise.resolve(createDohResponse([{ name, type: code }], [], { status: 2 }));
		return Promise.resolve(
			createDohResponse(
				[{ name, type: code }],
				answer.map((data) => ({ name, type: code, TTL: 300, data })),
			),
		);
	});
}

const ABSTAINED = { score: 0, passed: false, checkStatus: 'error', partial: true };
const DNSKEY = dnskeyRecord();
const DS: Record<string, string> = { com: await dsRecord('com', DNSKEY), 'example.com': await dsRecord('example.com', DNSKEY) };

describe('check_nsec_walkability', () => {
	async function run() {
		const { checkNsecWalkability } = await import('../src/tools/check-nsec-walkability');
		return checkNsecWalkability('example.com');
	}

	it('abstains when every lookup is SERVFAIL', async () => {
		mockDns(() => 'servfail');
		const result = await run();
		expect(result).toMatchObject(ABSTAINED);
		expect(result.findings[0].detail).toContain('NSEC3PARAM');
	});

	it('abstains when the DNSKEY and DS lookups both fail to connect', async () => {
		mockDns((_name, type) => (type === 'DNSKEY' || type === 'DS' ? 'reject' : undefined));
		const result = await run();
		expect(result).toMatchObject(ABSTAINED);
		expect(result.findings[0].detail).toContain('DNSKEY and DS');
	});
});

describe('check_dnssec_chain', () => {
	async function run() {
		const { checkDnssecChain } = await import('../src/tools/check-dnssec-chain');
		return checkDnssecChain('example.com');
	}

	/** A signed root and parent; `target` decides what the scanned zone's lookups answer. */
	function mockChain(target: (type: 'DS' | 'DNSKEY', cd: boolean) => Answer) {
		mockDns((name, type, cd) => {
			if (type !== 'DS' && type !== 'DNSKEY') return undefined;
			if (name === 'example.com') return target(type, cd);
			return type === 'DS' ? [DS[name]] : [DNSKEY];
		});
	}

	it('abstains when DS and DNSKEY are SERVFAIL at the target', async () => {
		mockChain(() => 'servfail');
		const result = await run();
		expect(result).toMatchObject(ABSTAINED);
	});

	it('names the DS lookup instead of reporting an island of trust when only DS is SERVFAIL', async () => {
		mockChain((type) => (type === 'DS' ? 'servfail' : [DNSKEY]));
		const result = await run();
		expect(result.partial).toBe(true);
		expect(result.findings.some((f) => f.severity === 'high')).toBe(false);
		expect(result.findings.some((f) => f.detail.includes('The DS lookup for example.com did not complete'))).toBe(true);
	});

	it('still reports a broken chain when DNSKEY fails validation but answers with validation off', async () => {
		mockChain((type, cd) => (type === 'DS' ? [DS['example.com']] : cd ? [DNSKEY] : 'servfail'));
		const result = await run();
		expect(result.score).toBe(45);
		expect(result.findings.some((f) => f.title === 'Broken DNSSEC chain at example.com')).toBe(true);
	});
});

describe('check_caa', () => {
	async function run() {
		const { checkCaa } = await import('../src/tools/check-caa');
		return checkCaa('www.example.com');
	}

	it('abstains when the parent CAA lookup fails to connect', async () => {
		mockDns((name, type) => {
			if (type === 'NS' && name === 'example.com') return ['ns1.example.net.', 'ns2.example.org.'];
			if (type === 'CAA' && name === 'example.com') return 'reject';
			return undefined;
		});
		const result = await run();
		expect(result).toMatchObject(ABSTAINED);
		expect(result.findings[0].detail).toContain('CAA lookup for example.com failed');
	});
});

describe('check_srv', () => {
	async function run() {
		const { checkSrv } = await import('../src/tools/check-srv');
		return checkSrv('example.com');
	}

	it('names a failed encrypted-variant lookup instead of saying it does not exist', async () => {
		mockDns((name) => {
			if (name === '_imap._tcp.example.com') return ['10 0 143 mail.example.com.'];
			if (name === '_imaps._tcp.example.com') return 'reject';
			return undefined;
		});
		const result = await run();
		expect(result.partial).toBe(true);
		expect(result.findings.some((f) => f.severity === 'medium')).toBe(false);
		expect(result.findings.find((f) => f.title === 'Some SRV queries failed')?.detail).toContain('_imaps._tcp');
	});

	it('abstains when every prefix is SERVFAIL', async () => {
		mockDns(() => 'servfail');
		const result = await run();
		expect(result).toMatchObject(ABSTAINED);
	});
});

describe('check_ns', () => {
	async function run() {
		const { checkNs } = await import('../src/tools/check-ns');
		return checkNs('example.com');
	}

	const AAAA = ['2001:db8::1'];

	it.each([
		['the A lookup fails', 'reject' as const],
		['the A lookup is empty', [] as string[]],
	])('reports an IPv6-only name as resolving when %s', async (_label, a) => {
		mockDns((name, type) => {
			if (name !== 'example.com') return undefined;
			if (type === 'A') return a;
			if (type === 'AAAA') return AAAA;
			return undefined;
		});
		const result = await run();
		expect(result.findings.map((f) => f.title)).toEqual(['NS records not directly visible']);
		expect(result.passed).toBe(true);
	});

	it.each(['reject', 'servfail'] as const)('abstains when an address lookup is %s and the other is empty', async (failure) => {
		mockDns((_name, type) => (type === 'A' ? failure : undefined));
		const result = await run();
		expect(result).toMatchObject(ABSTAINED);
		expect(result.findings[0].detail).toContain('the A lookup failed');
	});
});
