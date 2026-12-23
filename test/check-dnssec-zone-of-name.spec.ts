// SPDX-License-Identifier: BUSL-1.1

/**
 * DNSSEC belongs to a zone. Asked about a name that is not one, the DNSSEC tools answer
 * for the zone holding it and name that zone.
 */

import { describe, it, expect, afterEach, vi } from 'vitest';
import { setupFetchMock, createDohResponse } from './helpers/dns-mock';
import { dnskeyRecord, dsRecord } from './helpers/dnssec-fixtures';
import { RecordType } from '../src/lib/dns-types';

const { restore } = setupFetchMock();
afterEach(() => restore());

const DNSKEY = dnskeyRecord('13');
const WEAK_DNSKEY = dnskeyRecord('5');

interface Zones {
	/** Every zone, the root aside. */
	zones: string[];
	signed: string[];
	/** Names that are aliases, mapped to their target. */
	aliases?: Record<string, string>;
	dnskey?: string;
	/** A zone with a DS record and no DNSKEY: every validating lookup in it is SERVFAIL. */
	broken?: string;
}

/** Records exist at zone apexes only; an alias answers with its target's records under the target's name. */
function mockDns({ zones, signed, aliases = {}, dnskey = DNSKEY, broken }: Zones) {
	const queries: string[] = [];
	globalThis.fetch = vi.fn().mockImplementation(async (input: string | URL | Request) => {
		const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
		const name = url.searchParams.get('name') ?? '';
		const type = url.searchParams.get('type') as keyof typeof RecordType;
		const inBroken = broken !== undefined && (name === broken || name.endsWith(`.${broken}`));
		queries.push(`${name} ${type}`);
		if (inBroken && !(name === broken && type === 'DS') && !['1', 'true'].includes(url.searchParams.get('cd') ?? '')) {
			return Promise.resolve(createDohResponse([], [], { status: 2 }));
		}
		const owner = aliases[name] ?? name;
		const isSigned = owner === '.' || signed.includes(owner);
		let data: string[] = [];
		if (type === 'NS' && zones.includes(owner)) data = ['ns1.example.net.'];
		if (type === 'DNSKEY' && isSigned && owner !== broken) data = [dnskey];
		if (type === 'DS' && isSigned && owner !== '.') data = [await dsRecord(owner, dnskey)];
		if (type === 'A') data = ['192.0.2.1'];
		if (type === 'NSEC3PARAM' && isSigned) data = ['1 0 5 abcd'];
		const code = RecordType[type];
		return Promise.resolve(
			createDohResponse(
				[{ name, type: code }],
				data.map((d) => ({ name: owner, type: code, TTL: 300, data: d })),
				{ ad: signed.some((z) => owner === z || owner.endsWith(`.${z}`)) },
			),
		);
	});
	return queries;
}

/** Distinct NS questions: an empty answer is also confirmed with a second resolver. */
const nsNames = (queries: string[]) => [...new Set(queries.filter((q) => q.endsWith(' NS')))];

const SIGNED: Zones = { zones: ['com', 'example.com'], signed: ['com', 'example.com'] };
const ALIASED: Zones = { ...SIGNED, aliases: { 'www.example.com': 'example.com' } };

async function chain(domain: string) {
	const { checkDnssecChain } = await import('../src/tools/check-dnssec-chain');
	return checkDnssecChain(domain);
}
async function nsec(domain: string) {
	const { checkNsecWalkability } = await import('../src/tools/check-nsec-walkability');
	return checkNsecWalkability(domain);
}
async function strength(domain: string) {
	const { checkDnskeyStrength } = await import('../src/tools/check-dnskey-strength');
	return checkDnskeyStrength(domain);
}

const ZONE_NOTE = 'Result is for the zone example.com';

describe.each([
	['a name inside a signed zone', SIGNED],
	['an alias to the zone apex', ALIASED],
])('%s', (_label, zones) => {
	it.each([
		['check_dnssec_chain', chain],
		['check_nsec_walkability', nsec],
		['check_dnskey_strength', strength],
	])('%s gives the result of the zone and names it', async (_tool, run) => {
		mockDns(zones);
		const apex = await run('example.com');
		const result = await run('www.example.com');
		expect(result.score).toBe(apex.score);
		expect(result.findings[0].title).toBe(ZONE_NOTE);
		expect(result.findings.slice(1).map((f) => f.title)).toEqual(apex.findings.map((f) => f.title));
		expect(result.findings.some((f) => f.severity === 'high')).toBe(false);
	});
});

describe('check_dnssec_chain labels that are not zones', () => {
	const walked = (result: Awaited<ReturnType<typeof chain>>) =>
		result.findings.find((f) => f.title === 'DNSSEC chain summary')?.metadata?.zones as Array<{ zone: string }>;

	it('passes over a parent label that is not a zone', async () => {
		mockDns({ zones: ['zz', 'example.co.zz'], signed: ['zz', 'example.co.zz'] });
		const result = await chain('example.co.zz');
		expect(result.score).toBe(100);
		expect(walked(result).map((z) => z.zone)).toEqual(['.', 'zz', 'example.co.zz']);
		expect(result.findings.some((f) => f.metadata?.chainComplete === true)).toBe(true);
	});

	it('names the unsigned zone, not the name inside it', async () => {
		mockDns({ zones: ['com', 'example.com'], signed: ['com'] });
		const result = await chain('www.example.com');
		expect(result.score).toBe(60);
		expect(result.findings.find((f) => f.severity === 'high')?.detail).toContain('DNSSEC is not configured for example.com');
	});

	it('reports the broken zone for a name inside it', async () => {
		mockDns({ ...SIGNED, broken: 'example.com' });
		const apex = await chain('example.com');
		const result = await chain('www.example.com');
		const brokenTitle = apex.findings.find((f) => f.severity === 'high')?.title;
		expect(brokenTitle).toContain('example.com');
		expect(result.checkStatus).not.toBe('error');
		expect(result.findings.map((f) => f.title)).toContain(brokenTitle);
		// The break hides whether the name is a zone of its own, so the result does not say.
		expect(result.findings.map((f) => f.title)).not.toContain(ZONE_NOTE);
	});

	it('costs one NS query per label without records, and none on a signed apex', async () => {
		let queries = mockDns(SIGNED);
		await chain('example.com');
		expect(queries.filter((q) => q.endsWith(' NS'))).toEqual([]);
		queries = mockDns(SIGNED);
		await chain('a.b.example.com');
		expect(nsNames(queries)).toEqual(['b.example.com NS', 'a.b.example.com NS']);
	});

	it('gives up on a name with very many labels instead of querying them all', async () => {
		const queries = mockDns(SIGNED);
		const result = await chain(`${'a.'.repeat(40)}example.com`);
		expect(result).toMatchObject({ checkStatus: 'error', partial: true, score: 0 });
		expect(nsNames(queries)).toHaveLength(9);
	});
});

describe('check_dnskey_strength inside scan_domain', () => {
	it('names the zone but keeps the score the scanned name had', async () => {
		mockDns({ ...SIGNED, dnskey: WEAK_DNSKEY });
		const { checkDnskeyStrength } = await import('../src/tools/check-dnskey-strength');
		const { resolveZoneApex } = await import('../src/lib/zone-apex');
		const zone = await resolveZoneApex('www.example.com');
		const result = await checkDnskeyStrength('www.example.com', undefined, { zone });
		expect(result.score).toBe(100);
		// Same title as when the zone lookup fails, so a retry is not a change between scans.
		const unknownZone = await checkDnskeyStrength('www.example.com', undefined, {});
		expect(result.findings.map((f) => f.title)).toEqual(unknownZone.findings.map((f) => f.title));
		expect(result.findings[0].detail).toContain('the zone example.com');
		expect((await strength('www.example.com')).score).toBeLessThan(100);
	});
});
