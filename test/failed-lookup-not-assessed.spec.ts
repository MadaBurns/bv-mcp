// SPDX-License-Identifier: BUSL-1.1

/**
 * One failed DNS lookup must read as "not assessed", never as a fault: the DKIM selector probe,
 * the DNSSEC lookup of a DANE host, and the address lookup of a takeover alias target.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setupFetchMock, createDohResponse, httpResponse } from './helpers/dns-mock';
import { IN_MEMORY_CACHE } from '../src/lib/cache';
import type { CheckResult } from '../src/lib/scoring';

const { restore } = setupFetchMock();

beforeEach(() => IN_MEMORY_CACHE.clear());
afterEach(() => restore());

const TYPES: Record<string, number> = { A: 1, NS: 2, CNAME: 5, MX: 15, TXT: 16, AAAA: 28, TLSA: 52, CAA: 257 };
const KEY = `v=DKIM1; k=rsa; p=${'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA'.padEnd(392, 'A')}`;

type Fault = 'network' | 'http503' | 'timeout' | 'servfail';
interface Reply {
	data?: string[];
	ad?: boolean;
	status?: number;
	fault?: Fault;
}
type Zone = (name: string, type: string, attempt: number) => Reply | undefined;

/** Stub DoH from a zone function; `attempt` counts repeats of the same name and type. Unlisted names answer empty. */
function stubDns(zone: Zone): Map<string, number> {
	const seen = new Map<string, number>();
	globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
		const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
		if (!url.searchParams.has('name')) return Promise.resolve(httpResponse('OK'));
		const name = url.searchParams.get('name') as string;
		const type = url.searchParams.get('type') as string;
		const attempt = (seen.get(`${name} ${type}`) ?? 0) + 1;
		seen.set(`${name} ${type}`, attempt);
		const reply = zone(name, type, attempt) ?? {};
		if (reply.fault === 'network') return Promise.reject(new Error('Network connection lost'));
		if (reply.fault === 'timeout') return Promise.reject(new DOMException('timed out', 'TimeoutError'));
		if (reply.fault === 'http503') return Promise.resolve({ ok: false, status: 503 } as unknown as Response);
		const code = TYPES[type];
		const answers = (reply.data ?? []).map((data) => ({ name, type: code, TTL: 300, data: type === 'TXT' ? `"${data}"` : data }));
		const status = reply.fault === 'servfail' ? 2 : (reply.status ?? 0);
		return Promise.resolve(createDohResponse([{ name, type: code }], status === 0 ? answers : [], { status, ad: reply.ad }));
	});
	return seen;
}

const DOMAIN = 'example.com';
const selector = (name: string) => `${name}._domainkey.${DOMAIN}`;
const FAULTS: Fault[] = ['network', 'http503', 'timeout', 'servfail'];

const titles = (result: CheckResult) => result.findings.map((f) => f.title);
const NO_KEY_TITLE = 'No DKIM records found among tested selectors';

async function dkim() {
	const { checkDkim } = await import('../src/tools/check-dkim');
	return checkDkim(DOMAIN);
}

describe('DKIM selector lookup failure', () => {
	it.each(FAULTS)('is not assessed when a selector lookup fails by %s and no key was found', async (fault) => {
		stubDns((name) => (name === selector('google') ? { fault } : undefined));
		const result = await dkim();
		expect(result.checkStatus).toBe('error');
		expect(result.partial).toBe(true);
		expect(titles(result)).not.toContain(NO_KEY_TITLE);
		expect(result.findings[0].detail).toContain('google');
		expect(result.findings[0].metadata).toMatchObject({ inconclusive: true, errorKind: 'dns_error' });
	});

	it.each(FAULTS)('reads the key when the lookup fails once by %s and then answers', async (fault) => {
		const zone: Zone = (name, _type, attempt) =>
			name === selector('google') ? (attempt === 1 ? { fault } : { data: [KEY] }) : undefined;
		stubDns(zone);
		const result = await dkim();
		expect(result.checkStatus).toBeUndefined();
		expect(result.score).toBe(100);
		expect(titles(result)).toContain('DKIM configured');
	});

	it.each<[string, Zone]>([
		['one selector is revoked', (name) => (name === selector('google') ? { data: ['v=DKIM1; p='] } : undefined)],
		['a wildcard revokes every name', (name, type) => (type === 'TXT' && name.endsWith(`._domainkey.${DOMAIN}`) ? { data: ['v=DKIM1; p='] } : undefined)],
	])('does not call the keys revoked when %s and another selector could not be read', async (_label, revoked) => {
		stubDns((name, type, attempt) => (name === selector('k1') ? { fault: 'servfail' } : revoked(name, type, attempt)));
		const unread = await dkim();
		expect(unread.checkStatus).toBe('error');
		expect(unread.partial).toBe(true);
		expect(unread.findings.every((f) => f.severity === 'info')).toBe(true);
		expect(unread.findings[0].detail).toContain('k1');

		// With every selector answered the keys really are revoked, and that stays a high finding.
		IN_MEMORY_CACHE.clear();
		stubDns(revoked);
		const read = await dkim();
		expect(read.checkStatus).toBeUndefined();
		expect(read.findings.some((f) => f.severity === 'high' && /revoked/i.test(f.title))).toBe(true);
	});

	it('asks again past the edge cache, and only when the first answer came quickly', async () => {
		const attempts = async (delayMs: number) => {
			stubDns((name) => (name === selector('google') ? { fault: 'servfail' } : undefined));
			const stub = globalThis.fetch;
			const cached: boolean[] = [];
			globalThis.fetch = vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
				const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
				if (url.hostname !== 'cloudflare-dns.com' || url.searchParams.get('name') !== selector('google')) return stub(input, init);
				cached.push('cf' in (init ?? {}));
				await new Promise((resolve) => setTimeout(resolve, delayMs));
				return stub(input, init);
			}) as unknown as typeof fetch;
			const result = await dkim();
			expect(result.checkStatus).toBe('error');
			return cached;
		};
		expect(await attempts(0)).toEqual([true, false]);
		IN_MEMORY_CACHE.clear();
		expect(await attempts(600)).toEqual([true]);
	});

	it('keeps the finding and score of a domain that answers and has no DKIM', async () => {
		stubDns((name) => (name === selector('google') ? { status: 3 } : undefined));
		const result = await dkim();
		expect(titles(result)).toContain(NO_KEY_TITLE);
		expect(result.score).toBe(50);
		expect(result.partial).toBeUndefined();
	});

	it('keeps the score and names the selectors not looked up when a key was found', async () => {
		stubDns((name) => (name === selector('google') ? { data: [KEY] } : name === selector('k1') ? { fault: 'servfail' } : undefined));
		const result = await dkim();
		expect(result.checkStatus).toBeUndefined();
		expect(result.score).toBe(100);
		expect(result.partial).toBe(true);
		const note = result.findings.find((f) => f.title === 'Some DKIM selectors could not be looked up');
		expect(note?.severity).toBe('info');
		expect(note?.detail).toContain('k1');
		const { unreadParts } = await import('../src/lib/partly-measured');
		expect(unreadParts(result.findings).get('dkim')).toEqual(['k1']);
	});
});

/** A signed mail host and web host, each publishing a TLSA record. */
const signed = (aReply: (attempt: number) => Reply): Zone => (name, type, attempt) => {
	if (type === 'MX' && name === DOMAIN) return { data: [`10 mx.${DOMAIN}.`] };
	if (type === 'TLSA') return { data: [`3 1 1 ${'ab'.repeat(32)}`] };
	if (type === 'A' && (name === DOMAIN || name === `mx.${DOMAIN}`)) return aReply(attempt);
	return undefined;
};
const WITHOUT_DNSSEC = /without DNSSEC/i;

describe.each([
	['mail', async () => (await import('../src/tools/check-dane')).checkDane(DOMAIN)],
	['web', async () => (await import('../src/tools/check-dane-https')).checkDaneHttps(DOMAIN)],
])('DANE for %s when the DNSSEC lookup fails', (_label, run) => {
	it.each(FAULTS)('reports DNSSEC as not determined on %s, not as absent', async (fault) => {
		stubDns(signed(() => ({ fault })));
		const result = await run();
		expect(titles(result).join('|')).not.toMatch(WITHOUT_DNSSEC);
		expect(titles(result)).toContain('DNSSEC status not determined');
		expect(result.partial).toBe(true);
	});

	it('reads DNSSEC when the lookup answers SERVFAIL once and then validates', async () => {
		stubDns(signed((attempt) => (attempt === 1 ? { fault: 'servfail' } : { data: ['192.0.2.1'], ad: true })));
		const result = await run();
		expect(titles(result).join('|')).not.toMatch(WITHOUT_DNSSEC);
		expect(titles(result)).not.toContain('DNSSEC status not determined');
		expect(result.partial).toBeUndefined();
	});

	it('still reports an unsigned host', async () => {
		stubDns(signed(() => ({ data: ['192.0.2.1'], ad: false })));
		expect(titles(await run()).join('|')).toMatch(WITHOUT_DNSSEC);
	});
});

it('says when the certificate record of one of several mail servers could not be read', async () => {
	stubDns((name, type) => {
		if (type === 'MX' && name === DOMAIN) return { data: [`10 mx1.${DOMAIN}.`, `20 mx2.${DOMAIN}.`] };
		if (type === 'TLSA') return name.includes('mx2') ? { fault: 'servfail' } : { data: [`3 1 1 ${'ab'.repeat(32)}`] };
		return type === 'A' ? { data: ['192.0.2.1'], ad: true } : undefined;
	});
	const { checkDane } = await import('../src/tools/check-dane');
	const { unreadParts } = await import('../src/lib/partly-measured');
	const result = await checkDane(DOMAIN);
	expect(titles(result)).toContain('Some mail servers could not be checked for DANE');
	expect(result.partial).toBe(true);
	expect(unreadParts(result.findings).get('dane')).toBe('all');
});

const TARGET = 'gone.herokuapp.com';
const aliased = (target: (attempt: number) => Reply): Zone => (name, type, attempt) => {
	if (type === 'CNAME' && name === `app.${DOMAIN}`) return { data: [`${TARGET}.`] };
	if (type === 'A' && name === TARGET) return target(attempt);
	return undefined;
};

async function takeover() {
	const { checkSubdomainTakeover } = await import('../src/tools/check-subdomain-takeover');
	return checkSubdomainTakeover(DOMAIN);
}

describe('takeover alias target lookup failure', () => {
	it.each(FAULTS)('lists the name as not checked on %s', async (fault) => {
		stubDns(aliased(() => ({ fault })));
		const result = await takeover();
		expect(titles(result).join('|')).not.toContain('Dangling CNAME');
		const note = result.findings.find((f) => f.metadata?.reason === 'names_not_checked');
		expect(note?.metadata?.uncheckedNames).toEqual(['app']);
		expect(result.partial).toBe(true);
	});

	it('reads the target when it answers SERVFAIL once and then answers', async () => {
		stubDns(aliased((attempt) => (attempt === 1 ? { fault: 'servfail' } : { data: ['192.0.2.1'] })));
		const result = await takeover();
		expect(result.score).toBe(100);
		expect(result.partial).toBeUndefined();
	});

	it('still reports a target that answers NXDOMAIN as dangling', async () => {
		stubDns(aliased(() => ({ status: 3 })));
		const result = await takeover();
		expect(titles(result)).toContain(`Dangling CNAME: app.${DOMAIN} → ${TARGET}`);
		expect(result.score).toBe(75);
	});
});

describe('in a scan', () => {
	const zone = (fail: boolean): Zone => (name, type, attempt) => {
		const once = fail && attempt === 1;
		if (name === selector('google')) return once ? { fault: 'servfail' } : { data: [KEY] };
		if (type === 'NS' && name === DOMAIN) return { data: [`ns1.${DOMAIN}.`, `ns2.${DOMAIN}.`] };
		if (type === 'MX' && name === DOMAIN) return { data: [`10 mx.${DOMAIN}.`] };
		if (type === 'TLSA') return { data: [`3 1 1 ${'ab'.repeat(32)}`] };
		if (type === 'CNAME' && name === `app.${DOMAIN}`) return { data: [`${TARGET}.`] };
		if (type === 'A' && name === TARGET) return once ? { fault: 'servfail' } : { data: ['192.0.2.2'] };
		if (type === 'A') return once && name === `mx.${DOMAIN}` ? { fault: 'servfail' } : { data: ['192.0.2.1'], ad: true };
		return undefined;
	};

	async function scan(fail: boolean) {
		IN_MEMORY_CACHE.clear();
		stubDns(zone(fail));
		const { scanDomain } = await import('../src/tools/scan-domain');
		const { checks } = await scanDomain(DOMAIN, undefined, { forceRefresh: true });
		return Object.fromEntries(
			checks
				.filter((c) => ['dkim', 'dane', 'subdomain_takeover'].includes(c.category))
				.map((c) => [c.category, { score: c.score, status: c.checkStatus, titles: titles(c).join('|') }]),
		);
	}

	it('gives the same findings and scores when each lookup answers SERVFAIL once', async () => {
		expect(await scan(true)).toEqual(await scan(false));
	});
});
