// SPDX-License-Identifier: BUSL-1.1

/** A registration lookup says when it read nothing, and reads dates from either source. */

import { describe, it, expect, afterEach, vi } from 'vitest';

afterEach(() => {
	vi.restoreAllMocks();
});

const DAY = 24 * 60 * 60 * 1000;
const daysFromNow = (n: number) => new Date(Date.now() + n * DAY).toISOString();

/** IANA bootstrap for .com and .io, then whatever `rdap` answers. Returns the RDAP URLs requested. */
function mockRegistry(rdap: () => Response) {
	const requested: string[] = [];
	globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
		const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
		if (url.includes('data.iana.org')) {
			return new Response(JSON.stringify({ services: [[['com', 'io'], ['https://rdap.verisign.com/com/v1/']]] }), { status: 200 });
		}
		requested.push(url);
		return rdap();
	}) as never;
	return requested;
}

const refused = () => new Response('Forbidden', { status: 403 });
const record = (body: unknown) => () => new Response(JSON.stringify(body), { status: 200 });

function whois(payload: Record<string, unknown>) {
	return { fetch: vi.fn(async () => new Response(JSON.stringify(payload), { status: 200 })) };
}

async function lookup(domain: string, whoisBinding?: ReturnType<typeof whois>) {
	const mod = await import('../src/tools/check-rdap-lookup');
	mod._resetBootstrapCache();
	return mod.checkRdapLookup(domain, { whoisBinding });
}

describe('rdap_lookup says what it could not measure', () => {
	it.each([403, 404, 429])('reads an HTTP %i refusal with no WHOIS answer as not measured', async (status) => {
		mockRegistry(() => new Response('no', { status, headers: { 'Retry-After': '0' } }));
		const result = await lookup('example.com');

		expect(result.checkStatus).toBe('error');
		expect(result.verdictWithheld).toBe(true);
		const { formatCheckResult } = await import('../src/handlers/tool-formatters');
		expect(formatCheckResult(result)).toContain('**Status:** not measured');
	});

	it('keeps a verdict when WHOIS answered for a refused RDAP lookup', async () => {
		mockRegistry(refused);
		const result = await lookup('example.com', whois({ registrar: 'Reg', source: 'whois' }));

		expect(result.checkStatus).toBeUndefined();
	});

	it('looks a subdomain up as its registered domain and says so', async () => {
		const requested = mockRegistry(record({ events: [] }));
		const result = await lookup('www.shop.example.com');

		expect(requested[0]).toMatch(/\/domain\/example\.com$/);
		expect(result.findings[0].detail).toContain('registration data here is for example.com');
	});

	it('points a hosted name with no registration at the registered domain', async () => {
		mockRegistry(() => new Response('no', { status: 404 }));
		const result = await lookup('tenant.github.io');

		expect(result.verdictWithheld).toBe(true);
		expect(result.findings[0].detail).toContain('look up github.io');
	});

	it('points a private-suffix name WHOIS calls unregistered at the registered domain', async () => {
		mockRegistry(() => new Response('no', { status: 404 }));
		const result = await lookup('tenant.github.io', whois({ registrar: null, source: 'notfound' }));

		expect(result.verdictWithheld).toBe(true);
		expect(result.findings.some((f) => f.detail.includes('look up github.io'))).toBe(true);
	});

	it('reads a domain both sources call unregistered as not registered, with no verdict', async () => {
		mockRegistry(() => new Response('no', { status: 404 }));
		const result = await lookup('example.com', whois({ registrar: null, source: 'notfound' }));

		expect(result.checkStatus).toBe('error');
		expect(result.verdictWithheld).toBe(true);
		expect(result.findings.find((f) => f.title === 'Domain not registered')?.severity).toBe('info');
	});

	it.each([403, 503])('does not count a redacted answer with no data as one after HTTP %i', async (status) => {
		mockRegistry(() => new Response('no', { status, headers: { 'Retry-After': '0' } }));
		const result = await lookup('example.com', whois({ registrar: null, source: 'redacted' }));

		expect(result.verdictWithheld).toBe(true);
		// A transient RDAP failure must not be cached behind the registry's withholding.
		expect(result.partial).toBe(status === 503 ? true : undefined);
	});

	it.each(['rdap', 'whois'])('does not call a date-only %s expiry of today passed', async (source) => {
		const today = new Date().toISOString().slice(0, 10);
		mockRegistry(source === 'rdap' ? record({ events: [{ eventAction: 'expiration', eventDate: today }] }) : refused);
		const result = await lookup(
			'example.com',
			source === 'whois' ? whois({ registrar: 'Reg', expiryDate: today, source: 'whois' }) : undefined,
		);

		expect(result.findings.some((f) => f.title === 'Domain registration expired')).toBe(false);
		expect(result.findings.find((f) => f.title === 'Domain expiring soon')?.detail).toContain('expires within a day');
	});

	it.each([
		['an empty object', {}, 'upstreamUnavailable'],
		['an error object', { errorCode: 404, title: 'Not Found' }, 'upstreamNotFound'],
	])('does not read HTTP 200 with %s as a registration', async (_label, body, flag) => {
		mockRegistry(record(body));
		const result = await lookup('example.com');

		expect(result).toMatchObject({ checkStatus: 'error', verdictWithheld: true });
		expect(result.findings.find((f) => f.title === 'Registration details')?.metadata?.[flag]).toBe(true);
	});

	it('uses WHOIS when the RDAP record is empty', async () => {
		mockRegistry(record({}));
		const result = await lookup('example.com', whois({ registrar: 'Reg', source: 'whois' }));

		expect(result.checkStatus).toBeUndefined();
		expect(result.findings.find((f) => f.title === 'Registration details')?.metadata?.registrar).toBe('Reg');
	});

	it('does not cache an empty RDAP record when WHOIS timed out', async () => {
		mockRegistry(record({}));
		const result = await lookup('example.com', whois({ registrar: null, source: 'error', failureReason: 'timeout' }));

		expect(result.partial).toBe(true);
	});

	it('warns about a past expiry date in an RDAP record', async () => {
		mockRegistry(record({ events: [{ eventAction: 'expiration', eventDate: daysFromNow(-10) }] }));
		const result = await lookup('example.com');

		expect(result.findings.find((f) => f.title === 'Domain registration expired')?.severity).toBe('high');
	});

	it('gives age, expiry and the expired warning from a WHOIS answer', async () => {
		mockRegistry(refused);
		const result = await lookup(
			'example.com',
			whois({ registrar: 'Reg', creationDate: daysFromNow(-400), expiryDate: daysFromNow(-10), source: 'whois' }),
		);

		const details = result.findings.find((f) => f.title === 'Registration details');
		expect(details?.metadata?.domainAgeDays).toBe(400);
		expect(details?.metadata?.daysUntilExpiration).toBeLessThan(0);
		expect(details?.detail).toContain('Age: 400 days');
		expect(result.findings.some((f) => f.title === 'Domain registration expired')).toBe(true);
	});

	it('computes nothing from an ambiguous numeric WHOIS date', async () => {
		mockRegistry(refused);
		const result = await lookup('example.com', whois({ registrar: 'Reg', expiryDate: '05/03/2026', source: 'whois' }));

		expect(result.findings.some((f) => f.title === 'Domain registration expired')).toBe(false);
	});
});
