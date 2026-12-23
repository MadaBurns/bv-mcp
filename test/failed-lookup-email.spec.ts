// SPDX-License-Identifier: BUSL-1.1

/**
 * Email checks: a lookup the resolver could not answer (SERVFAIL) is reported as not checked
 * and never as a clean result or a risk.
 */

import { describe, it, expect, afterEach, vi } from 'vitest';
import { setupFetchMock, createDohResponse } from './helpers/dns-mock';
import { RecordType } from '../src/lib/dns-types';
import type { CheckResult } from '../src/lib/scoring';

const { restore } = setupFetchMock();
afterEach(() => restore());

type Answer = string[] | 'servfail';

/** Route each DoH query by name and type. Unrouted queries are NOERROR + empty. */
function mockDns(route: (name: string, type: keyof typeof RecordType) => Answer | undefined) {
	globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
		const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
		const name = url.searchParams.get('name') ?? '';
		const type = url.searchParams.get('type') as keyof typeof RecordType;
		const answer = route(name, type) ?? [];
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
const risks = (result: CheckResult) => result.findings.filter((f) => f.severity !== 'info' && f.metadata?.errorKind !== 'dns_error');
const titles = (result: CheckResult) => result.findings.map((f) => f.title);

describe('check_txt_hygiene', () => {
	it('abstains when the root TXT lookup is SERVFAIL', async () => {
		mockDns((name, type) => (name === 'example.com' && type === 'TXT' ? 'servfail' : undefined));
		const { checkTxtHygiene } = await import('../src/tools/check-txt-hygiene');
		const result = await checkTxtHygiene('example.com');
		expect(result).toMatchObject(ABSTAINED);
		expect(titles(result)).not.toContain('No TXT records found');
	});
});

describe('check_mx_reputation', () => {
	async function run(route: (name: string, type: keyof typeof RecordType) => Answer | undefined) {
		mockDns((name, type) => {
			const answer = route(name, type);
			if (answer !== undefined) return answer;
			if (type === 'MX') return ['10 mail.example.com.'];
			if (name === 'mail.example.com' && type === 'A') return ['192.0.2.1'];
			if (type === 'PTR') return ['mail.example.com.'];
			return undefined;
		});
		const { checkMxReputation } = await import('../src/tools/check-mx-reputation');
		return checkMxReputation('example.com');
	}
	const isDnsbl = (name: string) => name.endsWith('.spamcop.net') || name.endsWith('.barracudacentral.org');

	it('abstains when both blocklists are SERVFAIL', async () => {
		const result = await run((name) => (isDnsbl(name) ? 'servfail' : undefined));
		expect(result).toMatchObject(ABSTAINED);
		expect(risks(result)).toEqual([]);
		expect(titles(result).filter((t) => t.startsWith('DNSBL query failed'))).toHaveLength(2);
	});

	it.each(['MX', 'A'] as const)('abstains when the %s lookup is SERVFAIL', async (failed) => {
		const result = await run((name, type) => (type === failed && !isDnsbl(name) ? 'servfail' : undefined));
		expect(result).toMatchObject(ABSTAINED);
		expect(risks(result)).toEqual([]);
		expect(titles(result).join()).not.toMatch(/No MX records|No A record/);
	});

	it('does not report missing reverse DNS when the PTR lookup is SERVFAIL', async () => {
		const result = await run((_name, type) => (type === 'PTR' ? 'servfail' : undefined));
		expect(result.partial).toBe(true);
		expect(risks(result)).toEqual([]);
		expect(titles(result)).toContain('PTR lookup failed for 192.0.2.1');
	});

	it('does not call an IPv6-only mail host unreachable', async () => {
		const result = await run((name, type) => {
			if (name !== 'mail.example.com') return undefined;
			return type === 'AAAA' ? ['2001:db8::1'] : [];
		});
		expect(risks(result)).toEqual([]);
		expect(titles(result)).toEqual(['IPv6-only MX host mail.example.com — reputation not checked']);
	});

	it('still calls a host with no address at all unreachable', async () => {
		const result = await run((name) => (name === 'mail.example.com' ? [] : undefined));
		expect(titles(result)).toEqual(['No A record for MX host mail.example.com']);
	});
});

describe('check_subdomailing', () => {
	async function run(route: (name: string, type: keyof typeof RecordType) => Answer | undefined) {
		mockDns((name, type) => {
			const answer = route(name, type);
			if (answer !== undefined) return answer;
			if (type !== 'TXT') return undefined;
			if (name === 'example.com') return ['"v=spf1 include:spf.example.net -all"'];
			return ['"v=spf1 -all"'];
		});
		const { checkSubdomailing } = await import('../src/tools/check-subdomailing');
		return checkSubdomailing('example.com');
	}

	it('does not report a dangling CNAME when the alias target lookup is SERVFAIL', async () => {
		const result = await run((name, type) => {
			if (name === 'spf.example.net' && type === 'CNAME') return ['gone.herokuapp.com.'];
			return name === 'gone.herokuapp.com' ? 'servfail' : undefined;
		});
		expect(result).toMatchObject(ABSTAINED);
		expect(risks(result)).toEqual([]);
	});

	it('does not report a dangling delegation when the nameserver address lookup is SERVFAIL', async () => {
		const result = await run((name, type) => {
			if (name === 'spf.example.net' && type === 'NS') return ['ns1.example.org.'];
			return name === 'ns1.example.org' ? 'servfail' : undefined;
		});
		expect(result).toMatchObject(ABSTAINED);
		expect(risks(result)).toEqual([]);
	});

	it('abstains when the root TXT lookup is SERVFAIL', async () => {
		const result = await run((name) => (name === 'example.com' ? 'servfail' : undefined));
		expect(result).toMatchObject(ABSTAINED);
		expect(titles(result)).not.toContain('No SPF record');
	});
});

describe('check_dmarc report authorisation', () => {
	it('is not assessed when the authorisation lookup is SERVFAIL', async () => {
		mockDns((name) => {
			if (name === '_dmarc.example.com') return ['"v=DMARC1; p=reject; rua=mailto:dmarc@reports.example.net"'];
			return name === 'example.com._report._dmarc.reports.example.net' ? 'servfail' : undefined;
		});
		const { checkDmarc } = await import('../src/tools/check-dmarc');
		const result = await checkDmarc('example.com');
		expect(titles(result)).toContain('Aggregate reporting authorization not assessed');
		expect(titles(result)).not.toContain('Third-party aggregate reporting not authorized');
	});
});
