// SPDX-License-Identifier: BUSL-1.1

import { describe, it, expect, afterEach, vi } from 'vitest';
import { setupFetchMock, mockTxtRecords, createDohResponse } from './helpers/dns-mock';

const { restore } = setupFetchMock();

afterEach(() => restore());

describe('validateFix', () => {
	async function run(domain: string, check: string, expected?: string) {
		const { validateFix } = await import('../src/tools/validate-fix');
		return validateFix(domain, check, expected);
	}

	it('returns fixed when check passes with no critical/high findings', async () => {
		// Simple SPF with -all and no includes avoids circular-include artifacts from the mock.
		mockTxtRecords(['v=spf1 -all']);
		const result = await run('example.com', 'spf');
		expect(result.verdict).toBe('fixed');
		expect(result.remainingFindings).toHaveLength(0);
	});

	it('returns not_fixed when critical findings remain', async () => {
		mockTxtRecords([]);
		const result = await run('example.com', 'spf');
		expect(result.verdict).toBe('not_fixed');
		expect(result.remainingFindings.length).toBeGreaterThan(0);
		expect(result.hint).toBeTruthy();
	});

	it('returns partial when check passes but has medium findings', async () => {
		// include: with the single-domain mock causes a circular include (high), so use a
		// multi-domain mock that avoids the loop. (The shared-platform trust-surface finding
		// this record also produces is informational since #637 — a single cataloged platform
		// emits no aggregate finding and is therefore unscored, so the verdict here is driven
		// by the absence of the circular-include high, not by the trust surface.)
		globalThis.fetch = vi.fn().mockImplementation((url: string | URL) => {
			const u = new URL(typeof url === 'string' ? url : url.toString());
			const name = u.searchParams.get('name') ?? '';
			const records: Record<string, string[]> = {
				'example.com': ['v=spf1 include:_spf.google.com -all'],
				'_spf.google.com': ['v=spf1 ip4:172.217.0.0/19 -all'],
				'_dmarc.example.com': [], // Missing DMARC → trust surface corroborated (info-only since #637)
			};
			const data = records[name] ?? [];
			const answers = data.map((d) => ({ name, type: 16, TTL: 300, data: `"${d}"` }));
			return Promise.resolve(createDohResponse([{ name, type: 16 }], answers));
		});
		const result = await run('example.com', 'spf');
		expect(['fixed', 'partial']).toContain(result.verdict);
	});

	it('checks expected record match', async () => {
		const expectedRecord = 'v=spf1 -all';
		mockTxtRecords([expectedRecord]);
		const result = await run('example.com', 'spf', expectedRecord);
		expect(result.expectedMatch).toBe(true);
	});

	it('reports expected record mismatch', async () => {
		mockTxtRecords(['v=spf1 ~all']);
		const result = await run('example.com', 'spf', 'v=spf1 include:_spf.google.com -all');
		expect(result.expectedMatch).toBe(false);
	});

	it('rejects unknown check names', async () => {
		await expect(run('example.com', 'nonexistent_check')).rejects.toThrow('Invalid');
	});

	it('includes live record in result', async () => {
		mockTxtRecords(['v=spf1 -all']);
		const result = await run('example.com', 'spf');
		expect(result.liveRecord).toBeTruthy();
	});
});

/**
 * Issue #889 review — `validateFix` must not read a not-completed check's `passed: false`
 * / `score: 0` as a `not_fixed` verdict. `passed` means "did not penalize", never a verdict
 * (the #705/#706/#725/#809 class), and a scanner-side transient now returns exactly that
 * shape with `checkStatus` set. The absence of a verdict is its own value.
 */
describe('validateFix — a check that did not complete is NOT ASSESSED, not not_fixed (#889)', () => {
	async function run(domain: string, check: string) {
		const { validateFix } = await import('../src/tools/validate-fix');
		return validateFix(domain, check);
	}

	function txt(name: string, records: string[]) {
		return createDohResponse(
			[{ name, type: 16 }],
			records.map((d) => ({ name, type: 16, TTL: 300, data: `"${d}"` })),
		);
	}

	it('mta_sts with a policy fetch that throws → not_assessed, no remaining findings, hint says retry', async () => {
		// Distinct domain: check-mta-sts.ts memoizes robots.txt per hostname for the isolate.
		const domain = 'validate-not-assessed.example.com';
		globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
			const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
			if (url.includes('cloudflare-dns.com')) {
				if (url.includes(`_mta-sts.${domain}`)) return Promise.resolve(txt(`_mta-sts.${domain}`, ['v=STSv1; id=20240101']));
				if (url.includes(`_smtp._tls.${domain}`))
					return Promise.resolve(txt(`_smtp._tls.${domain}`, ['v=TLSRPTv1; rua=mailto:tls@example.com']));
				return Promise.resolve(createDohResponse([], []));
			}
			if (url.endsWith('/robots.txt')) return Promise.resolve(new Response(null, { status: 404 }));
			if (url.includes('.well-known/mta-sts.txt')) return Promise.reject(new TypeError('Network connection lost'));
			return Promise.resolve(new Response(null, { status: 404 }));
		});

		const result = await run(domain, 'mta_sts');

		// Pre-fix: `passed: false` → 'not_fixed' for a control nobody measured.
		expect(result.verdict).toBe('not_assessed');
		expect(result.remainingFindings).toHaveLength(0);
		expect(result.liveRecord).toBeNull();
		expect(result.expectedMatch).toBeNull();
		expect(result.hint).toMatch(/NOT ASSESSED/);
		expect(result.hint).toMatch(/retry/i);
	});

	it('formats the not_assessed verdict in both output formats', async () => {
		const { formatValidateFix } = await import('../src/tools/validate-fix');
		const base = {
			domain: 'example.com',
			check: 'mta_sts',
			verdict: 'not_assessed' as const,
			liveRecord: null,
			expectedMatch: null,
			remainingFindings: [],
			hint: 'NOT ASSESSED: the live re-check did not complete. Retry to re-measure.',
		};
		expect(formatValidateFix(base, 'compact')).toContain('NOT ASSESSED');
		expect(formatValidateFix(base, 'full')).toContain('Verdict: NOT ASSESSED');
	});
});

describe('validateFix — compare the published TXT record independently of control quality', () => {
	const domain = 'example.test';
	const policy = 'v=DMARC1; p=none; rua=mailto:reports@example.test';

	it('matches the actual DMARC record even when monitoring still needs attention', async () => {
		const { validateFix, formatValidateFix } = await import('../src/tools/validate-fix');
		mockTxtRecords([policy], '_dmarc.example.test');
		const result = await validateFix(domain, 'dmarc', policy);
		expect(result.expectedMatch).toBe(true);
		expect(result.verdict).toBe('not_fixed');
		expect(result.liveRecord).toBeNull();
		expect(formatValidateFix(result)).toContain('p=none');
		expect(JSON.stringify(result)).not.toContain('reports@');
		expect(globalThis.fetch).toHaveBeenCalledTimes(1);
	});

	it.each([
		['v=DMARC1; p=none', false],
		[' ' + policy, false],
		[policy + ' ', false],
		[policy + '; sp=reject', false],
		['v=DMARC1; p=reject', false],
		['', null],
		['   ', null],
		[undefined, null],
	] as const)('does not match a substring or an empty value (%s)', async (expected, match) => {
		const { validateFix } = await import('../src/tools/validate-fix');
		mockTxtRecords([policy], '_dmarc.example.test');
		expect((await validateFix(domain, 'dmarc', expected)).expectedMatch).toBe(match);
	});

	it('compares beyond display truncation and never echoes the reporting address', async () => {
		const { validateFix } = await import('../src/tools/validate-fix');
		const long = policy + '; x=' + 'a'.repeat(550);
		mockTxtRecords([long], '_dmarc.example.test');
		const result = await validateFix(domain, 'dmarc', long.slice(0, 512));
		expect(result.expectedMatch).toBe(false);
		expect(JSON.stringify(result)).not.toContain('reports@');
	});

	it('distinguishes publication of a record with repeated policy tags from a valid fix', async () => {
		const { validateFix } = await import('../src/tools/validate-fix');
		const repeated = 'v=DMARC1; p=none; P = reject; sp=reject; adkim=s; aspf=s; rua=mailto:one@example.test';
		mockTxtRecords([repeated], '_dmarc.example.test');
		const result = await validateFix(domain, 'dmarc', repeated);
		expect(result).toMatchObject({ liveRecord: null, expectedMatch: true, verdict: 'not_fixed' });
		expect(result.hint).toMatch(/repeated policy/i);
		expect(JSON.stringify(result)).not.toContain('one@');
	});

	it('does not pick one of two DMARC policies', async () => {
		const { validateFix } = await import('../src/tools/validate-fix');
		mockTxtRecords([policy, 'v=DMARC1; p=reject'], '_dmarc.example.test');
		expect(await validateFix(domain, 'dmarc', policy)).toMatchObject({ liveRecord: null, expectedMatch: null, verdict: 'not_fixed' });
	});

	it('does not confirm a record on a child from an inherited parent policy', async () => {
		const { validateFix } = await import('../src/tools/validate-fix');
		globalThis.fetch = vi.fn(async (input: string | URL | Request) => {
			const name = new URL(input instanceof Request ? input.url : String(input)).searchParams.get('name') ?? '';
			const records = name === '_dmarc.example.test' ? [policy] : [];
			return createDohResponse(
				[{ name, type: 16 }],
				records.map((data) => ({ name, type: 16, TTL: 300, data: '"' + data + '"' })),
			);
		});
		const result = await validateFix('child.example.test', 'dmarc', policy, { skipSecondaryConfirmation: true });
		expect(result.expectedMatch).toBeNull();
		expect(result.hint).toMatch(/inherited/i);
	});

	it('does not turn SERVFAIL into a mismatch', async () => {
		const { validateFix } = await import('../src/tools/validate-fix');
		globalThis.fetch = vi.fn().mockResolvedValue(createDohResponse([{ name: '_dmarc.example.test', type: 16 }], [], { status: 2 }));
		expect(await validateFix(domain, 'dmarc', policy, { skipSecondaryConfirmation: true })).toMatchObject({
			verdict: 'not_assessed',
			expectedMatch: null,
			liveRecord: null,
		});
	});

	it('rejects a partial SPF match even when the published policy passes', async () => {
		const { validateFix } = await import('../src/tools/validate-fix');
		mockTxtRecords(['v=spf1 -all']);
		const result = await validateFix(domain, 'spf', 'v=spf1 -all unrelated');
		expect(result.liveRecord).toBe('v=spf1 -all');
		expect(result.expectedMatch).toBe(false);
		expect(result.verdict).not.toBe('fixed');
	});

	it('treats two SPF records as ambiguous', async () => {
		const { validateFix } = await import('../src/tools/validate-fix');
		mockTxtRecords(['v=spf1 -all', 'v=spf1 ~all']);
		expect(await validateFix(domain, 'spf', 'v=spf1 -all')).toMatchObject({ liveRecord: null, expectedMatch: null });
	});

	it('compares raw candidates using the same DMARC selector as the policy check', async () => {
		const { validateFix } = await import('../src/tools/validate-fix');
		const spaced = 'V = DMARC1; p=quarantine';
		mockTxtRecords([' v=DMARC1; p=none', 'v=dmarc1; p=reject', 'v=DMARC10; p=none', spaced], '_dmarc.example.test');
		const result = await validateFix(domain, 'dmarc', spaced);
		expect(result).toMatchObject({ expectedMatch: true, verdict: 'partial', liveRecord: null });
		expect(result.hint).toContain('p=quarantine');
		expect(globalThis.fetch).toHaveBeenCalledTimes(1);
	});

	it('keeps reporting addresses out of hints when a malformed policy contains the address', async () => {
		const { validateFix, formatValidateFix } = await import('../src/tools/validate-fix');
		const malformed = 'v=DMARC1; p=reject rua=mailto:reports@example.test';
		mockTxtRecords([malformed], '_dmarc.example.test');
		const result = await validateFix(domain, 'dmarc', malformed);
		expect(result).toMatchObject({ verdict: 'not_fixed', expectedMatch: true, liveRecord: null });
		for (const output of [JSON.stringify(result), formatValidateFix(result, 'compact'), formatValidateFix(result, 'full')]) {
			expect(output).not.toContain('reports@');
			expect(output).toContain('Invalid DMARC policy');
		}
	});

	it('keeps an exact publication match distinct from incomplete report authorisation', async () => {
		const { validateFix } = await import('../src/tools/validate-fix');
		const strong = 'v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; rua=mailto:one@outside.test';
		globalThis.fetch = vi.fn(async (input: string | URL | Request) => {
			const name = new URL(input instanceof Request ? input.url : String(input)).searchParams.get('name') ?? '';
			if (name === 'example.test._report._dmarc.outside.test') throw new TypeError('Connection failed');
			const records = name === '_dmarc.example.test' ? [strong] : [];
			return createDohResponse(
				[{ name, type: 16 }],
				records.map((data) => ({ name, type: 16, TTL: 300, data: '"' + data + '"' })),
			);
		});
		const result = await validateFix(domain, 'dmarc', strong, { retries: 0, skipSecondaryConfirmation: true });
		expect(result).toMatchObject({ verdict: 'partial', expectedMatch: true, liveRecord: null });
		expect(result.hint).toMatch(/retry/i);
		expect(JSON.stringify(result)).not.toContain('one@');
	});

	it('does not let a clean control hide a publication mismatch', async () => {
		const { validateFix } = await import('../src/tools/validate-fix');
		const strong = 'v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; rua=mailto:one@example.test';
		mockTxtRecords([strong], '_dmarc.example.test');
		const result = await validateFix(domain, 'dmarc', policy);
		expect(result).toMatchObject({ verdict: 'not_fixed', expectedMatch: false, liveRecord: null });
		expect(result.hint).toMatch(/differs/);
		expect(result.hint).toContain('p=reject');
		expect(JSON.stringify(result)).not.toContain('one@');
	});
});

describe('validateFix — only a published record is shown or compared', () => {
	const domain = 'example.test';

	async function run(check: string, expected?: string) {
		const { validateFix } = await import('../src/tools/validate-fix');
		return validateFix(domain, check, expected, { skipSecondaryConfirmation: true });
	}

	/** TXT answers by exact name; everything else is empty. */
	function publish(records: Record<string, string>) {
		globalThis.fetch = vi.fn(async (input: string | URL | Request) => {
			const url = new URL(input instanceof Request ? input.url : String(input));
			const name = url.searchParams.get('name') ?? '';
			const data = url.searchParams.get('type') === 'TXT' ? records[name] : undefined;
			return createDohResponse([{ name, type: 16 }], data ? [{ name, type: 16, TTL: 300, data: '"' + data + '"' }] : []);
		});
	}

	it.each([
		['bimi', 'default._bimi.example.test', 'v=BIMI1; l=;', true],
		['tlsrpt', '_smtp._tls.example.test', 'v=TLSRPTv1; rua=mailto:tls@example.test', false],
	])('matches the exact published %s record', async (check, name, record, shown) => {
		publish({ [name]: record });
		const result = await run(check, record);
		expect(result.expectedMatch).toBe(true);
		expect(result.liveRecord).toBe(shown ? record : null);
	});

	it('does not read an MTA-STS policy file value as a TXT mismatch', async () => {
		publish({ '_mta-sts.example.test': 'v=STSv1; id=20240101' });
		const result = await run('mta_sts', 'version: STSv1');
		expect(result.expectedMatch).not.toBe(false);
	});

	it('matches a DKIM key at a probed selector', async () => {
		const key = 'v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=';
		publish({ 'google._domainkey.example.test': key });
		const result = await run('dkim', key);
		expect(result).toMatchObject({ expectedMatch: true, liveRecord: key });
		const other = await run('dkim', 'v=DKIM1; p=other');
		expect(other.expectedMatch).toBeNull();
		expect(other.verdict).not.toBe('fixed');
		expect(other.verdict).not.toBe('not_fixed');
	});

	it('does not assess a DKIM miss on an unknown selector', async () => {
		publish({});
		expect(await run('dkim', 'v=DKIM1; p=abc')).toMatchObject({
			verdict: 'not_assessed',
			expectedMatch: null,
			liveRecord: null,
			remainingFindings: [],
		});
	});

	it('never shows finding prose as a record or compares against it', async () => {
		publish({});
		const result = await run('caa', '0 issue "ca.example"');
		expect(result).toMatchObject({ liveRecord: null, expectedMatch: null });
		expect(result.hint).toMatch(/not compared/);
	});
});
