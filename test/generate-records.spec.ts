// SPDX-License-Identifier: BUSL-1.1

import { describe, it, expect, afterEach } from 'vitest';
import { vi } from 'vitest';
import type { GeneratedRecord } from '../src/tools/generate-records';
import { setupFetchMock, createDohResponse } from './helpers/dns-mock';

const { restore } = setupFetchMock();

afterEach(() => restore());

function mockTxtRecords(records: string[], domain = 'example.com') {
	globalThis.fetch = vi.fn().mockImplementation((url: string | URL) => {
		const u = new URL(typeof url === 'string' ? url : url.toString());
		const name = u.searchParams.get('name') ?? '';
		// The DoH transport sends the record type by NAME (e.g. "TXT", "MX"), not number.
		const typeName = (u.searchParams.get('type') ?? '').toUpperCase();
		const TYPE_CODE: Record<string, number> = { TXT: 16, MX: 15, DNSKEY: 48, DS: 43 };
		const typeCode = TYPE_CODE[typeName] ?? 0;

		if (typeName === 'TXT') {
			// Return records only for the matching domain
			if (name === domain || name === `_dmarc.${domain}` || name === `_mta-sts.${domain}`) {
				const data = records
					.filter((r) => {
						if (name.startsWith('_dmarc.') && r.startsWith('v=DMARC1')) return true;
						if (name.startsWith('_mta-sts.') && r.startsWith('v=STSv1')) return true;
						if (name === domain && r.startsWith('v=spf1')) return true;
						return false;
					})
					.map((d) => ({ name, type: 16, TTL: 300, data: `"${d}"` }));
				return Promise.resolve(createDohResponse([{ name, type: typeCode }], data));
			}
		}
		// MX — a single Google-Workspace-style exchange for the apex domain.
		if (typeName === 'MX' && name === domain) {
			return Promise.resolve(createDohResponse([{ name, type: typeCode }], [
				{ name, type: 15, TTL: 300, data: '10 mail.example.com.' },
			]));
		}
		return Promise.resolve(createDohResponse([{ name, type: typeCode }], []));
	});
}

describe('generateSpfRecord', () => {
	async function run(domain = 'example.com', providers?: string[]) {
		const { generateSpfRecord } = await import('../src/tools/generate-records');
		return generateSpfRecord(domain, providers);
	}

	it('generates a valid SPF record with -all', async () => {
		mockTxtRecords(['v=spf1 include:_spf.google.com ~all']);
		const record = await run();
		expect(record.recordType).toBe('TXT');
		expect(record.name).toBe('example.com');
		expect(record.value).toContain('v=spf1');
		expect(record.value).toContain('-all');
		// Detected include must be preserved.
		expect(record.value).toContain('include:_spf.google.com');
	});

	it('preserves ALL authorizing mechanisms from the live record (ip4, a, mx, include)', async () => {
		// A rich, healthy -all record: dropping the ip4 blocks would hard-fail mail.
		mockTxtRecords([
			'v=spf1 ip4:203.0.113.0/24 ip4:198.51.100.7 a mx include:_spf.google.com include:mailgun.org -all',
		]);
		const record = await run();
		expect(record.value).toContain('ip4:203.0.113.0/24');
		expect(record.value).toContain('ip4:198.51.100.7');
		expect(record.value).toContain(' a ');
		expect(record.value).toContain(' mx ');
		expect(record.value).toContain('include:_spf.google.com');
		expect(record.value).toContain('include:mailgun.org');
		expect(record.value.endsWith('-all')).toBe(true);
		// No double spaces.
		expect(record.value).not.toMatch(/ {2}/);
	});

	it('REFUSES to emit a bare "v=spf1 -all" when no senders detected and none provided', async () => {
		// Domain has no SPF record and caller passes no providers.
		mockTxtRecords([]);
		const record = await run();
		// Must NOT be the mail-breaking bare hard-fail.
		expect(record.value).not.toBe('v=spf1 -all');
		expect(record.value).not.toBe('v=spf1  -all');
		expect(record.value).toContain('?all'); // neutral, non-breaking placeholder
		expect(record.warnings.length).toBeGreaterThan(0);
		expect(record.warnings.join(' ')).toMatch(/REJECT ALL mail|no.*senders.*detected/i);
	});

	it.each([
		['times out', () => Promise.reject(new Error('DNS timeout'))],
		['answers SERVFAIL', () => Promise.resolve(createDohResponse([], [], { status: 2 }))],
	])('gives no record when the SPF lookup %s, even with providers supplied', async (_label, answer) => {
		globalThis.fetch = vi.fn().mockImplementation(answer);
		const { formatGeneratedRecord } = await import('../src/tools/generate-records');
		const record = await run('example.com', ['google']);
		expect(record.value).toBe('');
		expect(record.warnings.join(' ')).toMatch(/could not be read/i);
		expect(formatGeneratedRecord(record, 'compact')).not.toContain('v=spf1');
	});

	it.each([
		['v=spf1 ip4:192.0.2.1 include:_spf.google.com', 'MS=ms123', 'v=spf1 ip4:192.0.2.1 include:_spf.google.com -all'],
		['v=spf1 redirect=_spf.google.com', 'google-site-verification=abc', 'v=spf1 redirect=_spf.google.com'],
	])('takes no text from another TXT record (%s)', async (spf, other, expected) => {
		globalThis.fetch = vi.fn().mockImplementation(() =>
			Promise.resolve(
				createDohResponse(
					[],
					[spf, other].map((data) => ({ name: 'example.com', type: 16, TTL: 300, data: `"${data}"` })),
				),
			),
		);
		expect((await run()).value).toBe(expected);
	});

	it('gives no record when the domain publishes two SPF records', async () => {
		mockTxtRecords(['v=spf1 ip4:192.0.2.1 -all', 'v=spf1 include:_spf.google.com -all']);
		const record = await run();
		expect(record.value).toBe('');
		expect(record.warnings.join(' ')).toMatch(/2 SPF records/);
	});

	it('keeps a no-send policy and does not say the record is missing', async () => {
		mockTxtRecords(['v=spf1 -all']);
		const record = await run();
		expect(record.value).toBe('v=spf1 -all');
		expect(record.warnings).toEqual([]);
		expect(record.instructions.join(' ')).toMatch(/sends no mail/i);
		expect(record.instructions.join(' ')).not.toMatch(/no existing SPF record/i);
	});

	it.each([
		['v=spf1 -all redirect=_old.example.net', 'v=spf1 -all'],
		['v=spf1 ip4:192.0.2.1 -all redirect=_old.example.net', 'v=spf1 ip4:192.0.2.1 -all'],
	])('leaves an ignored redirect out (%s)', async (spf, expected) => {
		mockTxtRecords([spf]);
		const record = await run();
		expect(record.value).toBe(expected);
		expect(record.warnings.join(' ')).toContain('redirect=_old.example.net');
	});

	it.each([
		['v=spf1 ipv4:192.0.2.1 include:_spf.google.com -all', 'ipv4:192.0.2.1'],
		['v=spf1 ip4:203.0.113.300 mx -all', 'ip4:203.0.113.300'],
		['v=spf1 redirect=_a.example.net redirect=_b.example.net', 'redirect=_b.example.net'],
		['v=spf1 mx exist:%{i}._spf.example.net -all', 'exist:%{i}._spf.example.net'],
		['v=spf1 mx a:192.0.2.1 -all', 'a:192.0.2.1'],
		// A term outside ASCII is not repeated in the warning.
		['v=spf1 mx include:spf.prot\u00e9ction.example -all', 'has a syntax error. Correct each term'],
	])('gives no record when the current one has a syntax error (%s)', async (spf, term) => {
		mockTxtRecords([spf]);
		const record = await run('example.com', ['google']);
		expect(record.value).toBe('');
		expect(record.warnings.join(' ')).toContain(term);
	});

	it('does not switch on a term that receivers never reached', async () => {
		mockTxtRecords(['v=spf1 mx -all ip4:0.0.0.0/0']);
		const record = await run();
		expect(record.value).toBe('v=spf1 mx -all');
		expect(record.warnings.join(' ')).toContain('Left out ip4:0.0.0.0/0');
	});

	it('keeps a no-send policy when the only sender comes after "-all"', async () => {
		mockTxtRecords(['v=spf1 -all ip4:0.0.0.0/0']);
		expect((await run()).value).toBe('v=spf1 -all');
	});

	it.each([
		['v=spf1 mx include=_spf.google.com -all', 'include=_spf.google.com'],
		['v=spf1 mx include:spf<b.example.com -all', '1 term(s)'],
	])('says so when it leaves out a term before "all" (%s)', async (spf, named) => {
		mockTxtRecords([spf]);
		const record = await run();
		expect(record.value).toBe('v=spf1 mx -all');
		expect(record.warnings.join(' ')).toContain('cannot carry over');
		expect(record.warnings.join(' ')).toContain(named);
	});

	it('names a left-out term when there is no draft either', async () => {
		mockTxtRecords(['v=spf1 ~all include:_spf.google.com']);
		const record = await run();
		expect(record.value).toBe('');
		expect(record.warnings.join(' ')).toContain('Left out include:_spf.google.com');
	});

	it.each(['include:_spf.google.com', 'include:_SPF.Google.com'])('does not call %s left out when it was requested as a provider', async (term) => {
		mockTxtRecords([`v=spf1 mx -all ${term}`]);
		const record = await run('example.com', ['google']);
		expect(record.value).toBe('v=spf1 mx include:_spf.google.com -all');
		expect(record.warnings.join(' ')).not.toContain('Left out');
	});

	it('does not say that a refused range can send', async () => {
		mockTxtRecords(['v=spf1 ip4:192.0.2.1 -ip4:0.0.0.0/0 -all']);
		expect((await run()).warnings.join(' ')).not.toMatch(/very large range/);
	});

	it('warns about a very broad range that it keeps', async () => {
		mockTxtRecords(['v=spf1 ip4:0.0.0.0/0 -all']);
		const record = await run();
		expect(record.value).toBe('v=spf1 ip4:0.0.0.0/0 -all');
		expect(record.warnings.join(' ')).toMatch(/very large range/);
	});

	it.each(['~all', '?all', '+all'])('warns that %s becomes -all', async (all) => {
		mockTxtRecords([`v=spf1 ip4:192.0.2.1 ${all}`]);
		const record = await run();
		expect(record.value).toBe('v=spf1 ip4:192.0.2.1 -all');
		expect(record.warnings.join(' ')).toContain(`ends in "${all}"`);
	});

	it('gives no record, and does not say none exists, when the current record names no sender', async () => {
		mockTxtRecords(['v=spf1 ~all']);
		const record = await run();
		expect(record.value).toBe('');
		expect(record.warnings.join(' ')).toMatch(/current SPF record names no sender/i);
	});

	it('never emits a double space', async () => {
		mockTxtRecords(['v=spf1 include:_spf.google.com -all']);
		const record = await run();
		expect(record.value).not.toMatch(/ {2}/);
	});

	it('includes specified providers (in addition to detected senders)', async () => {
		mockTxtRecords(['v=spf1 ~all']);
		const record = await run('example.com', ['google', 'sendgrid']);
		expect(record.value).toContain('include:_spf.google.com');
		expect(record.value).toContain('include:sendgrid.net');
	});

	it('warns about unknown providers', async () => {
		// Existing sender present so we still produce a usable record.
		mockTxtRecords(['v=spf1 ip4:198.51.100.7 -all']);
		const record = await run('example.com', ['unknown-provider']);
		expect(record.warnings.length).toBeGreaterThan(0);
		expect(record.warnings.some((w) => w.includes('Unknown provider'))).toBe(true);
	});

	it('accepts raw include domains', async () => {
		mockTxtRecords(['v=spf1 -all']);
		const record = await run('example.com', ['custom.mailer.com']);
		expect(record.value).toContain('include:custom.mailer.com');
	});

	it('does not append -all when the record uses a redirect modifier', async () => {
		mockTxtRecords(['v=spf1 redirect=_spf.example.net']);
		const record = await run();
		expect(record.value).toContain('redirect=_spf.example.net');
		expect(record.value).not.toContain('-all');
	});

	it('includes instructions', async () => {
		mockTxtRecords(['v=spf1 include:_spf.google.com -all']);
		const record = await run();
		expect(record.instructions.length).toBeGreaterThan(0);
		expect(record.instructions.some((i) => i.includes('TXT'))).toBe(true);
	});
});

describe('generateDmarcRecord', () => {
	async function run(domain = 'example.com', policy?: 'none' | 'quarantine' | 'reject', ruaEmail?: string) {
		const { generateDmarcRecord } = await import('../src/tools/generate-records');
		return generateDmarcRecord(domain, policy, ruaEmail);
	}

	it('generates DMARC record with reject policy by default', async () => {
		mockTxtRecords(['v=DMARC1; p=none']);
		const record = await run();
		expect(record.recordType).toBe('TXT');
		expect(record.name).toBe('_dmarc.example.com');
		expect(record.value).toContain('v=DMARC1');
		expect(record.value).toContain('p=reject');
	});

	it('uses specified policy', async () => {
		mockTxtRecords(['v=DMARC1; p=none']);
		const record = await run('example.com', 'quarantine');
		expect(record.value).toContain('p=quarantine');
	});

	it('uses custom report email', async () => {
		mockTxtRecords(['v=DMARC1; p=none']);
		const record = await run('example.com', undefined, 'reports@monitoring.example.com');
		expect(record.value).toContain('mailto:reports@monitoring.example.com');
	});

	it('defaults report email to dmarc-reports@domain', async () => {
		mockTxtRecords(['v=DMARC1; p=none']);
		const record = await run();
		expect(record.value).toContain('mailto:dmarc-reports@example.com');
	});

	it('generates relaxed alignment, never strict, for an unknown sending topology (#842)', async () => {
		// A generated record is paste-ready, and this tool knows nothing about who
		// sends for the domain. Strict alignment narrows each mechanism to an exact
		// domain match, so a sender whose return-path sits on a subdomain — most
		// ESP-relayed mail — loses its SPF leg entirely and rests on DKIM alone.
		// Measured on our own domain (#842): every ESP-sent message failed SPF
		// alignment under `aspf=s`, and 21 legitimate messages were rejected on the
		// occasions DKIM also failed. Relaxed is the RFC 7489 default and still
		// requires an organizational-domain match.
		mockTxtRecords(['v=DMARC1; p=none']);
		const record = await run();
		expect(record.value).not.toContain('aspf=s');
		expect(record.value).not.toContain('adkim=s');
		expect(record.value).toContain('aspf=r');
		expect(record.value).toContain('adkim=r');
	});

	it('warns that strict alignment is an opt-in hardening to verify first (#842)', async () => {
		mockTxtRecords(['v=DMARC1; p=none']);
		const record = await run();
		const warnings = (record.warnings ?? []).join(' ');
		expect(warnings).toMatch(/strict alignment/i);
		expect(warnings).toMatch(/aggregate report/i);
	});

	it('states the strict-alignment cost as lost redundancy, not a conjunctive requirement', async () => {
		// DMARC passes when EITHER SPF or DKIM passes and aligns; strict mode narrows
		// each mechanism's comparison independently. Saying strict "requires" both the
		// return-path AND the DKIM d= to match overstates it — a sender with an aligned
		// DKIM still passes under aspf=s. The real cost is the lost leg, which is what
		// #842 measured: SPF alignment gone, then a DKIM hiccup becomes a rejection.
		mockTxtRecords(['v=DMARC1; p=none']);
		const record = await run();
		const warnings = (record.warnings ?? []).join(' ');
		expect(warnings).toMatch(/either SPF or DKIM/i);
		expect(warnings).not.toMatch(/requires every authorized sender/i);
	});

	it('does not infer active monitoring or guarantee delivery from p=none', async () => {
		mockTxtRecords([]);
		const record = await run('example.com', 'none');
		expect(record.warnings.join(' ')).toMatch(/no enforcement/i);
		expect(record.warnings.join(' ')).toMatch(/receiv.*aggregate reports/i);
		expect(record.warnings.join(' ')).not.toMatch(/monitoring only|will not be rejected/i);
	});

	it.each(['none', 'quarantine', 'reject'] as const)('creates a reviewed %s draft without obsolete percentage tags', async (policy) => {
		mockTxtRecords(['v=DMARC1; p=none; rua=mailto:internal@example.com']);
		const record = await run('example.com', policy);
		expect(record.value).toContain('p=' + policy);
		expect(JSON.stringify(record)).not.toMatch(/pct=|internal@example\.com|sends suspicious emails/i);
		expect(record.warnings.join(' ')).toMatch(/preserve/i);
		expect(record.warnings.join(' ')).toMatch(/legitimate sender/i);
	});

	it.each([
		['ambiguous', ['v=DMARC1; p=none', 'v=DMARC1; p=reject'], 'example.com'],
		['inherited', ['v=DMARC1; p=reject; sp=none'], 'child.example.com'],
		['internally conflicting', ['v=DMARC1; p=reject; p=none'], 'example.com'],
		['identically repeated', ['v=DMARC1; p=reject; P = reject'], 'example.com'],
		['unmeasured', [], 'example.com'],
	] as const)('withholds a replacement for an %s DMARC policy', async (label, records, domain) => {
		if (label === 'unmeasured') {
			globalThis.fetch = vi.fn().mockImplementation(() => Promise.resolve(createDohResponse([], [], { status: 2 })));
		} else mockTxtRecords([...records]);
		const { formatGeneratedRecord } = await import('../src/tools/generate-records');
		const record = await run(domain);
		expect(record.value).toBe('');
		expect(record.instructions).toEqual([]);
		for (const mode of ['compact', 'full'] as const) {
			const text = formatGeneratedRecord(record, mode);
			expect(text).toMatch(/before.*change/i);
			expect(text).not.toMatch(/v=DMARC1|Publish the following|Value:/i);
		}
	});

	it('withholds a draft for partial DMARC evidence despite a recognised local policy', async () => {
		const { readDmarcForDraft } = await import('../src/tools/generate-records');
		const outcome = readDmarcForDraft({
			category: 'dmarc',
			recordPresent: true,
			passed: true,
			score: 100,
			findings: [],
			metadata: { dmarcPolicy: 'reject', dmarcInheritedFromParent: false },
			partial: true,
		});
		expect(outcome).toMatchObject({ policy: 'unknown', hold: expect.stringMatching(/retry/i) });
	});

	it('uses the complete local answer once, without treating sp, np or p= inside a value as a second policy', async () => {
		mockTxtRecords(['v=DMARC1; p=none; sp=reject; np=reject; x=' + 'a'.repeat(520) + 'p=none']);
		expect((await run()).value).toContain('p=reject');
		expect(globalThis.fetch).toHaveBeenCalledTimes(1);
	});

	it('includes subdomain policy', async () => {
		mockTxtRecords([]);
		const record = await run('example.com', 'reject');
		expect(record.value).toContain('sp=reject');
	});
});

describe('rua_email output-injection hardening', () => {
	// P2 / OWASP A03 / LLM02 Insecure Output Handling. DMARC tags are
	// semicolon-separated, so an unvalidated rua_email can inject extra tags
	// (e.g. "a@b.com; p=none; ruf=mailto:attacker@evil.com") that silently weaken
	// policy or redirect forensic reports in a copy-paste-ready DNS record.

	describe('Zod schema (GenerateArgs)', () => {
		async function parse(rua_email: string) {
			const { GenerateArgs } = await import('../src/schemas/tool-args');
			return GenerateArgs.safeParse({ artifact: 'dmarc_record', domain: 'example.com', rua_email });
		}

		it('rejects a semicolon tag-injection payload', async () => {
			const result = await parse('a@b.com; p=none; ruf=mailto:attacker@evil.com');
			expect(result.success).toBe(false);
		});

		it('rejects a control-character payload', async () => {
			const result = await parse('a@b.com\x00\x01');
			expect(result.success).toBe(false);
		});

		it('rejects a whitespace/comma payload', async () => {
			expect((await parse('a b@c.com')).success).toBe(false);
			expect((await parse('a@b.com,evil@x.com')).success).toBe(false);
		});

		it('accepts a legitimate report email', async () => {
			const result = await parse('dmarc@example.com');
			expect(result.success).toBe(true);
		});
	});

	describe('generateDmarcRecord interpolation site (defense-in-depth)', () => {
		async function run(ruaEmail: string) {
			const { generateDmarcRecord } = await import('../src/tools/generate-records');
			return generateDmarcRecord('example.com', undefined, ruaEmail);
		}

		it('does not let an injected payload reach the record value', async () => {
			mockTxtRecords(['v=DMARC1; p=none']);
			const record = await run('a@b.com; p=none; ruf=mailto:attacker@evil.com');
			// Injected tags / attacker email must NOT appear in the copy-paste record.
			expect(record.value).not.toContain('ruf=');
			expect(record.value).not.toContain('attacker@evil.com');
			expect(record.value).not.toContain('a@b.com');
			// Exactly one rua tag, and it must be the safe default.
			expect(record.value.match(/rua=/g)?.length ?? 0).toBe(1);
			expect(record.value).toContain('rua=mailto:dmarc-reports@example.com');
			// The intended policy is preserved; injected p=none must not survive.
			expect(record.value).toContain('p=reject');
			expect(record.warnings.length).toBeGreaterThan(0);
		});

		it('keeps a control-character payload out of the record value', async () => {
			mockTxtRecords(['v=DMARC1; p=none']);
			const record = await run('a@b.com\x00');
			expect(record.value).not.toContain('a@b.com');
			expect(record.value).toContain('rua=mailto:dmarc-reports@example.com');
		});

		it('still uses a legitimate report email verbatim', async () => {
			mockTxtRecords(['v=DMARC1; p=none']);
			const record = await run('reports@monitoring.example.com');
			expect(record.value).toContain('rua=mailto:reports@monitoring.example.com');
			expect(record.warnings.some((w) => w.toLowerCase().includes('rua') || w.toLowerCase().includes('report email'))).toBe(false);
		});
	});
});

describe('generateDkimConfig', () => {
	async function run(domain = 'example.com', provider?: string) {
		const { generateDkimConfig } = await import('../src/tools/generate-records');
		return generateDkimConfig(domain, provider);
	}

	it('returns generic instructions when no provider specified', async () => {
		const record = await run();
		expect(record.recordType).toBe('TXT');
		expect(record.name).toContain('_domainkey.example.com');
		expect(record.warnings.some((w) => w.includes('No email provider'))).toBe(true);
	});

	it('returns Google-specific instructions', async () => {
		const record = await run('example.com', 'google');
		expect(record.name).toContain('google._domainkey');
		expect(record.instructions.some((i) => i.includes('Google Admin'))).toBe(true);
	});

	it('returns Microsoft-specific instructions', async () => {
		const record = await run('example.com', 'microsoft');
		expect(record.name).toContain('selector1._domainkey');
		expect(record.instructions.some((i) => i.includes('Microsoft 365'))).toBe(true);
	});

	it('includes domain in instructions', async () => {
		const record = await run('mysite.org');
		expect(record.name).toContain('mysite.org');
	});
});

describe('generateMtaStsPolicy', () => {
	async function run(domain = 'example.com', mxHosts?: string[]) {
		const { generateMtaStsPolicy } = await import('../src/tools/generate-records');
		return generateMtaStsPolicy(domain, mxHosts);
	}

	it('generates MTA-STS TXT record', async () => {
		mockTxtRecords([]);
		const record = await run('example.com', ['mail.example.com']);
		expect(record.recordType).toBe('MTA-STS');
		expect(record.name).toBe('_mta-sts.example.com');
		expect(record.value).toContain('v=STSv1');
		expect(record.value).toContain('id=');
	});

	it('includes MX hosts in policy content', async () => {
		mockTxtRecords([]);
		const record = await run('example.com', ['mx1.example.com', 'mx2.example.com']);
		const policyContent = record.instructions.join('\n');
		expect(policyContent).toContain('mx: mx1.example.com');
		expect(policyContent).toContain('mx: mx2.example.com');
	});

	it('auto-detects MX from DNS when mx_hosts is omitted', async () => {
		// Default mock returns MX "10 mail.example.com." for type 15 queries.
		mockTxtRecords([]);
		const record = await run('example.com');
		const policyContent = record.instructions.join('\n');
		expect(policyContent).toContain('mx: mail.example.com');
		// Must NOT have warned or used the placeholder when MX is genuinely present.
		expect(record.warnings.some((w) => w.includes('No MX hosts'))).toBe(false);
		expect(policyContent).not.toContain('mx: mail.example.com\nmx: '); // no placeholder appended
	});

	it('warns only when the domain genuinely has no MX', async () => {
		// Mock: empty TXT AND empty MX (type 15 returns no answers).
		globalThis.fetch = vi.fn().mockImplementation((url: string | URL) => {
			const u = new URL(typeof url === 'string' ? url : url.toString());
			const name = u.searchParams.get('name') ?? '';
			const type = Number(u.searchParams.get('type') ?? '0');
			return Promise.resolve(createDohResponse([{ name, type }], []));
		});
		const record = await run('example.com');
		expect(record.warnings.some((w) => w.includes('no MX records') || w.includes('No MX hosts'))).toBe(true);
	});

	it('includes hosting instructions', async () => {
		mockTxtRecords([]);
		const record = await run('example.com', ['mail.example.com']);
		const text = record.instructions.join('\n');
		expect(text).toContain('mta-sts.example.com');
		expect(text).toContain('.well-known/mta-sts.txt');
	});
});

describe('formatGeneratedRecord', () => {
	it('formats a record as readable text', async () => {
		const { formatGeneratedRecord } = await import('../src/tools/generate-records');
		const text = formatGeneratedRecord({
			recordType: 'TXT',
			name: 'example.com',
			value: 'v=spf1 -all',
			warnings: ['Test warning'],
			instructions: ['Step 1', 'Step 2'],
		});
		expect(text).toContain('Generated TXT Record');
		expect(text).toContain('example.com');
		expect(text).toContain('v=spf1 -all');
		expect(text).toContain('Test warning');
		expect(text).toContain('Step 1');
	});

	it('compact mode omits instructions but keeps warnings', async () => {
		const { formatGeneratedRecord } = await import('../src/tools/generate-records');
		const record: GeneratedRecord = {
			recordType: 'TXT',
			name: 'example.com',
			value: 'v=spf1 -all',
			warnings: ['Test warning'],
			instructions: ['Step 1', 'Step 2'],
		};
		const compact = formatGeneratedRecord(record, 'compact');
		const full = formatGeneratedRecord(record, 'full');
		expect(compact.length).toBeLessThan(full.length);
		expect(compact).toContain('v=spf1 -all');
		expect(compact).toContain('Test warning');
		expect(compact).not.toContain('Step 1');
		expect(compact).not.toContain('Instructions');
		expect(compact).not.toContain('#');
	});
});
