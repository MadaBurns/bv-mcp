// SPDX-License-Identifier: BUSL-1.1

import { afterEach, beforeEach, describe, it, expect, vi } from 'vitest';
import { checkDKIM } from '../../checks/check-dkim';
import { COMMON_DKIM_SELECTORS, WILDCARD_PROBE_SELECTOR } from '../../checks/dkim-selectors';
import { buildCheckResult, createFinding } from '../../check-utils';
import { applySilentDomainDkimApplicability } from '../../scoring/mail-applicability';
import type { DNSQueryFunction } from '../../types';

function createMockDNS(records: Record<string, string[]>): DNSQueryFunction {
	return vi.fn(async (domain: string, _type: string) => {
		return records[domain] ?? [];
	});
}

/**
 * Build a DNS mock supporting both TXT and CNAME queries.
 * - `txt[name]` returns TXT records for that name.
 * - `cname[name]` returns the CNAME target for that name when type === 'CNAME'.
 *   TXT queries for a CNAME-owning name will return the TXT of the resolved target.
 */
function createCnameAwareDNS(txt: Record<string, string[]>, cname: Record<string, string>): DNSQueryFunction {
	function resolveTxt(name: string, depth = 0): string[] {
		if (depth > 5) return [];
		if (cname[name] !== undefined) return resolveTxt(cname[name], depth + 1);
		return txt[name] ?? [];
	}
	return vi.fn(async (domain: string, type: string) => {
		if (type === 'CNAME') {
			return cname[domain] !== undefined ? [cname[domain]] : [];
		}
		return resolveTxt(domain);
	});
}

describe('checkDKIM', () => {
	it('returns high when no DKIM records found among selectors', async () => {
		const queryDNS = createMockDNS({});
		const result = await checkDKIM('example.com', queryDNS);
		expect(result.category).toBe('dkim');
		expect(result.findings.some((f) => f.title === 'No DKIM records found among tested selectors')).toBe(true);
		expect(result.findings[0].severity).toBe('high');
	});

	it('detects DKIM record with specific selector', async () => {
		const queryDNS = createMockDNS({
			'myselector._domainkey.example.com': ['v=DKIM1; k=rsa; p=' + 'A'.repeat(600)],
		});
		const result = await checkDKIM('example.com', queryDNS, { selector: 'myselector' });
		expect(result.findings.some((f) => f.title === 'DKIM configured')).toBe(true);
	});

	it('flags revoked DKIM key', async () => {
		const queryDNS = createMockDNS({
			'default._domainkey.example.com': ['v=DKIM1; p=;'],
		});
		const result = await checkDKIM('example.com', queryDNS);
		// Single revoked key = high finding
		expect(result.findings.some((f) => f.title.includes('Revoked DKIM key'))).toBe(true);
	});

	// A DKIM record is only evidence of a signing key if it carries one. RFC 6376 §3.6.1
	// makes `p=` required, so a record that omits it cannot verify a signature — yet the
	// tag reader returns `undefined` for an absent tag and `''` for an empty one, and the
	// old `isRevoked = publicKey === ''` test credited the absent case as a valid key.
	// A stale `v=DKIM1; t=y` left behind by a half-finished rotation therefore scored a
	// confident 100 (or 95 with the testing-mode finding).
	describe('key records without key material (absent p=)', () => {
		it('grades an absent p= tag as a deficiency instead of crediting it as a valid key', async () => {
			const result = await checkDKIM('example.com', createMockDNS({ 'sel._domainkey.example.com': ['v=DKIM1; t=y'] }), {
				selector: 'sel',
			});
			const finding = result.findings.find((f) => f.title === 'DKIM key record has no public key: sel');
			expect(finding?.severity).toBe('high');
			expect(result.score).toBeLessThan(80);
		});

		it('rates it exactly like a revoked key, alone and alongside a healthy selector', async () => {
			const keyless = await checkDKIM('example.com', createMockDNS({ 'sel._domainkey.example.com': ['v=DKIM1'] }), {
				selector: 'sel',
			});
			const revoked = await checkDKIM('example.com', createMockDNS({ 'sel._domainkey.example.com': ['v=DKIM1; p='] }), {
				selector: 'sel',
			});
			expect(keyless.findings.map((f) => f.severity)).toEqual(revoked.findings.map((f) => f.severity));

			const [s1, s2] = COMMON_DKIM_SELECTORS;
			const healthyKey = 'v=DKIM1; p=' + 'A'.repeat(400);
			const mixed = (second: string) =>
				checkDKIM(
					'example.com',
					createMockDNS({ [`${s1}._domainkey.example.com`]: [healthyKey], [`${s2}._domainkey.example.com`]: [second] }),
				);
			const mixedKeyless = await mixed('v=DKIM1; p=');
			const mixedRevoked = await mixed('v=DKIM1; p=;');
			expect(mixedKeyless.findings.find((f) => f.title.startsWith('Revoked DKIM key:'))?.severity).toBe('medium');
			expect(mixedRevoked.findings.find((f) => f.title.startsWith('Revoked DKIM key:'))?.severity).toBe('medium');
		});

		it('aggregates all-keyless probes with an accurate count instead of claiming zero revoked keys', async () => {
			const [s1, s2] = COMMON_DKIM_SELECTORS;
			const result = await checkDKIM(
				'example.com',
				createMockDNS({
					[`${s1}._domainkey.example.com`]: ['v=DKIM1'],
					[`${s2}._domainkey.example.com`]: ['v=DKIM1'],
				}),
			);
			const aggregate = result.findings.find((f) => f.title === 'DKIM keys revoked');
			expect(aggregate).toBeDefined();
			expect(aggregate?.detail).toContain('All 2 observed');
			// The per-selector findings it replaces are gone, so the defect is counted once.
			expect(result.findings.filter((f) => f.title.startsWith('DKIM key record has no public key:'))).toHaveLength(0);
		});
	});

	// The key-type scan used to be a bare `/k=/i` over the raw record. Base64 key material
	// ending in `k==` therefore matched, and the check reported the padding as a declared
	// key type — inventing a medium "Unknown DKIM key type: =" finding on a healthy key.
	describe('k= tag parsing is anchored to the tag, not the substring', () => {
		it('does not read base64 padding as a key type', async () => {
			const keyless = await checkDKIM(
				'example.com',
				createMockDNS({ 'sel._domainkey.example.com': [`v=DKIM1; p=${'A'.repeat(349)}k==`] }),
				{
					selector: 'sel',
				},
			);
			const control = await checkDKIM(
				'example.com',
				createMockDNS({ 'sel._domainkey.example.com': [`v=DKIM1; p=${'A'.repeat(349)}Q==`] }),
				{
					selector: 'sel',
				},
			);
			expect(keyless.findings.some((f) => f.title.startsWith('Unknown DKIM key type'))).toBe(false);
			expect(keyless.score).toBe(control.score);
			expect(keyless.score).toBe(100);
		});

		it('still reports a genuinely unknown k= value', async () => {
			const result = await checkDKIM(
				'example.com',
				createMockDNS({ 'sel._domainkey.example.com': [`v=DKIM1; k=dsa; p=${'A'.repeat(400)}`] }),
				{
					selector: 'sel',
				},
			);
			expect(result.findings.some((f) => f.title === 'Unknown DKIM key type: dsa')).toBe(true);
		});
	});

	it('detects ed25519 key type', async () => {
		const queryDNS = createMockDNS({
			'default._domainkey.example.com': ['v=DKIM1; k=ed25519; p=AAAA'],
		});
		const result = await checkDKIM('example.com', queryDNS);
		expect(result.findings.some((f) => f.title.includes('Ed25519'))).toBe(true);
	});

	it('flags testing mode', async () => {
		const queryDNS = createMockDNS({
			'default._domainkey.example.com': ['v=DKIM1; k=rsa; t=y; p=' + 'A'.repeat(400)],
		});
		const result = await checkDKIM('example.com', queryDNS);
		expect(result.findings.some((f) => f.title.includes('testing mode'))).toBe(true);
	});

	it('detects Cloudflare Email Routing DKIM selector (cf2024-1)', async () => {
		const queryDNS = createMockDNS({
			'cf2024-1._domainkey.example.com': ['v=DKIM1; k=rsa; p=' + 'A'.repeat(600)],
		});
		const result = await checkDKIM('example.com', queryDNS);
		expect(result.findings.some((f) => f.title === 'DKIM configured')).toBe(true);
	});

	// Defect D — probe list expansion (proton.me + other major providers)

	it('detects DKIM on proton.me protonmail selector', async () => {
		const queryDNS = createMockDNS({
			'protonmail._domainkey.proton.me': ['v=DKIM1; k=rsa; p=' + 'A'.repeat(600)],
		});
		const result = await checkDKIM('proton.me', queryDNS);
		expect(result.findings.some((f) => f.title === 'DKIM configured')).toBe(true);
		const configured = result.findings.find((f) => f.title === 'DKIM configured');
		expect(configured?.metadata?.selectorsFound).toContain('protonmail');
	});

	it('detects DKIM on proton.me protonmail2 selector', async () => {
		const queryDNS = createMockDNS({
			'protonmail2._domainkey.proton.me': ['v=DKIM1; k=rsa; p=' + 'A'.repeat(600)],
		});
		const result = await checkDKIM('proton.me', queryDNS);
		const configured = result.findings.find((f) => f.title === 'DKIM configured');
		expect(configured).toBeDefined();
		expect(configured?.metadata?.selectorsFound).toContain('protonmail2');
	});

	it('detects DKIM on proton.me protonmail3 selector', async () => {
		const queryDNS = createMockDNS({
			'protonmail3._domainkey.proton.me': ['v=DKIM1; k=rsa; p=' + 'A'.repeat(600)],
		});
		const result = await checkDKIM('proton.me', queryDNS);
		const configured = result.findings.find((f) => f.title === 'DKIM configured');
		expect(configured).toBeDefined();
		expect(configured?.metadata?.selectorsFound).toContain('protonmail3');
	});

	it('probe list includes Mandrill, MailerSend, SparkPost and Klaviyo selectors', async () => {
		// We can't introspect the constant directly without importing it; instead,
		// verify each selector resolves a TXT to a 'DKIM configured' finding.
		const cases: Array<{ selector: string }> = [
			{ selector: 'mandrill' },
			{ selector: 'mte1' }, // MailerSend
			{ selector: 'scph1220' }, // SparkPost
			{ selector: 'dkim2' }, // Klaviyo / generic secondary
		];
		for (const c of cases) {
			const queryDNS = createMockDNS({
				[`${c.selector}._domainkey.example.com`]: ['v=DKIM1; k=rsa; p=' + 'A'.repeat(600)],
			});
			const result = await checkDKIM('example.com', queryDNS);
			const configured = result.findings.find((f) => f.title === 'DKIM configured');
			expect(configured, `expected configured finding for selector ${c.selector}`).toBeDefined();
			expect(configured?.metadata?.selectorsFound).toContain(c.selector);
		}
	});

	// Defect E — score floor on probe miss

	it('caps score at 50 when no selectors found (HIGH finding self-consistency)', async () => {
		const queryDNS = createMockDNS({});
		const result = await checkDKIM('example.com', queryDNS);
		expect(result.findings[0].severity).toBe('high');
		expect(result.score).toBeLessThanOrEqual(50);
	});

	it('does not cap score when at least one selector resolves', async () => {
		const queryDNS = createMockDNS({
			'google._domainkey.example.com': ['v=DKIM1; k=rsa; p=' + 'A'.repeat(600)],
		});
		const result = await checkDKIM('example.com', queryDNS);
		// Strong key, no findings beyond info → score should stay at 100
		expect(result.score).toBe(100);
	});

	// Defect F — CNAME-to-SaaS attribution

	it('attributes SendGrid CNAME delegation in finding metadata', async () => {
		const queryDNS = createCnameAwareDNS(
			{
				's1.domainkey.u2680008.wl009.sendgrid.net': [
					// SendGrid's real-world record: no v=DKIM1, with t=s
					'k=rsa; t=s; p=' + 'A'.repeat(600),
				],
			},
			{
				's1._domainkey.example.com': 's1.domainkey.u2680008.wl009.sendgrid.net',
			},
		);
		const result = await checkDKIM('example.com', queryDNS);
		// Should still find the selector
		const configured = result.findings.find((f) => f.title === 'DKIM configured');
		expect(configured).toBeDefined();
		expect(configured?.metadata?.selectorsFound).toContain('s1');
		// Missing v= should be reported but attributed
		const versionFinding = result.findings.find((f) => /version tag|missing.*v=/i.test(f.title));
		expect(versionFinding).toBeDefined();
		// Downgrade severity from medium → info when CNAME-delegated
		expect(versionFinding?.severity).toBe('info');
		// Attribution metadata
		expect(versionFinding?.metadata?.delegatedTo).toBe('SendGrid');
	});

	it('rates CNAME-delegated 1024-bit RSA medium and directs remediation to the provider', async () => {
		// 1024-bit RSA key (~150-230 chars)
		const legacyKey =
			'MIGfMA0GCSqGSIb3DQEBAQUFAAOCDg8AMIIBCgKCAQEA1234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012';
		const queryDNS = createCnameAwareDNS(
			{
				's2.domainkey.u2680008.wl009.sendgrid.net': [`v=DKIM1; k=rsa; p=${legacyKey}`],
			},
			{
				's2._domainkey.example.com': 's2.domainkey.u2680008.wl009.sendgrid.net',
			},
		);
		const result = await checkDKIM('example.com', queryDNS);
		const legacyFinding = result.findings.find((f) => /Legacy RSA key/i.test(f.title));
		expect(legacyFinding).toBeDefined();
		// The same medium key-size rating applies to TXT and CNAME; ownership changes the advice.
		expect(legacyFinding?.severity).toBe('medium');
		expect(legacyFinding?.metadata?.delegatedTo).toBe('SendGrid');
	});

	it('rates TXT-hosted 1024-bit RSA medium with provider-aware advice', async () => {
		const legacyKey =
			'MIGfMA0GCSqGSIb3DQEBAQUFAAOCDg8AMIIBCgKCAQEA1234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012';
		const queryDNS = createMockDNS({
			'google._domainkey.example.com': [`v=DKIM1; k=rsa; p=${legacyKey}`],
		});
		const result = await checkDKIM('example.com', queryDNS);
		const legacyFinding = result.findings.find((f) => /Legacy RSA key/i.test(f.title));
		expect(legacyFinding).toBeDefined();
		expect(legacyFinding?.severity).toBe('medium');
		expect(legacyFinding?.metadata?.delegatedTo).toBeUndefined();
	});

	it('attributes Mailgun CNAME delegation', async () => {
		// Target measured live on mailgun.com, 2026-08-06: mg._domainkey CNAMEs to
		// dkim.mailgun.NET. The previous fixture used a fabricated `mailo._mailgun.org`
		// — the label there is `_mailgun`, so it only ever matched because the pattern
		// was an unanchored suffix. Both were corrected together.
		const queryDNS = createCnameAwareDNS(
			{
				'dkim.mailgun.net': ['k=rsa; p=' + 'A'.repeat(600)],
			},
			{
				'mg._domainkey.example.com': 'dkim.mailgun.net',
			},
		);
		const result = await checkDKIM('example.com', queryDNS);
		const versionFinding = result.findings.find((f) => /version tag|missing.*v=/i.test(f.title));
		expect(versionFinding).toBeDefined();
		expect(versionFinding?.metadata?.delegatedTo).toBe('Mailgun');
		expect(versionFinding?.severity).toBe('info');
	});

	it('attributes Postmark CNAME delegation', async () => {
		const queryDNS = createCnameAwareDNS(
			{
				'pm._domainkey.pm.mtasv.net': ['k=rsa; p=' + 'A'.repeat(600)],
			},
			{
				'pm._domainkey.example.com': 'pm._domainkey.pm.mtasv.net',
			},
		);
		const result = await checkDKIM('example.com', queryDNS);
		const versionFinding = result.findings.find((f) => /version tag|missing.*v=/i.test(f.title));
		expect(versionFinding).toBeDefined();
		expect(versionFinding?.metadata?.delegatedTo).toBe('Postmark');
	});

	it('attributes Mailchimp CNAME delegation', async () => {
		const queryDNS = createCnameAwareDNS(
			{
				'k1.dkim.mcsv.net': ['k=rsa; p=' + 'A'.repeat(600)],
			},
			{
				'k1._domainkey.example.com': 'k1.dkim.mcsv.net',
			},
		);
		const result = await checkDKIM('example.com', queryDNS);
		const versionFinding = result.findings.find((f) => /version tag|missing.*v=/i.test(f.title));
		expect(versionFinding).toBeDefined();
		expect(versionFinding?.metadata?.delegatedTo).toBe('Mailchimp');
	});

	// ── #948: a thrown selector probe is not "no record published" ──────────
	describe('unmeasured selector probes (#948)', () => {
		it('abstains when EVERY selector probe throws', async () => {
			const queryDNS: DNSQueryFunction = vi.fn(async () => {
				throw new Error('SERVFAIL');
			});
			const result = await checkDKIM('example.com', queryDNS);
			expect(result.checkStatus).toBe('error');
			expect(result.score).toBe(0);
			expect(result.passed).toBe(false);
			expect(result.partial).toBe(true);
			expect(result.findings).toHaveLength(1);
			expect(result.findings[0].severity).toBe('info');
			expect(result.findings[0].title).toBe('DKIM not assessed — every selector probe failed');
			expect(result.findings[0].metadata?.inconclusive).toBe(true);
			expect(result.findings[0].metadata?.errorKind).toBe('dns_error');
			// #638 law: nothing was measured, so nothing may be claimed absent.
			expect(result.findings[0].metadata?.missingControl).toBeUndefined();
			expect((result.findings[0].metadata?.selectorsUnmeasured as string[]).length).toBeGreaterThan(1);
		});

		it('abstains when the single explicit selector probe throws', async () => {
			const queryDNS: DNSQueryFunction = vi.fn(async () => {
				throw new Error('SERVFAIL');
			});
			const result = await checkDKIM('example.com', queryDNS, { selector: 'myselector' });
			expect(result.checkStatus).toBe('error');
			expect(result.findings[0].metadata?.selectorsUnmeasured).toEqual(['myselector']);
		});

		it('still emits the high finding when only SOME probes throw, narrowed to what answered', async () => {
			const queryDNS: DNSQueryFunction = vi.fn(async (name: string) => {
				if (name.startsWith('default.')) throw new Error('SERVFAIL');
				return [];
			});
			const result = await checkDKIM('example.com', queryDNS);
			expect(result.checkStatus).toBeUndefined();
			const notFound = result.findings.find((f) => f.title === 'No DKIM records found among tested selectors');
			expect(notFound).toBeDefined();
			expect(notFound?.severity).toBe('high');
			expect(result.score).toBe(50);
			expect(notFound?.metadata?.selectorsUnmeasured).toEqual(['default']);
			expect(notFound?.metadata?.selectorsChecked).not.toContain('default');
			expect((notFound?.metadata?.selectorsChecked as string[]).length).toBeGreaterThan(1);
		});

		it('returns a completed result when a key is found despite sibling probe failures', async () => {
			const queryDNS: DNSQueryFunction = vi.fn(async (name: string, type: string) => {
				if (name === 'google._domainkey.example.com' && type !== 'CNAME') {
					return ['v=DKIM1; k=rsa; p=' + 'A'.repeat(600)];
				}
				throw new Error('SERVFAIL');
			});
			const result = await checkDKIM('example.com', queryDNS);
			// Positive evidence is monotone: a discovered key cannot be invalidated by an
			// unmeasured sibling, so the result stays measured and scored.
			expect(result.checkStatus).toBeUndefined();
			expect(result.findings.some((f) => f.title === 'DKIM configured')).toBe(true);
		});
	});

	// ── A wildcard `*._domainkey` with an empty p= is ONE record, not one per probed name ──
	describe('wildcard revocation record', () => {
		const REVOKED = 'v=DKIM1; p=';
		const VALID = 'v=DKIM1; k=rsa; p=' + 'A'.repeat(600);
		const TRUNCATED = 'v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA' + 'A'.repeat(100);
		const at = (selector: string) => `${selector}._domainkey.example.com`;
		/** Any made-up selector name: the first one or the one used for the second lookup. */
		const isMadeUp = (name: string) => name.startsWith('wildcard-probe-');

		type ProbeOutcome = 'wildcard' | 'empty' | 'throws' | 'servfail';

		/**
		 * Zone with explicit selectors plus a wildcard; `probe` overrides what the made-up names return,
		 * for the first `times` lookups of them only.
		 */
		function zone(explicit: Record<string, string[]>, wildcard: string[], probe: ProbeOutcome = 'wildcard', times = Infinity) {
			let probed = 0;
			const answer = (name: string, type: string): { records: string[]; rcode?: number } => {
				if (type !== 'TXT') return { records: [], rcode: 0 };
				if (isMadeUp(name) && probe !== 'wildcard' && ++probed <= times) {
					if (probe === 'throws') throw new Error('timeout');
					return { records: [], rcode: probe === 'servfail' ? 2 : 0 };
				}
				return { records: explicit[name] ?? wildcard, rcode: 0 };
			};
			const spy = vi.fn(async (name: string, type: string) => answer(name, type).records);
			return Object.assign(spy, { withRcode: vi.fn(async (name: string, type: string) => answer(name, type)) });
		}
		const namesQueried = (queryDNS: ReturnType<typeof zone>) =>
			[...queryDNS.mock.calls, ...queryDNS.withRcode.mock.calls].map(([name]) => name);
		const probesSent = (queryDNS: ReturnType<typeof zone>) => namesQueried(queryDNS).filter(isMadeUp);
		const revokedEntry = (selector: string) => ({ selector, status: 'not-assessed', reason: 'revoked' });
		const validEntry = (selector: string) => ({ selector, status: 'assessed', keyType: 'rsa', bits: 4096 });

		it('reports one info finding when a real key sits beside the wildcard', async () => {
			const result = await checkDKIM('example.com', zone({ [at('s1')]: [VALID] }, [REVOKED]));

			expect(result.findings.map((f) => [f.severity, f.title])).toEqual([
				['info', 'Wildcard DKIM revocation record'],
				['info', 'DKIM configured'],
			]);
			const [wildcard, configured] = result.findings;
			expect(wildcard.detail).toContain('wildcard DKIM record under _domainkey.example.com has an empty p= tag');
			expect(wildcard.metadata).toMatchObject({ wildcardRevocation: true, detectionMethod: 'selector-probing' });
			expect(wildcard.metadata).not.toHaveProperty('missingControl');
			expect(configured.detail).toBe('DKIM records found for selectors: s1');
			expect(configured.metadata?.selectorsFound).toEqual(['s1']);
			expect(result.metadata).toEqual({ dkimKeys: [validEntry('s1')], wildcardRevocation: true });
			expect(result.score).toBe(100);
			expect(result.controlPresent).toBe(true);
		});

		it('keeps the findings of selectors the wildcard does not explain', async () => {
			const result = await checkDKIM(
				'example.com',
				zone({ [at('s1')]: [VALID], [at('k1')]: ['v=DKIM1'], [at('k2')]: ['v=DKIM1; p=; t=y'] }, [REVOKED]),
			);
			expect(result.findings.map((f) => [f.severity, f.title])).toEqual([
				['medium', 'DKIM key record has no public key: k1'],
				['medium', 'Revoked DKIM key: k2'],
				['low', 'DKIM in testing mode: k2'],
				['info', 'Wildcard DKIM revocation record'],
			]);
			expect(result.metadata?.dkimKeys).toEqual([
				{ selector: 'k1', status: 'not-assessed', reason: 'no-key-material' },
				validEntry('s1'),
				revokedEntry('k2'),
			]);
		});

		it('keeps one high finding, reworded, when no selector has a working key', async () => {
			const result = await checkDKIM('example.com', zone({}, [REVOKED]));

			expect(result.findings.map((f) => [f.severity, f.title])).toEqual([['high', 'DKIM keys revoked']]);
			expect(result.findings[0].detail).toContain('wildcard');
			expect(result.findings[0].detail).not.toContain('observed DKIM selector(s)');
			// applyProviderDkimContext rewrites any `high` finding tagged selector-probing as "not discovered".
			expect(result.findings[0].metadata).not.toHaveProperty('detectionMethod');
			expect(result.metadata).toEqual({ wildcardRevocation: true });
			// Unchanged from before the wildcard was recognised.
			expect(result.score).toBe(75);
			expect(result.passed).toBe(true);
			expect(result.controlPresent).toBe(false);
			expect(result.checkStatus).toBeUndefined();
		});

		it('folds a keyless selector into the same high finding', async () => {
			const result = await checkDKIM('example.com', zone({ [at('k1')]: ['v=DKIM1'] }, [REVOKED]));
			expect(result.findings.map((f) => [f.severity, f.title])).toEqual([['high', 'DKIM keys revoked']]);
			expect(result.findings[0].detail).toContain('wildcard');
			expect(result.metadata?.dkimKeys).toEqual([{ selector: 'k1', status: 'not-assessed', reason: 'no-key-material' }]);
			expect(result.score).toBe(75);
		});

		it('is still restated as info on a domain that neither sends nor receives mail', async () => {
			const dkim = await checkDKIM('example.com', zone({}, [REVOKED]));
			const adjusted = applySilentDomainDkimApplicability([
				buildCheckResult('mx', [createFinding('mx', 'Null MX record (RFC 7505)', 'info', 'No mail.')], false),
				buildCheckResult('spf', [createFinding('spf', 'SPF record found', 'info', 'v=spf1 -all', { noSendPolicy: true })], true),
				dkim,
			]).find((r) => r.category === 'dkim');
			expect(adjusted?.findings.map((f) => [f.severity, f.title])).toEqual([['info', 'DKIM keys revoked']]);
			expect(adjusted?.metadata).toEqual({ wildcardRevocation: true });
			expect(adjusted?.score).toBe(100);
		});

		it('adds exactly one query, and none when a selector is given', async () => {
			const probing = zone({}, []);
			await checkDKIM('example.com', probing);
			expect(namesQueried(probing)).toHaveLength(COMMON_DKIM_SELECTORS.length + 1);
			expect(probesSent(probing)).toEqual([at(WILDCARD_PROBE_SELECTOR)]);

			const explicit = zone({}, [REVOKED]);
			const result = await checkDKIM('example.com', explicit, { selector: 's1' });
			expect(new Set(namesQueried(explicit))).toEqual(new Set([at('s1')]));
			expect(result.findings.map((f) => [f.severity, f.title])).toEqual([['high', 'Revoked DKIM key: s1']]);
			expect(result.metadata).toEqual({ dkimKeys: [revokedEntry('s1')] });
		});

		it('probes valid DNS labels that are not selectors we test', async () => {
			const queryDNS = zone({}, [], 'throws');
			await checkDKIM('example.com', queryDNS);
			const labels = probesSent(queryDNS).map((name) => name.split('.')[0]);
			expect(labels).toHaveLength(2);
			for (const label of labels) {
				expect(label).toMatch(/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/);
				expect(COMMON_DKIM_SELECTORS).not.toContain(label);
			}
		});

		it('never names a made-up selector in the result', async () => {
			const zones = [
				zone({ [at('s1')]: [VALID] }, [REVOKED]),
				zone({}, [REVOKED]),
				zone({}, [VALID]),
				zone({}, []),
				zone({}, [], 'servfail'),
				zone({ [at('s1')]: [VALID] }, [REVOKED], 'throws'),
			];
			for (const queryDNS of zones) {
				const result = await checkDKIM('example.com', queryDNS);
				expect(namesQueried(queryDNS)).toContain(at(WILDCARD_PROBE_SELECTOR));
				expect(JSON.stringify(result)).not.toContain('wildcard-probe-');
			}
			const allThrow = await checkDKIM('example.com', async () => {
				throw new Error('timeout');
			});
			expect(allThrow.checkStatus).toBe('error');
			expect(JSON.stringify(allThrow)).not.toContain('wildcard-probe-');
		});

		// Expected values below were captured from the check before the extra probe existed.
		describe.each<ProbeOutcome>(['empty', 'throws', 'servfail'])('made-up probe %s: result is unchanged', (probe) => {
			it('all explicit selectors revoked', async () => {
				const result = await checkDKIM('example.com', zone({ [at('s1')]: [REVOKED], [at('s2')]: [REVOKED] }, [], probe));
				expect(result.findings).toEqual([
					{
						category: 'dkim',
						title: 'DKIM keys revoked',
						severity: 'high',
						detail:
							'All 2 observed DKIM selector(s) publish keys that cannot verify a signature — an empty p= tag (revoked) or no p= tag at all. Other unprobed selectors may still be active; confirm the selectors used by current senders.',
						metadata: { confidence: 'deterministic' },
					},
				]);
				expect(result.metadata).toEqual({ dkimKeys: [revokedEntry('s1'), revokedEntry('s2')] });
				expect([result.score, result.passed, result.controlPresent, result.checkStatus]).toEqual([75, true, false, undefined]);
			});

			it('one selector revoked and one valid', async () => {
				const result = await checkDKIM('example.com', zone({ [at('s1')]: [VALID], [at('s2')]: [REVOKED] }, [], probe));
				expect(result.findings).toEqual([
					{
						category: 'dkim',
						title: 'Revoked DKIM key: s2',
						severity: 'medium',
						detail: 'DKIM selector "s2" has an empty public key (p=), indicating the key has been revoked.',
						metadata: { confidence: 'deterministic' },
					},
				]);
				expect(result.metadata).toEqual({ dkimKeys: [validEntry('s1'), revokedEntry('s2')] });
				expect([result.score, result.passed, result.controlPresent, result.checkStatus]).toEqual([85, true, true, undefined]);
			});
		});

		it.each([
			['a real key', [VALID]],
			['a record with no p= tag', ['v=DKIM1']],
			['a revoked and a real key together', [REVOKED, VALID]],
			['a DMARC record with an empty p=', ['v=DMARC1; p=']],
		])('leaves the result alone when the wildcard answers with %s', async (_name, wildcard) => {
			const measured = await checkDKIM('example.com', zone({}, wildcard));
			const withoutProbe = await checkDKIM('example.com', zone({}, wildcard, 'empty'));
			expect(measured).toEqual(withoutProbe);
			expect(measured.metadata).not.toHaveProperty('wildcardRevocation');
			expect(measured.metadata?.dkimKeys).toHaveLength(COMMON_DKIM_SELECTORS.length * wildcard.length);
		});

		describe.each<ProbeOutcome>(['throws', 'servfail'])('made-up probe %s once', (probe) => {
			it.each([
				['a real key beside the wildcard', { [at('s1')]: [VALID] }],
				['the wildcard alone', {}],
			])('reads the same as a good probe: %s', async (_name, explicit) => {
				const queryDNS = zone(explicit, [REVOKED], probe, 1);
				expect(await checkDKIM('example.com', queryDNS)).toEqual(await checkDKIM('example.com', zone(explicit, [REVOKED])));
				// A resolver may cache a failed answer, so the second lookup must ask for another name.
				expect(new Set(probesSent(queryDNS)).size).toBe(2);
			});
		});

		describe.each<ProbeOutcome>(['throws', 'servfail'])('made-up probe %s every time', (probe) => {
			it('abstains when a real key sits beside selectors that all read as revoked', async () => {
				const queryDNS = zone({ [at('s1')]: [VALID] }, [REVOKED], probe);
				const result = await checkDKIM('example.com', queryDNS);

				expect(result.findings.map((f) => [f.severity, f.title])).toEqual([
					['info', 'DKIM not assessed — wildcard record could not be read'],
				]);
				expect(result.findings[0].metadata).toMatchObject({ inconclusive: true, errorKind: 'dns_error' });
				expect(result.findings[0].metadata).not.toHaveProperty('missingControl');
				expect([result.checkStatus, result.verdict, result.score, result.passed, result.partial]).toEqual([
					'error',
					'not_assessed',
					0,
					false,
					true,
				]);
				// The working key was read, so the result says so. Profile detection still ignores it,
				// as it does every check that did not complete.
				expect(result.controlPresent).toBe(true);
				expect(result.metadata).toEqual({ dkimKeys: [validEntry('s1')] });
				expect(new Set(probesSent(queryDNS)).size).toBe(2);
			});

			it('keeps what was read about a sound key when it abstains', async () => {
				const ed25519 = 'v=DKIM1; k=ed25519; p=' + 'A'.repeat(43) + '=';
				const result = await checkDKIM('example.com', zone({ [at('s1')]: [ed25519] }, [REVOKED], probe));
				expect(result.checkStatus).toBe('error');
				expect(result.findings.map((f) => [f.severity, f.title])).toEqual([
					['info', 'Ed25519 key detected: s1'],
					['info', 'DKIM not assessed — wildcard record could not be read'],
				]);
			});

			it.each([
				['a weak key', ['v=DKIM1; k=rsa; p=' + 'A'.repeat(100)]],
				['a truncated key', [TRUNCATED]],
				['a key in testing mode', [`${VALID}; t=y`]],
			])('scores %s the same as with a good probe', async (_name, record) => {
				const good = await checkDKIM('example.com', zone({ [at('s1')]: record }, [REVOKED]));
				const result = await checkDKIM('example.com', zone({ [at('s1')]: record }, [REVOKED], probe));
				const flagged = good.findings.filter((f) => f.severity !== 'info');

				expect(flagged.length).toBeGreaterThan(0);
				expect(result.findings.slice(0, -1)).toEqual(flagged);
				expect(result.findings.at(-1)).toMatchObject({ severity: 'info', title: 'Wildcard DKIM record could not be read' });
				expect(result.findings.at(-1)?.detail).not.toContain('None of the selectors tried has a working key');
				expect([result.score, result.passed, result.controlPresent, result.checkStatus]).toEqual([
					good.score,
					good.passed,
					true,
					undefined,
				]);
				expect(result.partial).toBe(true);
				expect(result.metadata?.dkimKeys).toEqual(good.metadata?.dkimKeys);
			});

			it('still abstains when a few selectors have an answer of their own', async () => {
				const own = { [at('s1')]: [VALID], [at('selector1')]: [], [at('selector2')]: [] };
				const result = await checkDKIM('example.com', zone(own, [REVOKED], probe));
				expect(result.checkStatus).toBe('error');
			});

			it('keeps the verdict and says so when no selector has a working key', async () => {
				const good = await checkDKIM('example.com', zone({}, [REVOKED]));
				const result = await checkDKIM('example.com', zone({}, [REVOKED], probe));

				expect(result.findings.map((f) => [f.severity, f.title])).toEqual([
					['high', 'DKIM keys revoked'],
					['info', 'Wildcard DKIM record could not be read'],
				]);
				expect(result.findings[1].metadata).toMatchObject({ inconclusive: true, errorKind: 'dns_error' });
				expect([result.score, result.passed, result.controlPresent, result.checkStatus]).toEqual([
					good.score,
					good.passed,
					good.controlPresent,
					undefined,
				]);
				expect(result.partial).toBe(true);
			});

			it('leaves a truncated key beside empty selectors alone', async () => {
				const truncated = { [at('s1')]: [TRUNCATED] };
				const result = await checkDKIM('example.com', zone(truncated, [], probe));
				expect(result.findings.map((f) => f.title)).toEqual(['Malformed DKIM key: s1']);
				expect(result).toEqual(await checkDKIM('example.com', zone(truncated, [])));
			});
		});

		describe('second lookup timing', () => {
			beforeEach(() => void vi.useFakeTimers());
			afterEach(() => void vi.useRealTimers());

			const after = <T>(ms: number, settle: () => T) =>
				new Promise<T>((resolve, reject) =>
					setTimeout(() => {
						try {
							resolve(settle());
						} catch (err) {
							reject(err);
						}
					}, ms),
				);
			const fail = (): string[] => {
				throw new Error('timeout');
			};
			const revoked = () => [REVOKED];

			/** A lookup that settles after `ms`, or fails at the timeout it was given, as a real resolver does. */
			type Lookup = (ms: number, settle: () => string[]) => Promise<string[]>;

			/**
			 * Run the check with a 5000 ms timeout, handing each made-up lookup to `probe`. Selectors answer
			 * after `selectorMs`. Reports when the check settled and when each made-up lookup was sent.
			 */
			async function run(probe: (attempt: number, lookup: Lookup) => Promise<string[]>, selectorMs = 0) {
				const start = Date.now();
				const sentAt: number[] = [];
				let settledAt = -1;
				let timersLeft = -1;
				const queryDNS: DNSQueryFunction = async (name, type, options) => {
					if (type !== 'TXT') return [];
					if (isMadeUp(name)) {
						const timeout = options?.timeout ?? 0;
						return probe(sentAt.push(Date.now() - start), (ms, settle) => (ms > timeout ? after(timeout, fail) : after(ms, settle)));
					}
					if (selectorMs > 0) await after(selectorMs, () => undefined);
					return name === at('s1') ? [VALID] : [REVOKED];
				};
				const pending = checkDKIM('example.com', queryDNS, { timeout: 5000 }).then((result) => {
					settledAt = Date.now() - start;
					timersLeft = vi.getTimerCount();
					return result;
				});
				// Runs on past the end, so a lookup left behind that rejects late would surface here.
				await vi.advanceTimersByTimeAsync(20_000);
				return { result: await pending, sentAt, settledAt, timersLeft };
			}

			it.each([2600, 4900])('counts a first answer that takes %i ms', async (ms) => {
				const { result, settledAt } = await run((attempt, lookup) => (attempt === 1 ? lookup(ms, revoked) : lookup(5000, fail)));
				expect(result.metadata?.wildcardRevocation).toBe(true);
				expect(result.score).toBe(100);
				expect(settledAt).toBe(ms);
			});

			it('sends one lookup when the first answers before halfway', async () => {
				const { result, sentAt, timersLeft } = await run((_attempt, lookup) => lookup(2400, revoked));
				expect(result.metadata?.wildcardRevocation).toBe(true);
				expect(sentAt).toEqual([0]);
				expect(timersLeft).toBe(0);
			});

			it('sends the second at once when the first fails', async () => {
				const { result, sentAt, settledAt } = await run((attempt, lookup) => lookup(100, attempt === 1 ? fail : revoked));
				expect(result.metadata?.wildcardRevocation).toBe(true);
				expect(sentAt).toEqual([0, 100]);
				expect(settledAt).toBe(200);
			});

			it('sends the second halfway through a first that hangs, and takes its answer', async () => {
				const { result, sentAt, settledAt } = await run((attempt, lookup) => (attempt === 1 ? lookup(60_000, fail) : lookup(100, revoked)));
				expect(result.metadata?.wildcardRevocation).toBe(true);
				expect(sentAt).toEqual([0, 2500]);
				expect(settledAt).toBe(2600);
			});

			it('waits for a slow first answer when the second fails', async () => {
				const { result, settledAt } = await run((attempt, lookup) => (attempt === 1 ? lookup(4000, revoked) : lookup(100, fail)));
				expect(result.metadata?.wildcardRevocation).toBe(true);
				expect(settledAt).toBe(4000);
			});

			it.each([
				['time out', (_attempt: number, lookup: Lookup) => lookup(60_000, fail)],
				['never settle', () => new Promise<string[]>(() => {})],
			])('gives up inside the timeout when both %s', async (_name, probe) => {
				const { result, sentAt, settledAt } = await run(probe);
				expect(result.checkStatus).toBe('error');
				expect(sentAt).toEqual([0, 2500]);
				expect(settledAt).toBeLessThan(5000);
			});

			it('does not give up while the selector lookups are still running', async () => {
				// Lookups can wait in the caller's queue, so all of them may outlast the timeout they were given.
				const { result, settledAt } = await run(() => after(5500, revoked), 5600);
				expect(result.metadata?.wildcardRevocation).toBe(true);
				expect(settledAt).toBe(5600);
			});
		});
	});
});
