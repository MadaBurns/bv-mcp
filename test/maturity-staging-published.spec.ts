// SPDX-License-Identifier: BUSL-1.1

/**
 * The maturity stage and its next step must match what the domain has published.
 * Every email check below is REAL check output, so titles and metadata are the
 * ones production emits.
 */

import { describe, expect, it, vi } from 'vitest';
import { checkBIMI, checkDMARC, checkSPF, checkSSL } from '@blackveil/dns-checks';
import { computeMaturityStage } from '../src/tools/scan/maturity-staging';
import { buildCheckResult, createFinding } from '../src/lib/scoring';
import type { CheckCategory, CheckResult } from '../src/lib/scoring';

const DOMAIN = 'example.com';

/** TXT stub: answers for the names given, NODATA elsewhere. */
function txt(zone: Record<string, string[]>) {
	return vi.fn(async (name: string) => zone[name] ?? []);
}

const spf = (record: string) => checkSPF(DOMAIN, txt({ [DOMAIN]: [record] }));
const dmarc = (record: string) => checkDMARC(DOMAIN, txt({ [`_dmarc.${DOMAIN}`]: [record] }));

function bimi(svg: string): Promise<CheckResult> {
	const zone = txt({
		[`default._bimi.${DOMAIN}`]: [`v=BIMI1; l=https://${DOMAIN}/logo.svg`],
		[`_dmarc.${DOMAIN}`]: ['v=DMARC1; p=reject'],
	});
	const fetchFn = async () => new Response(svg, { headers: { 'content-type': 'image/svg+xml' } });
	return checkBIMI(DOMAIN, zone, { fetchFn });
}

function inEffect(category: CheckCategory): CheckResult {
	return buildCheckResult(category, [createFinding(category, `${category} configured`, 'info', 'ok')], true, true);
}

describe('p=none with aggregate reports', () => {
	it('stages Monitoring (stage 2)', async () => {
		const stage = computeMaturityStage([await spf('v=spf1 -all'), await dmarc('v=DMARC1; p=none; rua=mailto:r@example.com')]);
		expect(stage).toMatchObject({ stage: 2, label: 'Monitoring' });
	});

	it('does not ask for DKIM once a selector was found', async () => {
		const stage = computeMaturityStage([
			await spf('v=spf1 -all'),
			await dmarc('v=DMARC1; p=none; rua=mailto:r@example.com'),
			inEffect('dkim'),
		]);
		expect(stage.nextStep).not.toContain('DKIM');
	});

	it('does not ask for reporting when an invalid policy already has it', async () => {
		const stage = computeMaturityStage([await spf('v=spf1 -all'), await dmarc('v=DMARC1; p=banana; rua=mailto:r@example.com')]);
		expect(stage.stage).toBe(1);
		expect(stage.nextStep).not.toContain('rua=');
	});
});

/** An unanswered lookup, in the shape the scan gives it. */
function unmeasured(category: CheckCategory): CheckResult {
	const finding = createFinding(category, 'DNS query failed', 'high', 'timeout', { errorKind: 'dns_error' });
	return { ...buildCheckResult(category, [finding]), score: 0, passed: false, checkStatus: 'error', partial: true };
}

describe('open SPF earns no credit', () => {
	it.each(['v=spf1 +all', 'v=spf1 redirect=_spf.example.net', 'v=spf1 ip4:0.0.0.0/0 -all'])('mail ladder: %s with DMARC p=reject stays at stage 0', async (record) => {
		const spfCheck = await checkSPF(DOMAIN, txt({ [DOMAIN]: [record], '_spf.example.net': ['v=spf1 +all'] }));
		const stage = computeMaturityStage([spfCheck, await dmarc('v=DMARC1; p=reject')]);
		expect(stage.stage).toBe(0);
		expect(stage.nextStep).toContain('-all');
		expect(stage.nextStep).not.toContain('publish');
	});

	it.each([
		['an include', 'v=spf1 include:_spf.example.net -all'],
		['a redirect', 'v=spf1 redirect=_spf.example.net'],
	])('says to remove %s that lets anyone send, on both ladders', async (_label, record) => {
		const spfCheck = await checkSPF(DOMAIN, txt({ [DOMAIN]: [record], '_spf.example.net': ['v=spf1 +all'] }));
		const mail = computeMaturityStage([spfCheck, await dmarc('v=DMARC1; p=reject')]);
		expect(mail.stage).toBe(0);
		expect(mail.nextStep).toMatch(/^Remove the SPF include or redirect/);

		const web = computeMaturityStage([inEffect('ssl'), inEffect('dnssec'), spfCheck, await dmarc('v=DMARC1; p=reject')], 'web_only');
		expect(web.stage).toBe(2);
		expect(web.nextStep).toMatch(/remove the SPF include or redirect/i);
	});

	it('mail ladder: a direct +all beside an include without SPF still earns no credit', async () => {
		const stage = computeMaturityStage([await spf('v=spf1 include:none.example.net +all'), await dmarc('v=DMARC1; p=reject')]);
		expect(stage.stage).toBe(0);
		expect(stage.nextStep).toContain('Replace the permissive SPF "all" term');
	});

	it('mail ladder: a redirect to +all that receivers reject as an error is not read as open', async () => {
		const zone = { [DOMAIN]: ['v=spf1 redirect=_spf.example.net'], '_spf.example.net': ['v=spf1 ip4:nonsense +all'] };
		const stage = computeMaturityStage([await checkSPF(DOMAIN, txt(zone)), await dmarc('v=DMARC1; p=reject')]);
		expect(stage.description).not.toContain('any server');
	});

	it('mail ladder: a neutral ?all keeps the credit DMARC p=reject earns', async () => {
		const stage = computeMaturityStage([await spf('v=spf1 ?all'), await dmarc('v=DMARC1; p=reject')]);
		expect(stage.stage).toBe(3);
	});

	it('web-only ladder: a neutral ?all counts only with DMARC p=reject', async () => {
		const base = [inEffect('ssl'), inEffect('dnssec'), await spf('v=spf1 ?all')];
		expect(computeMaturityStage(base, 'web_only').stage).toBe(2);
		expect(computeMaturityStage([...base, await dmarc('v=DMARC1; p=reject')], 'web_only').stage).toBeGreaterThanOrEqual(3);
	});

	it('web-only ladder: does not ask for a record whose lookup failed', async () => {
		const stage = computeMaturityStage([inEffect('ssl'), inEffect('dnssec'), unmeasured('spf'), unmeasured('dmarc')], 'web_only');
		expect(stage.stage).toBe(2);
		expect(stage.description).toContain('SPF and DMARC lookup did not complete');
		expect(stage.nextStep).toMatch(/^Re-scan/);
	});

	it('web-only ladder: gives no anti-spoof credit', async () => {
		const stage = computeMaturityStage([inEffect('ssl'), inEffect('dnssec'), await spf('v=spf1 +all')], 'web_only');
		expect(stage.stage).toBe(2);
		expect(stage.nextStep).not.toContain('DNSSEC');
		expect(stage.nextStep).not.toContain('publish SPF');
	});

	it('names only the missing record at stage 0', async () => {
		const stage = computeMaturityStage([await spf('v=spf1 -all'), await checkDMARC(DOMAIN, txt({}))]);
		expect(stage.stage).toBe(0);
		expect(stage.nextStep).toContain('DMARC');
		expect(stage.nextStep).not.toContain('SPF');
	});
});

describe('BIMI', () => {
	const enforcing = async () => [await spf('v=spf1 -all'), await dmarc('v=DMARC1; p=reject'), inEffect('dnssec')];

	it('counts a validated logo toward stage 4', async () => {
		const stage = computeMaturityStage([...(await enforcing()), await bimi('<svg baseProfile="tiny-ps"></svg>')]);
		expect(stage.stage).toBe(4);
	});

	it('asks to fix, not add, a published record whose logo fails validation', async () => {
		const stage = computeMaturityStage([...(await enforcing()), await bimi('<svg></svg>')]);
		expect(stage.stage).toBe(3);
		expect(stage.nextStep).toBe('Add MTA-STS and fix the published BIMI to reach full hardening.');
	});

	it('next step leaves out what is already in effect', async () => {
		const stage = computeMaturityStage([...(await enforcing())]);
		expect(stage.nextStep).toBe('Add MTA-STS and BIMI to reach full hardening.');
	});
});

describe('web-only HSTS comes from the HTTPS probe', () => {
	const ssl = (headers: Record<string, string>) =>
		checkSSL(DOMAIN, async (url: string) =>
			url.startsWith('http://')
				? new Response(null, { status: 301, headers: { location: `https://${DOMAIN}/` } })
				: new Response(null, { status: 200, headers }),
		);

	it('counts a published header and never asks to add it again', async () => {
		const probe = await ssl({ 'strict-transport-security': 'max-age=31536000; includeSubDomains' });
		const stage = computeMaturityStage([probe, inEffect('dnssec'), await spf('v=spf1 -all')], 'web_only');
		expect(stage.stage).toBe(4);
		expect(stage.nextStep).toBe('');
	});

	it('asks to fix a header the browser ignores', async () => {
		const stage = computeMaturityStage(
			[await ssl({ 'strict-transport-security': 'includeSubDomains' }), inEffect('dnssec'), inEffect('caa'), await spf('v=spf1 -all')],
			'web_only',
		);
		expect(stage.nextStep).toBe('Fix the published HSTS to reach full hardening.');
	});

	it('gives no credit for max-age=0', async () => {
		const stage = computeMaturityStage(
			[await ssl({ 'strict-transport-security': 'max-age=0' }), inEffect('dnssec'), inEffect('caa'), await spf('v=spf1 -all')],
			'web_only',
		);
		expect(stage.stage).toBe(3);
	});

	it('gives no credit when HTTPS sends visitors back to HTTP, and names the redirect', async () => {
		const probe = await checkSSL(
			DOMAIN,
			async () =>
				new Response(null, {
					status: 301,
					headers: { location: `http://${DOMAIN}/`, 'strict-transport-security': 'max-age=31536000; includeSubDomains' },
				}),
		);
		const stage = computeMaturityStage([probe, inEffect('dnssec'), inEffect('caa'), await spf('v=spf1 -all')], 'web_only');
		expect(stage.stage).toBeLessThan(4);
		expect(stage.nextStep).not.toContain('HSTS');
	});

	it('asks for HSTS when the header is absent, and not for CAA that is published', async () => {
		const stage = computeMaturityStage([await ssl({}), inEffect('dnssec'), inEffect('caa'), await spf('v=spf1 -all')], 'web_only');
		expect(stage.stage).toBe(3);
		expect(stage.nextStep).toBe('Add HSTS to reach full hardening.');
	});

	it('still asks for HSTS when the plain address refused the scanner', async () => {
		const probe = await checkSSL(DOMAIN, async (url: string) => new Response(null, { status: url.startsWith('http://') ? 403 : 200 }));
		const stage = computeMaturityStage([probe, inEffect('dnssec'), inEffect('caa'), await spf('v=spf1 -all')], 'web_only');
		expect(stage.nextStep).toBe('Add HSTS to reach full hardening.');
	});
});
