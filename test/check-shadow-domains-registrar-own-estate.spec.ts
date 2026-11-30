// SPDX-License-Identifier: BUSL-1.1

/**
 * #1291 remainder — `check_shadow_domains` on a brand-protection registrar's OWN
 * defensive estate. Same measured shape as the lookalike spec: the seed and its
 * TLD variants all sit on the registrar's gated DNS platform on DIFFERENT
 * nameserver pairs, with mail routed to the platform exchange. Fixtures are
 * synthetic: fictional names, documentation-range addresses, platform hostnames
 * only (DNS facts). The ownership VERDICT policy (#937) and every severity and
 * score stay unchanged.
 */

import { describe, it, expect, afterEach } from 'vitest';

const SEED_PAIR = ['udns1.cscudns.com', 'udns2.cscudns.org'];
const GTLD_PAIR = ['dns1.cscdns.net', 'dns2.cscdns.net'];
const ULTRA_SEED_PAIR = ['pdns1.ultradns.net', 'pdns1.ultradns.org'];
const ULTRA_OTHER_PAIR = ['pdns99.ultradns.com', 'pdns99.ultradns.biz'];
const PLATFORM_MX = 'custmx.cscdns.net';

interface Host {
	ns: string[];
	mx: string[];
	ianaId: string | null;
}

describe('checkShadowDomains — the registrar platform estate (#1291)', () => {
	let restoreThisTest: (() => void) | undefined;
	afterEach(() => {
		restoreThisTest?.();
		restoreThisTest = undefined;
	});

	function rdapDoc(ianaId: string | null) {
		return {
			events: [{ eventAction: 'registration', eventDate: new Date(Date.now() - 4000 * 86_400_000).toISOString() }],
			entities:
				ianaId === null
					? []
					: [
							{
								objectClassName: 'entity',
								roles: ['registrar'],
								publicIds: [{ type: 'IANA Registrar ID', identifier: ianaId }],
								vcardArray: [
									'vcard',
									[
										['version', {}, 'text', '4.0'],
										['fn', {}, 'text', 'Brand Registrar, Inc.'],
									],
								],
							},
						],
		};
	}

	async function runFixture(candidates: Record<string, Host>, seed: Host, variantProbeClockJumpMs = 0) {
		const { setupFetchMock, createDohResponse, nxdomainResponse } = await import('./helpers/dns-mock');
		const { restore } = setupFetchMock();
		// The clock jumps once, when the first variant is probed: the seed's own
		// lookups are done by then and no registration lookup has started.
		const realNow = Date.now;
		let clockOffsetMs = 0;
		let jumped = false;
		Date.now = () => realNow() + clockOffsetMs;
		restoreThisTest = () => {
			Date.now = realNow;
			restore();
		};
		const hosts: Record<string, Host> = { 'contoso.com': seed, ...candidates };
		globalThis.fetch = (async (input: string | URL | Request) => {
			const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
			if (url.includes('cloudflare-dns.com') || url.includes('dns.google')) {
				const parsed = new URL(url);
				const name = (parsed.searchParams.get('name') ?? '').replace(/\.$/, '');
				if (!jumped && name !== 'contoso.com' && !name.endsWith('.contoso.com')) {
					jumped = true;
					clockOffsetMs = variantProbeClockJumpMs;
				}
				const type = parsed.searchParams.get('type') ?? '';
				const host = hosts[name];
				if (host === undefined) return nxdomainResponse(name);
				if (type === 'NS' || type === '2') {
					return createDohResponse(
						[{ name, type: 2 }],
						host.ns.map((ns) => ({ name, type: 2, TTL: 300, data: `${ns}.` })),
					);
				}
				if (type === 'A' || type === '1') {
					return createDohResponse([{ name, type: 1 }], [{ name, type: 1, TTL: 300, data: '192.0.2.10' }]);
				}
				if ((type === 'MX' || type === '15') && host.mx.length > 0) {
					return createDohResponse(
						[{ name, type: 15 }],
						host.mx.map((mx) => ({ name, type: 15, TTL: 300, data: `10 ${mx}.` })),
					);
				}
				return createDohResponse([], []);
			}
			const rdapDomain = url.includes('rdap') ? /\/domain\/([^/?#]+)/.exec(url)?.[1] : undefined;
			if (rdapDomain !== undefined && hosts[rdapDomain] !== undefined) {
				return { ok: true, status: 200, json: () => Promise.resolve(rdapDoc(hosts[rdapDomain]!.ianaId)) } as unknown as Response;
			}
			return { ok: true, status: 200, headers: new Headers(), json: () => Promise.resolve({}) } as unknown as Response;
		}) as unknown as typeof fetch;

		const { checkShadowDomains } = await import('../src/tools/check-shadow-domains');
		return checkShadowDomains('contoso.com');
	}

	function forVariant(result: { findings: Array<{ detail: string; severity: string; metadata?: Record<string, unknown> }> }, v: string) {
		return result.findings.filter((f) => f.metadata?.variant === v);
	}

	const seedHost: Host = { ns: SEED_PAIR, mx: [PLATFORM_MX], ianaId: '299' };

	it('seed and candidate on different platform pairs, both IANA 299 -> brand-held wording, verdict unchanged', async () => {
		const result = await runFixture({ 'contoso.net': { ns: GTLD_PAIR, mx: [PLATFORM_MX], ianaId: '299' } }, seedHost);
		const fs = forVariant(result, 'contoso.net');
		expect(fs.length).toBeGreaterThan(0);
		for (const f of fs) {
			expect(f.metadata?.brandHeldRegistration).toBe(true);
			expect(f.metadata?.sharedRegistrarIanaId).toBe('299');
			expect(f.metadata?.ownershipVerdict).toBe('third_party');
			expect(f.severity).toBe('info');
			expect(f.detail).not.toMatch(/registered to a different organisation/i);
			expect(f.detail).not.toContain('could not be attributed to the scanned organisation');
			expect(f.detail).not.toMatch(/report it|takedown/i);
			expect(f.detail).toContain('Confirm against your own domain portfolio');
		}
	});

	it('variant probing that outlasts the lookup budget still reads the registrar ID', async () => {
		// The DNS phases run before any registration lookup. A budget counted from
		// before them was spent by the time the first lookup ran.
		const result = await runFixture({ 'contoso.org': { ns: GTLD_PAIR, mx: [PLATFORM_MX], ianaId: '299' } }, seedHost, 5000);
		const fs = forVariant(result, 'contoso.org');
		expect(fs.length).toBeGreaterThan(0);
		for (const f of fs) {
			expect(f.metadata?.brandHeldRegistration).toBe(true);
			expect(f.metadata?.sharedRegistrarIanaId).toBe('299');
		}
	});

	it('CONTROL — a shared customer exchange alone (no shared registrar ID) is NOT brand-held', async () => {
		const result = await runFixture({ 'contoso.net': { ns: GTLD_PAIR, mx: [PLATFORM_MX], ianaId: null } }, { ...seedHost, ianaId: null });
		const fs = forVariant(result, 'contoso.net');
		expect(fs.length).toBeGreaterThan(0);
		for (const f of fs) expect(f.metadata?.brandHeldRegistration).toBeUndefined();
	});

	it('CONTROL — an UltraDNS different-pair candidate keeps the existing wording', async () => {
		const result = await runFixture(
			{ 'contoso.net': { ns: ULTRA_OTHER_PAIR, mx: [], ianaId: null } },
			{ ns: ULTRA_SEED_PAIR, mx: [], ianaId: null },
		);
		const fs = forVariant(result, 'contoso.net');
		expect(fs.length).toBeGreaterThan(0);
		for (const f of fs) {
			expect(f.metadata?.brandHeldRegistration).toBeUndefined();
			expect(f.metadata?.ownershipVerdict).toBe('third_party');
		}
	});

	it('BOUNDARY — brand-held wording moves no severity and no score', async () => {
		const held = await runFixture({ 'contoso.net': { ns: GTLD_PAIR, mx: [PLATFORM_MX], ianaId: '299' } }, seedHost);
		const unheld = await runFixture({ 'contoso.net': { ns: GTLD_PAIR, mx: [PLATFORM_MX], ianaId: '1234' } }, seedHost);
		expect(held.score).toBe(unheld.score);
		const sev = (r: typeof held) => r.findings.map((f) => f.severity).sort();
		expect(sev(held)).toEqual(sev(unheld));
	});
});
