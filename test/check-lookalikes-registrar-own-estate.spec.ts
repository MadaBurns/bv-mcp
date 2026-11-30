// SPDX-License-Identifier: BUSL-1.1

/**
 * #1291 — a brand-protection registrar's OWN defensive estate read as third party.
 *
 * Shape measured 2026-10-23 and re-measured 2026-11-30 (live `check_lookalikes`,
 * `brandHeld: 0` of 30): the seed and its TLD / typo variants all sit on the
 * registrar's enterprise-gated DNS platform, but on DIFFERENT nameserver pairs
 * (the seed on `udns1/2.cscudns.{com,org}`, most variants on `dns1/2.cscdns.net`,
 * ccTLD variants on `udns1.cscdns.net` + `udns2.cscdns.uk`). Every variant
 * routes mail to the SAME platform exchange the seed uses, and the 301 back to
 * the seed is served on plain http only (https times out), so the
 * redirect-to-target shape is unmeasurable by an https-only probe.
 *
 * Two gaps made the brand-held corroborator unreachable:
 *   1. `cscudns.com` / `cscudns.org` were not on the enterprise-gated list, and
 *      the NS-set leg required an IDENTICAL complete set, so different pairs on
 *      one platform never matched;
 *   2. the defensive-shape leg had no signal for "live mail, but delivered to
 *      the seed's own exchange on that gated platform".
 *
 * Fixtures are minimal synthetic objects: fictional seed and candidate names,
 * documentation-range addresses, and only the platform hostnames themselves
 * (DNS facts) from the measurement. Nothing here may change the ownership
 * VERDICT (#937 / Ruling A): every assertion on the verdict stays `third_party`.
 */

import { describe, it, expect, afterEach } from 'vitest';
import { enterpriseGatedPlatformOf, isEnterpriseGatedNsHost } from '../src/tenants/discovery/shared-ns-hosts';
import { isBrandHeldRegistration } from '../src/tools/lookalike-attribution';

const SEED_PAIR = ['udns1.cscudns.com', 'udns2.cscudns.org'];
const GTLD_PAIR = ['dns1.cscdns.net', 'dns2.cscdns.net'];
const CCTLD_PAIR = ['udns1.cscdns.net', 'udns2.cscdns.uk'];
const PLATFORM_MX = 'custmx.cscdns.net';

describe('enterprise-gated platform grouping (#1291)', () => {
	it('lists every nameserver apex of the registrar platform, including the pair the seed itself uses', () => {
		for (const host of [...SEED_PAIR, ...GTLD_PAIR, ...CCTLD_PAIR, 'pdns1.cscdns.net', 'pdns2.cscdns.net']) {
			expect(isEnterpriseGatedNsHost(host)).toBe(true);
		}
	});

	it('groups the different pairs into ONE platform and keeps other gated platforms separate', () => {
		const keys = new Set([...SEED_PAIR, ...GTLD_PAIR, ...CCTLD_PAIR].map(enterpriseGatedPlatformOf));
		expect(keys.size).toBe(1);
		expect([...keys][0]).not.toBeNull();
		expect(enterpriseGatedPlatformOf('ns1.markmonitor.com')).toBeNull();
		expect(enterpriseGatedPlatformOf('pdns1.ultradns.net')).toBeNull();
		expect(enterpriseGatedPlatformOf('ns1.dns-parking.com')).toBeNull();
		expect(enterpriseGatedPlatformOf('')).toBeNull();
	});
});

describe('isBrandHeldRegistration — the registrar-platform estate (#1291)', () => {
	const base = {
		seedDomain: 'brand.example',
		candidateDomain: 'brnad.example',
		seedNsHosts: SEED_PAIR,
		seedMxExchanges: [PLATFORM_MX],
		candidateMxExchanges: [PLATFORM_MX],
		isEnterpriseGatedNsHost,
		enterpriseGatedPlatformOf,
	};

	it('IANA 299 on both sides + a different platform pair + mail on the seed own platform exchange -> brand-held', () => {
		const result = isBrandHeldRegistration({
			...base,
			seedRegistrarIanaId: '299',
			candidateRegistrarIanaId: '299',
			candidateNsHosts: GTLD_PAIR,
		});
		expect(result).toEqual({ brandHeld: true, registrarIanaId: '299', reason: 'seed-platform-mail' });
	});

	it('no registrar ID on either side + the same registrar platform on a different pair + no mail -> brand-held via the platform leg', () => {
		const result = isBrandHeldRegistration({
			...base,
			seedRegistrarIanaId: null,
			candidateRegistrarIanaId: null,
			candidateNsHosts: CCTLD_PAIR,
			candidateMxExchanges: [],
		});
		expect(result).toEqual({ brandHeld: true, registrarIanaId: null, reason: 'no-mx', sameEnterpriseGatedPlatform: true });
	});

	it('no registrar ID + platform-NS match + a shared customer exchange is NOT brand-held (the exchange is multi-tenant) (#1291)', () => {
		const result = isBrandHeldRegistration({
			...base,
			seedDomain: 'acme.example',
			candidateDomain: 'acrne.example',
			seedRegistrarIanaId: null,
			candidateRegistrarIanaId: null,
			candidateNsHosts: GTLD_PAIR,
		});
		expect(result).toEqual({ brandHeld: false });
	});

	it('same IANA 299 on both sides + different CSC pairs + both MX on the shared exchange -> brand-held (#1291)', () => {
		const result = isBrandHeldRegistration({
			...base,
			seedDomain: 'acme.example',
			candidateDomain: 'acrne.example',
			seedRegistrarIanaId: '299',
			candidateRegistrarIanaId: '299',
			candidateNsHosts: GTLD_PAIR,
		});
		expect(result).toMatchObject({ brandHeld: true, registrarIanaId: '299', reason: 'seed-platform-mail' });
	});

	it('CONTROL — a different UltraDNS pair is not one platform: not brand-held (#1291)', () => {
		const result = isBrandHeldRegistration({
			...base,
			seedRegistrarIanaId: null,
			candidateRegistrarIanaId: null,
			seedNsHosts: ['pdns1.ultradns.net', 'pdns1.ultradns.org'],
			candidateNsHosts: ['pdns99.ultradns.com', 'pdns99.ultradns.biz'],
			seedMxExchanges: [],
			candidateMxExchanges: [],
		});
		expect(result).toEqual({ brandHeld: false });
	});

	it('CONTROL — a different pair on another gated apex (digital.govt.nz) keeps the identical-set rule: not brand-held (#1291)', () => {
		const result = isBrandHeldRegistration({
			...base,
			seedRegistrarIanaId: null,
			candidateRegistrarIanaId: null,
			seedNsHosts: ['ns1.digital.govt.nz', 'ns2.digital.govt.nz'],
			candidateNsHosts: ['ns3.digital.govt.nz'],
			seedMxExchanges: [],
			candidateMxExchanges: [],
		});
		expect(result).toEqual({ brandHeld: false });
	});

	it('CONTROL — mail to an exchange the seed does not use is not defensive, even at the same registrar', () => {
		const result = isBrandHeldRegistration({
			...base,
			seedRegistrarIanaId: '299',
			candidateRegistrarIanaId: '299',
			candidateNsHosts: GTLD_PAIR,
			candidateMxExchanges: ['mail.brnad.example'],
		});
		expect(result).toEqual({ brandHeld: false });
	});

	it('CONTROL — mail to the seed exchange is not defensive when that exchange is on a self-service host', () => {
		const result = isBrandHeldRegistration({
			...base,
			seedRegistrarIanaId: '299',
			candidateRegistrarIanaId: '299',
			candidateNsHosts: GTLD_PAIR,
			seedMxExchanges: ['mx.shared-mail.example'],
			candidateMxExchanges: ['mx.shared-mail.example'],
		});
		expect(result).toEqual({ brandHeld: false });
	});

	it('CONTROL — a candidate on a self-service NS platform does not share the seed platform', () => {
		const result = isBrandHeldRegistration({
			...base,
			seedRegistrarIanaId: null,
			candidateRegistrarIanaId: null,
			candidateNsHosts: ['ns1.dns-parking.com', 'ns2.dns-parking.com'],
		});
		expect(result).toEqual({ brandHeld: false });
	});

	it('CONTROL — two DIFFERENT gated platforms are not one platform', () => {
		const result = isBrandHeldRegistration({
			...base,
			seedRegistrarIanaId: null,
			candidateRegistrarIanaId: null,
			candidateNsHosts: ['ns1.markmonitor.com', 'ns2.markmonitor.com'],
		});
		expect(result).toEqual({ brandHeld: false });
	});

	it('CONTROL — the seed MX set unknown (not passed) leaves the new shape abstaining', () => {
		const result = isBrandHeldRegistration({
			...base,
			seedMxExchanges: undefined,
			seedRegistrarIanaId: '299',
			candidateRegistrarIanaId: '299',
			candidateNsHosts: GTLD_PAIR,
		});
		expect(result).toEqual({ brandHeld: false });
	});
});

// ---------------------------------------------------------------------------
// End to end through checkLookalikes
// ---------------------------------------------------------------------------

describe('checkLookalikes — the registrar platform estate (#1291)', () => {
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

	interface Host {
		ns: string[];
		mx: string[];
		ianaId: string | null;
	}

	/**
	 * Seed `contoso.com` on the platform's seed pair, mail on the platform
	 * exchange. Every candidate answers its web root only on plain http
	 * (https times out), as measured.
	 */
	async function runFixture(candidates: Record<string, Host>, seed: Host = { ns: SEED_PAIR, mx: [PLATFORM_MX], ianaId: '299' }) {
		const { setupFetchMock, createDohResponse } = await import('./helpers/dns-mock');
		const { restore } = setupFetchMock();
		restoreThisTest = restore;
		const hosts: Record<string, Host> = { 'contoso.com': seed, ...candidates };
		globalThis.fetch = (async (input: string | URL | Request) => {
			const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
			if (url.includes('cloudflare-dns.com')) {
				const parsed = new URL(url);
				const name = parsed.searchParams.get('name') ?? '';
				const type = parsed.searchParams.get('type') ?? '';
				const host = hosts[name];
				if (host !== undefined) {
					if (type === 'NS' || type === '2') {
						return createDohResponse(
							[{ name, type: 2 }],
							host.ns.map((ns) => ({ name, type: 2, TTL: 300, data: `${ns}.` })),
						);
					}
					if (type === 'A' || type === '1') {
						const ip = name === 'contoso.com' ? '198.51.100.7' : '192.0.2.10';
						return createDohResponse([{ name, type: 1 }], [{ name, type: 1, TTL: 300, data: ip }]);
					}
					if ((type === 'MX' || type === '15') && host.mx.length > 0) {
						return createDohResponse(
							[{ name, type: 15 }],
							host.mx.map((mx) => ({ name, type: 15, TTL: 300, data: `10 ${mx}.` })),
						);
					}
				}
				return createDohResponse([], []);
			}
			const rdapDomain = url.includes('rdap') ? /\/domain\/([^/?#]+)/.exec(url)?.[1] : undefined;
			if (rdapDomain !== undefined && hosts[rdapDomain] !== undefined) {
				return { ok: true, status: 200, json: () => Promise.resolve(rdapDoc(hosts[rdapDomain]!.ianaId)) } as unknown as Response;
			}
			const web = /^(https?):\/\/([^/]+)\//.exec(url);
			if (web?.[1] === 'https' && web[2] !== undefined && candidates[web[2]] !== undefined) {
				throw new DOMException('The operation was aborted due to timeout', 'TimeoutError');
			}
			return { ok: true, status: 200, headers: new Headers(), json: () => Promise.resolve({}) } as unknown as Response;
		}) as unknown as typeof fetch;

		const { checkLookalikes } = await import('../src/tools/check-lookalikes');
		return checkLookalikes('contoso.com');
	}

	function findingsFor(result: { findings: Array<{ detail: string; metadata?: Record<string, unknown> }> }, domain: string) {
		const all = result.findings.filter((f) => f.metadata?.lookalikeDomain === domain);
		return {
			attribution: all.find((f) => f.metadata?.findingAxis === 'attribution'),
			threat: all.find((f) => f.metadata?.findingAxis === 'threat_observation'),
			all,
		};
	}

	it('IANA 299 on both sides, the candidate on a DIFFERENT platform pair -> brand-held wording, verdict unchanged', async () => {
		const result = await runFixture({ 'cont0so.com': { ns: GTLD_PAIR, mx: [PLATFORM_MX], ianaId: '299' } });
		const { attribution, threat, all } = findingsFor(result, 'cont0so.com');
		expect(attribution?.metadata?.brandHeldRegistration).toBe(true);
		expect(attribution?.metadata?.sharedRegistrarIanaId).toBe('299');
		expect(attribution?.detail).not.toContain('could not be attributed to the scanned organisation');
		expect(threat?.detail).not.toContain('takedown provider');
		for (const f of all) expect(f.metadata?.ownershipVerdict).toBe('third_party');
	});

	it('seed is the platform: no takedown advice for its own names when the registrar ID is shared', async () => {
		const result = await runFixture({ 'contoso.net': { ns: GTLD_PAIR, mx: [PLATFORM_MX], ianaId: '299' } });
		const { attribution, all } = findingsFor(result, 'contoso.net');
		expect(all.length).toBeGreaterThan(0);
		expect(attribution?.metadata?.brandHeldRegistration).toBe(true);
		for (const f of all) {
			expect(f.detail).not.toContain('report it to its registrar');
			expect(f.detail).not.toContain('takedown provider');
			expect(f.metadata?.ownershipVerdict).toBe('third_party');
		}
	});

	it('#1291 review: without a shared registrar ID, a platform pair plus the shared customer exchange is NOT brand-held', async () => {
		const result = await runFixture({ 'contoso.de': { ns: CCTLD_PAIR, mx: [PLATFORM_MX], ianaId: null } });
		const { attribution, all } = findingsFor(result, 'contoso.de');
		expect(all.length).toBeGreaterThan(0);
		expect(attribution?.metadata?.brandHeldRegistration).toBeUndefined();
		for (const f of all) expect(f.metadata?.ownershipVerdict).toBe('third_party');
	});

	it('CONTROL — a candidate at the same registrar with its OWN mail host keeps the full third-party treatment', async () => {
		const result = await runFixture({ 'cont0so.com': { ns: GTLD_PAIR, mx: ['mail.cont0so.com'], ianaId: '299' } });
		const { attribution, threat } = findingsFor(result, 'cont0so.com');
		expect(attribution?.metadata?.brandHeldRegistration).toBeUndefined();
		expect(threat?.detail).toContain('takedown provider');
	});

	it('BOUNDARY — the brand-held wording moves no severity', async () => {
		const held = await runFixture({ 'cont0so.com': { ns: GTLD_PAIR, mx: [PLATFORM_MX], ianaId: '299' } });
		// Same mail host and probe shape; only the registration and platform
		// evidence differ, so nothing but prose and metadata may change.
		const unheld = await runFixture({
			'cont0so.com': { ns: ['ns1.some-dns.example', 'ns2.some-dns.example'], mx: [PLATFORM_MX], ianaId: '1234' },
		});
		expect(findingsFor(held, 'cont0so.com').attribution?.metadata?.brandHeldRegistration).toBe(true);
		expect(findingsFor(unheld, 'cont0so.com').attribution?.metadata?.brandHeldRegistration).toBeUndefined();
		expect(held.score).toBe(unheld.score);
		const sev = (r: typeof held) => r.findings.map((f) => f.severity).sort();
		expect(sev(held)).toEqual(sev(unheld));
	});
});
