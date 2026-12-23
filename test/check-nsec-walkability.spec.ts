// SPDX-License-Identifier: BUSL-1.1

import { describe, it, expect, afterEach, vi } from 'vitest';
import { setupFetchMock, createDohResponse } from './helpers/dns-mock';

const { restore } = setupFetchMock();

afterEach(() => restore());

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/** Build a DoH NSEC3PARAM response (type 51). */
function nsec3paramResponse(domain: string, records: string[]) {
	return createDohResponse(
		[{ name: domain, type: 51 }],
		records.map((data) => ({ name: domain, type: 51, TTL: 300, data })),
	);
}

/** Build a DoH JSON response carrying an AUTHORITY section (denial-of-existence RRs). */
function dohWithAuthority(
	question: { name: string; type: number },
	authority: Array<{ name: string; type: number; TTL: number; data: string }>,
) {
	const json = {
		Status: 0, // NXNAME / compact-denial replies are NOERROR, not NXDOMAIN (3)
		TC: false,
		RD: true,
		RA: true,
		AD: false,
		CD: false,
		Question: [question],
		Answer: [],
		Authority: authority,
	};
	return { ok: true, status: 200, json: () => Promise.resolve(json) } as unknown as Response;
}

/**
 * Route DoH queries by type-name (the transport sends `type=NSEC3PARAM|DNSKEY|DS`).
 * `signed` controls whether DNSKEY/DS lookups return records, gating the
 * DNSSEC-signed-zone check. NSEC3PARAM always returns empty here (the "missing
 * NSEC3PARAM" path) so the signed/unsigned branch is exercised.
 *
 * `denial` controls the DO=1 NXDOMAIN probe's authority-section NSEC:
 *  - 'minimally-covering': RFC 4470 black-lie NSEC (next-name = `\000.<qname>`) → NOT walkable
 *  - 'walkable': a genuine plain-NSEC chain (next-name is a different existing owner) → walkable
 *  - 'none' (default): no NSEC returned → inconclusive
 */
function routeByType(domain: string, opts: { signed: boolean; denial?: 'minimally-covering' | 'walkable' | 'none' }) {
	const denial = opts.denial ?? 'none';
	return vi.fn().mockImplementation((url: string | URL) => {
		const u = new URL(typeof url === 'string' ? url : url.toString());
		const name = u.searchParams.get('name') ?? domain;
		const typeName = (u.searchParams.get('type') ?? '').toUpperCase();
		const dnssecOk = u.searchParams.get('do') === '1';

		// DO=1 NXDOMAIN probe under the zone (type A on a synthetic non-existent label).
		if (typeName === 'A' && dnssecOk && name !== domain) {
			if (denial === 'minimally-covering') {
				// RFC 4470 black lie: owner = qname, next = `\000.<qname>`, minimally-covering bitmap.
				return Promise.resolve(
					dohWithAuthority({ name, type: 1 }, [
						{ name: domain, type: 6, TTL: 1800, data: 'ns.example.com. dns.example.com. 1 10000 2400 604800 1800' },
						{ name, type: 47, TTL: 1800, data: `\\000.${name}. RRSIG NSEC NXNAME` },
					]),
				);
			}
			if (denial === 'walkable') {
				// Genuine plain NSEC: next-name is a REAL, different existing owner name.
				return Promise.resolve(
					dohWithAuthority({ name, type: 1 }, [
						{ name: domain, type: 6, TTL: 1800, data: 'ns.example.com. dns.example.com. 1 10000 2400 604800 1800' },
						{ name: `alpha.${domain}`, type: 47, TTL: 1800, data: `mail.${domain}. A AAAA RRSIG NSEC` },
					]),
				);
			}
			// 'none' — only the SOA comes back (no NSEC), probe inconclusive.
			return Promise.resolve(
				dohWithAuthority({ name, type: 1 }, [
					{ name: domain, type: 6, TTL: 1800, data: 'ns.example.com. dns.example.com. 1 10000 2400 604800 1800' },
				]),
			);
		}

		const TYPE_CODE: Record<string, number> = { NSEC3PARAM: 51, DNSKEY: 48, DS: 43 };
		const typeCode = TYPE_CODE[typeName] ?? 0;
		if (opts.signed && (typeName === 'DNSKEY' || typeName === 'DS')) {
			const data = typeName === 'DNSKEY' ? '257 3 13 mdsswUyr3...' : '12345 13 2 ABCDEF...';
			return Promise.resolve(createDohResponse([{ name, type: typeCode }], [{ name, type: typeCode, TTL: 300, data }]));
		}
		return Promise.resolve(createDohResponse([{ name, type: typeCode }], []));
	});
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('checkNsecWalkability', () => {
	async function run(domain = 'example.com') {
		const { checkNsecWalkability } = await import('../src/tools/check-nsec-walkability');
		return checkNsecWalkability(domain);
	}

	it('should rate NSEC3PARAM with salt and iterations below the RFC 9276 setup', async () => {
		// "1 0 10 AABBCCDD" → algorithm=1 (SHA-1), flags=0, iterations=10, salt=AABBCCDD
		globalThis.fetch = vi.fn().mockResolvedValue(nsec3paramResponse('example.com', ['1 0 10 AABBCCDD']));

		const result = await run();
		expect(result.category).toBe('nsec_walkability');

		const paramFinding = result.findings.find((f) => f.title === 'NSEC3 iteration count non-zero (10)');
		expect(paramFinding?.severity).toBe('medium');
		expect(paramFinding!.metadata?.algorithm).toBe('SHA-1');
		expect(paramFinding!.metadata?.iterations).toBe(10);
		expect(paramFinding!.metadata?.salt).toBe('AABBCCDD');
		expect(result.findings.find((f) => f.title === 'NSEC3 uses non-empty salt')?.severity).toBe('low');
	});

	it('does not follow DoH redirects', async () => {
		globalThis.fetch = vi.fn().mockResolvedValue(nsec3paramResponse('example.com', ['1 0 10 AABBCCDD']));

		await run();

		for (const [, init] of vi.mocked(globalThis.fetch).mock.calls) {
			expect(init?.redirect).toBe('manual');
		}
	});

	it('should not penalise 0 iterations with no salt', async () => {
		globalThis.fetch = vi.fn().mockResolvedValue(nsec3paramResponse('example.com', ['1 0 0 -']));

		const result = await run();

		expect(result.findings.map((f) => f.severity)).toEqual(['info']);
		expect(result.score).toBe(100);
	});

	it.each(['1 0 0 -', '1 0 10 -', '1 0 150 -', '1 0 0 AABB'])('check_dnssec and check_nsec_walkability rate "%s" alike', async (record) => {
		const types: Record<string, [number, string]> = { NSEC3PARAM: [51, record], DNSKEY: [48, '257 3 13 a2V5'], DS: [43, '1 13 2 00'] };
		globalThis.fetch = vi.fn().mockImplementation(async (input: string | URL | Request) => {
			const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
			const name = url.searchParams.get('name') ?? '';
			const [type, data] = types[url.searchParams.get('type') ?? ''] ?? [1, '192.0.2.1'];
			return createDohResponse([{ name, type }], [{ name, type, TTL: 300, data }], { ad: true });
		});
		const { checkDnssec } = await import('../src/tools/check-dnssec');
		const nsec3 = (findings: Array<{ title: string; severity: string }>) =>
			findings.filter((f) => f.title.startsWith('NSEC3')).map((f) => [f.title, f.severity]);

		const walkability = await run();
		const dnssec = await checkDnssec('example.com');

		expect(nsec3(walkability.findings)).toEqual(nsec3(dnssec.findings));
		expect(nsec3(walkability.findings).length).toBeGreaterThan(0);
		if (record === '1 0 0 -') expect(walkability.score).toBe(100);
		else expect(walkability.score).toBeLessThan(100);
	});

	it('should flag a GENUINELY walkable plain-NSEC zone (signed, no NSEC3PARAM, real different next-name) as high', async () => {
		// Signed, no NSEC3PARAM, and the DO=1 probe returns a plain NSEC whose next-name
		// is a REAL different existing owner → the chain is walkable → HIGH.
		globalThis.fetch = routeByType('example.com', { signed: true, denial: 'walkable' });

		const result = await run();
		expect(result.category).toBe('nsec_walkability');

		const highFinding = result.findings.find((f) => f.severity === 'high');
		expect(highFinding).toBeDefined();
		expect(highFinding!.detail).toMatch(/walkable|plain NSEC/i);
		expect(highFinding!.metadata?.walkable).toBe(true);
		expect(highFinding!.metadata?.dnssecSigned).toBe(true);
	});

	it('should NOT flag walkability for an RFC 4470 minimally-covering NSEC (NSEC black lies): signed, no NSEC3PARAM', async () => {
		// spotto.ai scenario (#565): DNSSEC-signed (DNSKEY/DS present), no NSEC3PARAM,
		// but the DO=1 NXDOMAIN probe returns a minimally-covering NSEC whose next-name
		// is the synthesized `\000.<qname>` → RFC 4470 → the zone is NOT walkable.
		globalThis.fetch = routeByType('example.com', { signed: true, denial: 'minimally-covering' });

		const result = await run();
		expect(result.category).toBe('nsec_walkability');

		// Must NOT be a high walkability false positive.
		const highFinding = result.findings.find((f) => f.severity === 'high');
		expect(highFinding).toBeUndefined();

		const infoFinding = result.findings.find((f) => f.severity === 'info');
		expect(infoFinding).toBeDefined();
		expect(infoFinding!.detail).toMatch(/RFC 4470|minimally.covering|black lie|not walkable/i);
		expect(infoFinding!.metadata?.walkable).toBe(false);
		expect(infoFinding!.metadata?.dnssecSigned).toBe(true);
	});

	it('describes the minimally-covering technique WITHOUT attributing it to any single DNS vendor (#728)', async () => {
		// RFC 4470 "NSEC black lies" is not vendor-specific. The detail used to assert the
		// record was "the Cloudflare default for signed zones" — measured on a zone served
		// entirely by Route 53. The finding's CONCLUSION was right; only the attribution was
		// invented. Assert the INVARIANT (no vendor named) rather than pinning exact prose,
		// so a reworded detail stays green but a re-added vendor name does not.
		globalThis.fetch = routeByType('example.com', { signed: true, denial: 'minimally-covering' });

		const result = await run();

		const infoFinding = result.findings.find((f) => f.severity === 'info');
		expect(infoFinding).toBeDefined();
		// Still names the TECHNIQUE — the fix must not strip the explanation along with the claim.
		expect(infoFinding!.detail).toMatch(/RFC 4470/i);

		// Every customer-visible string on the result, not just the one detail: a vendor claim
		// is equally wrong in a title.
		const customerVisible = result.findings.flatMap((f) => [f.title, f.detail]).join('\n');
		const VENDORS = [
			'Cloudflare',
			'Route 53',
			'Route53',
			'AWS',
			'Amazon',
			'Google',
			'Azure',
			'Microsoft',
			'Akamai',
			'NS1',
			'GoDaddy',
			'Verisign',
			'DNSimple',
			'DigitalOcean',
			'Netlify',
			'Vercel',
			'Namecheap',
			'Oracle',
			'Fastly',
		];
		for (const vendor of VENDORS) {
			expect(customerVisible, `finding prose must not attribute RFC 4470 NSEC to ${vendor}`).not.toMatch(new RegExp(vendor, 'i'));
		}
	});

	it('should downgrade to info (NOT high) when the NSEC denial probe is inconclusive', async () => {
		// Signed, no NSEC3PARAM, but the probe returns no NSEC (only SOA) → cannot confirm
		// plain NSEC vs. minimally-covering → must NOT assert a confident high/walkable.
		globalThis.fetch = routeByType('example.com', { signed: true, denial: 'none' });

		const result = await run();
		expect(result.category).toBe('nsec_walkability');

		const highFinding = result.findings.find((f) => f.severity === 'high');
		expect(highFinding).toBeUndefined();

		const infoFinding = result.findings.find((f) => f.severity === 'info');
		expect(infoFinding).toBeDefined();
		expect(infoFinding!.metadata?.walkable).not.toBe(true);
		expect(infoFinding!.metadata?.dnssecSigned).toBe(true);
	});

	it('should NOT flag walkability for an UNSIGNED zone (no NSEC3PARAM, no DNSKEY/DS)', async () => {
		// trademe.co.nz scenario: no NSEC3PARAM AND no DNSSEC → no NSEC chain to walk.
		globalThis.fetch = routeByType('example.com', { signed: false });

		const result = await run();
		expect(result.category).toBe('nsec_walkability');

		// Must be an info "N/A" finding, NOT a high walkability false positive.
		const highFinding = result.findings.find((f) => f.severity === 'high');
		expect(highFinding).toBeUndefined();
		const infoFinding = result.findings.find((f) => f.severity === 'info');
		expect(infoFinding).toBeDefined();
		expect(infoFinding!.detail).toMatch(/not DNSSEC-signed|N\/A|no NSEC chain|not signed/i);
		expect(infoFinding!.metadata?.walkable).toBe(false);
		expect(infoFinding!.metadata?.dnssecSigned).toBe(false);
	});

	it('should report opt-out flag when set', async () => {
		// "1 1 5 AABB" → flags=1 (opt-out bit set)
		globalThis.fetch = vi.fn().mockResolvedValue(nsec3paramResponse('example.com', ['1 1 5 AABB']));

		const result = await run();
		expect(result.category).toBe('nsec_walkability');

		const optOutFinding = result.findings.find((f) => f.detail.includes('opt-out') || f.detail.includes('Opt-out'));
		expect(optOutFinding).toBeDefined();
		expect(optOutFinding!.severity).toBe('low');
	});

	it('should map algorithm ID 1 to SHA-1', async () => {
		globalThis.fetch = vi.fn().mockResolvedValue(nsec3paramResponse('example.com', ['1 0 10 AABBCCDD']));

		const result = await run();
		const finding = result.findings.find((f) => f.metadata?.algorithm);
		expect(finding).toBeDefined();
		expect(finding!.metadata!.algorithm).toBe('SHA-1');
	});

	it('should handle DNS error gracefully', async () => {
		globalThis.fetch = vi.fn().mockRejectedValue(new Error('DNS timeout'));

		const result = await run();
		expect(result.category).toBe('nsec_walkability');

		// "Gracefully" used to mean an `info` finding through a bare buildCheckResult, which
		// scored the failed lookup 100 / `passed: true` and cached the non-answer for the TTL.
		// The contract is now the #900 abstention shape: nothing observed, nothing passed.
		expect(result).toMatchObject({ score: 0, passed: false, checkStatus: 'error', partial: true });
		expect(result.findings.map((f) => f.metadata?.errorKind)).toEqual(['dns_error']);
	});
});
