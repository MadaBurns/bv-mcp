import { describe, it, expect, beforeEach, vi } from 'vitest';

import { detectProviderMatches, detectProviderMatchesBySelectors, loadProviderSignatures, resetProviderSignatureState } from '../src/lib/provider-signatures';

async function sha256Hex(input: string): Promise<string> {
	const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input));
	return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

beforeEach(() => {
	resetProviderSignatureState();
	vi.restoreAllMocks();
});

describe('provider-signatures', () => {
	it('returns built-in signatures when no source url is provided', async () => {
		const result = await loadProviderSignatures();
		expect(result.source).toBe('built-in');
		expect(result.degraded).toBe(false);
		expect(result.inbound.length).toBeGreaterThan(0);
	});

	it('matches providers using label-boundary suffix logic', () => {
		const matches = detectProviderMatches(
			['aspmx.l.google.com', 'mx.evilgoogle.com', 'mail.protection.outlook.com'],
			[
				{ name: 'Google Workspace', domains: ['google.com'] },
				{ name: 'Microsoft 365', domains: ['protection.outlook.com'] },
			],
		);

		expect(matches).toHaveLength(2);
		expect(matches.find((m) => m.provider === 'Google Workspace')?.matches).toContain('aspmx.l.google.com');
		expect(matches.find((m) => m.provider === 'Google Workspace')?.matches).not.toContain('mx.evilgoogle.com');
		expect(matches.find((m) => m.provider === 'Microsoft 365')?.matches).toContain('mail.protection.outlook.com');
	});

	it('matches providers by DKIM selector hints', () => {
		const matches = detectProviderMatchesBySelectors(
			['google', 'selector1', 'custom'],
			[
				{ name: 'Google Workspace', domains: ['google.com'], selectorHints: ['google'] },
				{ name: 'Microsoft 365', domains: ['outlook.com'], selectorHints: ['selector1', 'selector2'] },
			],
		);

		expect(matches).toHaveLength(2);
		expect(matches.find((m) => m.provider === 'Google Workspace')?.matches).toContain('google');
		expect(matches.find((m) => m.provider === 'Microsoft 365')?.matches).toContain('selector1');
	});

	it('reuses runtime signature fetches within the cache window', async () => {
		const sourceUrl = 'https://example.com/signatures.json';
		const payload = {
			version: 'runtime-test-1',
			inbound: [{ name: 'Test Provider', domains: ['mail.test.example'] }],
			outbound: [],
		};
		const rawPayload = JSON.stringify(payload);
		const expectedSha256 = await sha256Hex(rawPayload);

		globalThis.fetch = vi.fn().mockResolvedValue(new Response(rawPayload, { headers: { 'content-type': 'application/json' } }));

		const first = await loadProviderSignatures({ sourceUrl, expectedSha256 });
		const second = await loadProviderSignatures({ sourceUrl, expectedSha256 });

		expect(first.source).toBe('runtime');
		expect(second.source).toBe('runtime');
		expect(first.version).toBe('runtime-test-1');
		expect(second.version).toBe('runtime-test-1');
		expect(globalThis.fetch).toHaveBeenCalledTimes(1);
	});

	it('falls back to built-in signatures for insecure runtime URLs', async () => {
		const result = await loadProviderSignatures({
			sourceUrl: 'http://example.com/signatures.json',
			expectedSha256: 'deadbeef',
		});

		expect(result.source).toBe('built-in');
		expect(result.degraded).toBe(true);
	});

	it('falls back when the host is not allowlisted', async () => {
		const result = await loadProviderSignatures({
			sourceUrl: 'https://example.com/signatures.json',
			allowedHosts: ['trusted.example'],
			expectedSha256: 'deadbeef',
		});

		expect(result.source).toBe('built-in');
		expect(result.degraded).toBe(true);
	});

	it('falls back when the runtime payload digest does not match', async () => {
		globalThis.fetch = vi.fn().mockResolvedValue({
			ok: true,
			text: async () => JSON.stringify({ version: 'runtime-test-2', inbound: [], outbound: [] }),
		} as unknown as Response);

		const result = await loadProviderSignatures({
			sourceUrl: 'https://example.com/signatures.json',
			expectedSha256: '00',
		});

		expect(result.source).toBe('built-in');
		expect(result.degraded).toBe(true);
	});

	// #1674: a caller without the checksum got the built-in list, and that answer was kept for every caller of the address.
	it.each([
		['no checksum', {}],
		['a host list that does not allow it', { allowedHosts: ['trusted.example'] }],
	])('a caller with %s does not spoil the list for the next caller', async (_name, wrong) => {
		const sourceUrl = 'https://example.com/signatures.json';
		const rawPayload = JSON.stringify({ version: 'runtime-test-3', inbound: [{ name: 'Test Provider', domains: ['mail.test.example'] }], outbound: [] });
		const expectedSha256 = await sha256Hex(rawPayload);
		globalThis.fetch = vi.fn().mockImplementation(async () => new Response(rawPayload, { headers: { 'content-type': 'application/json' } }));

		const first = await loadProviderSignatures({ sourceUrl, ...('allowedHosts' in wrong ? { expectedSha256 } : {}), ...wrong });
		const second = await loadProviderSignatures({ sourceUrl, expectedSha256 });

		expect(first).toMatchObject({ source: 'built-in', degraded: true });
		expect(second).toMatchObject({ source: 'runtime', degraded: false, version: 'runtime-test-3' });
	});

	it.each([
		['another checksum', { expectedSha256: '00' }],
		['no checksum', { expectedSha256: undefined }],
		['another host policy', { allowedHosts: ['trusted.example'] }],
	])('a caller with %s does not get the list that an earlier caller verified', async (_name, wrong) => {
		vi.useFakeTimers();
		try {
			const sourceUrl = 'https://example.com/signatures.json';
			const rawPayload = JSON.stringify({ version: 'runtime-test-4', inbound: [{ name: 'Test Provider', domains: ['mail.test.example'] }], outbound: [] });
			const good = { sourceUrl, expectedSha256: await sha256Hex(rawPayload), retries: 0 };
			globalThis.fetch = vi.fn().mockImplementation(async () => new Response(rawPayload, { headers: { 'content-type': 'application/json' } }));

			expect(await loadProviderSignatures(good)).toMatchObject({ source: 'runtime', version: 'runtime-test-4' });
			expect(await loadProviderSignatures({ ...good, ...wrong })).toMatchObject({ source: 'built-in', degraded: true });

			// The first caller keeps its own fallback when the source fails later.
			vi.setSystemTime(Date.now() + 10 * 60_000);
			globalThis.fetch = vi.fn().mockRejectedValue(new Error('unreachable'));
			expect(await loadProviderSignatures(good)).toMatchObject({ source: 'stale', degraded: true, version: 'runtime-test-4' });
			expect(await loadProviderSignatures({ ...good, ...wrong })).toMatchObject({ source: 'built-in', degraded: true });
		} finally {
			vi.useRealTimers();
		}
	});

	it('every entry point takes the address, the checksum and the allowed hosts together', () => {
		const sources = import.meta.glob('/src/**/*.ts', { query: '?raw', import: 'default', eager: true }) as Record<string, string>;
		expect(Object.keys(sources).length).toBeGreaterThan(100);
		const readers = Object.entries(sources)
			.filter(([, source]) => /env\.PROVIDER_SIGNATURES_URL/i.test(source))
			.map(([path]) => path)
			.sort();
		// http-request.ts passes the three raw values on together; mcp/dispatch.ts splits the host list.
		expect(readers).toEqual(['/src/mcp/http-request.ts', '/src/worker/runtime-config.ts']);
		// The badge route calls the scan directly and stores it in the cache that the other callers read.
		expect(sources['/src/index.ts']).toMatch(/scanDomain\(domain, c\.env\.SCAN_CACHE, \{[^}]*\.\.\.providerSignatureOptions\(c\.env\)/);
		expect(sources['/src/mcp/http-request.ts']).toMatch(/PROVIDER_SIGNATURES_ALLOWED_HOSTS[^]*PROVIDER_SIGNATURES_SHA256/);
	});
});
