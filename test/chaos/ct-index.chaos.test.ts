// SPDX-License-Identifier: BUSL-1.1
// Inject failures only at the service-binding boundary. No outbound traffic or real credentials.

import { afterEach, describe, expect, it, vi } from 'vitest';
import { listCertificatesIssued } from '../../src/tools/list-certificates-issued';
import { correlateCertificates } from '../../src/tools/correlate-certificates';
import { discoverSubdomains } from '../../src/tools/discover-subdomains';

const subject = 'example.test';
const peer = 'peer.example.org';
const window = { status: 'covered', note: 'synthetic window' };
const absent = { status: 'absent' };
const candidate = { domain: peer, sharedCertificate: absent, siblingLink: absent, coIssuance: absent };

afterEach(() => {
	vi.unstubAllGlobals();
});

function lookup(route: 'enumerate' | 'correlate', fetch: typeof globalThis.fetch, signal?: AbortSignal) {
	return route === 'enumerate'
		? listCertificatesIssued(subject, { fetch }, undefined, { since: '2026-01-01', signal })
		: correlateCertificates(subject, [peer], { fetch }, undefined, { signal });
}

describe.each(['enumerate', 'correlate'] as const)('CT /%s failure containment', (route) => {
	it('does not spend a read on an already cancelled request', async () => {
		const fetch = vi.fn<typeof globalThis.fetch>();
		const result = await lookup(route, fetch, AbortSignal.abort());
		expect(result.status).toBe('unavailable');
		expect(fetch).not.toHaveBeenCalled();
	});

	it('cancels a stalled body after headers and rejects an apparently complete JSON prefix', async () => {
		const abort = new AbortController();
		const cancelled = vi.fn();
		const body = new ReadableStream<Uint8Array>({
			start(controller) {
				controller.enqueue(new TextEncoder().encode(JSON.stringify({ entries: [], window, candidates: [candidate] })));
			},
			pull() {
				abort.abort();
			},
			cancel: cancelled,
		});
		const fetch = vi.fn<typeof globalThis.fetch>().mockResolvedValue(new Response(body));
		const result = await lookup(route, fetch, abort.signal);
		expect(result.status).toBe('unavailable');
		expect(cancelled).toHaveBeenCalledTimes(1);
		expect(body.locked).toBe(false);
	}, 2_000);

	it.each([{ error: 'ct_index_timeout' }, { timedOut: true }])('does not treat HTTP 200 with %j as evidence of absence', async (flags) => {
		const fetch = vi
			.fn<typeof globalThis.fetch>()
			.mockResolvedValue(Response.json({ entries: [], window, candidates: [candidate], ...flags }));
		const result = await lookup(route, fetch);
		expect(result.status).toBe('unavailable');
		if ('candidates' in result) expect(result.candidates[0]?.sharedCertificate.status).toBe('not-assessed');
	});
});

it('rejects a corrupted issuance row instead of dropping it into a covered empty page', async () => {
	const fetch = vi.fn<typeof globalThis.fetch>().mockResolvedValue(Response.json({ entries: [{ issuer: 'Test CA' }], window }));
	expect((await lookup('enumerate', fetch)).status).toBe('unavailable');
});

it.each([peer, peer.toUpperCase()])('rejects a conflicting duplicate candidate %s', async (domain) => {
	const positive = { ...candidate, domain, sharedCertificate: { status: 'observed' } };
	const fetch = vi.fn<typeof globalThis.fetch>().mockResolvedValue(Response.json({ candidates: [positive, candidate] }));
	const result = await correlateCertificates(subject, [peer], { fetch }, undefined);
	expect(result.status).toBe('unavailable');
	expect(result.candidates[0]?.sharedCertificate.status).toBe('not-assessed');
});

it.each([{ coverage: { truncated: true } }, { truncated: 'false' }, { coverage: { truncated: 'no' } }])(
	'rejects a claimed complete empty page with inconsistent pagination %j',
	async (flags) => {
		const fetch = vi.fn<typeof globalThis.fetch>().mockResolvedValue(Response.json({ entries: [], window, ...flags }));
		expect((await lookup('enumerate', fetch)).status).toBe('unavailable');
	},
);

describe('discovery cancellation and fallback', () => {
	it('spends no binding or direct reads when cancellation preceded discovery', async () => {
		const external = vi.fn<typeof globalThis.fetch>().mockRejectedValue(new Error('unexpected direct lookup'));
		vi.stubGlobal('fetch', external);
		const fetch = vi.fn<typeof globalThis.fetch>().mockImplementation(async () => new Response(null, { status: 503 }));
		const result = await discoverSubdomains(subject, { fetch }, undefined, { signal: AbortSignal.abort() });
		expect(fetch).not.toHaveBeenCalled();
		expect(external).not.toHaveBeenCalled();
		expect(result.partial).toBe(true);
	});

	it.each([200, 403, 503])(
		'cancels a silent HTTP %i stream without starting any fallback after a caller abort',
		async (status) => {
			const external = vi.fn<typeof globalThis.fetch>().mockRejectedValue(new Error('unexpected direct lookup'));
			vi.stubGlobal('fetch', external);
			const controller = new AbortController();
			const cancelled = vi.fn();
			// With a zero high-water mark, pull cannot run during the earlier cache read.
			const body = new ReadableStream<Uint8Array>({ pull: () => controller.abort(), cancel: cancelled }, { highWaterMark: 0 });
			const fetch = vi.fn<typeof globalThis.fetch>().mockResolvedValue(new Response(body, { status }));
			const result = await discoverSubdomains(subject, { fetch }, undefined, { signal: controller.signal });
			expect(fetch).toHaveBeenCalledTimes(1);
			expect(external).not.toHaveBeenCalled();
			expect(cancelled).toHaveBeenCalledOnce();
			expect(body.locked).toBe(false);
			expect(result.partial).toBe(true);
		},
		2_000,
	);

	it.each([null, 42, '  '])('recovers from a malformed enumeration member %j via the legacy binding', async (value) => {
		const external = vi.fn<typeof globalThis.fetch>().mockRejectedValue(new Error('unexpected direct lookup'));
		vi.stubGlobal('fetch', external);
		const fetch = vi
			.fn<typeof globalThis.fetch>()
			.mockResolvedValueOnce(Response.json({ subdomains: [value], timedOut: false }))
			.mockResolvedValueOnce(Response.json({ names: ['app.example.test'], certificateCount: 1, timedOut: false }));
		const result = await discoverSubdomains(subject, { fetch });
		expect(fetch).toHaveBeenCalledTimes(2);
		expect(external).not.toHaveBeenCalled();
		expect(result.subdomains.map((item) => item.subdomain)).toEqual(['app.example.test']);
	});
});

it.each(['oversized', 'stalled'])(
	'keeps the legacy fallback for an %s 503 and releases the error body',
	async (mode) => {
		const external = vi.fn<typeof globalThis.fetch>().mockRejectedValue(new Error('unexpected direct lookup'));
		vi.stubGlobal('fetch', external);
		const cancelled = vi.fn();
		const body = new ReadableStream<Uint8Array>({
			start(controller) {
				const extra = mode === 'oversized' ? ' '.repeat(8_192) : '';
				controller.enqueue(new TextEncoder().encode(JSON.stringify({ error: 'ct_index_timeout' }) + extra));
			},
			cancel: cancelled,
		});
		const fetch = vi
			.fn<typeof globalThis.fetch>()
			.mockResolvedValueOnce(new Response(body, { status: 503 }))
			.mockResolvedValueOnce(Response.json({ names: ['app.example.test'], certificateCount: 1, timedOut: false }));
		const result = await discoverSubdomains(subject, { fetch });
		expect(fetch).toHaveBeenCalledTimes(2);
		expect(external).not.toHaveBeenCalled();
		expect(String(fetch.mock.calls[1]?.[0])).toContain('/sans?');
		expect(cancelled).toHaveBeenCalledTimes(1);
		expect(body.locked).toBe(false);
		expect(result.subdomains.map((item) => item.subdomain)).toEqual(['app.example.test']);
	},
	2_000,
);
