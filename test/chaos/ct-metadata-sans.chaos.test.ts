// SPDX-License-Identifier: BUSL-1.1

import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from 'vitest';
import { correlateSans } from '../../src/tenants/discovery/san-correlator';
import { fetchCertIssuerFromCertstream } from '../../src/tools/scan/cdn-heuristics';
import { startWebPosture } from '../../src/tools/scan/web-posture';

const domain = 'example.com';

beforeEach(() => {
	vi.useFakeTimers();
	// The other five web posture checks must stay local too.
	vi.stubGlobal(
		'fetch',
		vi.fn(async () => new Response(null, { status: 503 })),
	);
});

afterEach(() => {
	vi.useRealTimers();
	vi.unstubAllGlobals();
});

/** A service binding can send headers, ignore the fetch signal and never send EOF.
 * The prefix alone would parse successfully. A rejected response can also stall in cancel(). */
function stalled(status = 200) {
	let release!: () => void;
	const held = new Promise<void>((resolve) => {
		release = resolve;
	});
	const cancel = vi.fn(() => held);
	const body = new ReadableStream<Uint8Array>({
		start(controller) {
			controller.enqueue(new TextEncoder().encode(JSON.stringify({ issuer: 'Test CA', names: ['example.org'] })));
			onTestFinished(() => {
				release();
				controller.error(new Error('Test finished'));
			});
		},
		cancel,
	});
	const fetch = vi.fn<typeof globalThis.fetch>().mockResolvedValueOnce(new Response(body, { status }));
	return { fetch, body, cancel };
}

function directAnswer() {
	return vi.fn<typeof globalThis.fetch>().mockResolvedValueOnce(new Response(null, { status: 503 })).mockResolvedValueOnce(Response.json([{ id: 1, name_value: 'example.com\nexample.net' }]));
}

describe('CT response bodies that ignore a transport abort', () => {
	it.each([200, 503])('releases /cert-meta HTTP %i without waiting for the upstream cancellation hook', async (status) => {
		const binding = stalled(status);
		const pending = fetchCertIssuerFromCertstream(domain, binding, undefined, 100);
		await vi.advanceTimersByTimeAsync(101);
		expect(binding.cancel).toHaveBeenCalledOnce();
		expect(binding.body.locked).toBe(false);
		expect(await Promise.race([pending, Promise.resolve('still pending')])).toBeNull();

		binding.fetch.mockResolvedValueOnce(Response.json({ issuer: 'Recovered CA' }));
		expect(await fetchCertIssuerFromCertstream(domain, binding)).toBe('Recovered CA');
	});

	it.each([200, 503])('retains the direct fallback budget when /sans stalls on HTTP %i', async (status) => {
		const binding = stalled(status);
		const direct = directAnswer();
		const pending = correlateSans(domain, { certstream: binding, fetchFn: direct, timeoutMs: 1000, maxRetries: 0 });
		await vi.advanceTimersByTimeAsync(301);
		expect(binding.cancel).toHaveBeenCalledOnce();
		expect(binding.body.locked).toBe(false);
		expect(direct).toHaveBeenCalledTimes(2);
		expect(await pending).toMatchObject({ queryStatus: 'ok', coOwnedDomains: ['example.net'] });
	});

	it('does not start /sans or any fallback after caller cancellation', async () => {
		const binding = { fetch: vi.fn<typeof globalThis.fetch>().mockResolvedValue(Response.json({ names: ['example.org'] })) };
		const direct = directAnswer();
		const result = await correlateSans(domain, { certstream: binding, fetchFn: direct, signal: AbortSignal.abort() });
		expect(binding.fetch).not.toHaveBeenCalled();
		expect(direct).not.toHaveBeenCalled();
		expect(result).toMatchObject({ queryStatus: 'timeout', coOwnedDomains: [] });
		expect(result.coverage.notConsulted).toContain('certstream');
	});

	it('cancels an in-flight /sans body and refrains from starting another backend', async () => {
		const binding = stalled();
		const direct = directAnswer();
		const controller = new AbortController();
		const pending = correlateSans(domain, { certstream: binding, fetchFn: direct, signal: controller.signal });
		await vi.advanceTimersByTimeAsync(1);
		expect(binding.body.locked).toBe(true);
		controller.abort();
		await vi.advanceTimersByTimeAsync(1);
		expect(binding.fetch.mock.calls[0]?.[1]?.signal?.aborted).toBe(true);
		expect(binding.cancel).toHaveBeenCalledOnce();
		expect(binding.body.locked).toBe(false);
		expect(await pending).toMatchObject({ queryStatus: 'timeout', coOwnedDomains: [] });
		expect(direct).not.toHaveBeenCalled();
	});

	const malformed = [{ badName: null }, { badName: ' ' }, { badName: ['example.org'] }];
	it.each(malformed)('rejects malformed /sans values ($badName)', async ({ badName }) => {
		const fetch = vi.fn<typeof globalThis.fetch>().mockResolvedValue(Response.json({ names: [badName] }));
		const direct = directAnswer();
		const result = await correlateSans(domain, { certstream: { fetch }, fetchFn: direct, maxRetries: 0 });
		expect(result.coOwnedDomains).toEqual(['example.net']);
		expect(direct).toHaveBeenCalledTimes(2);
	});

	it('releases the /cert-meta stream when the web posture deadline fires', async () => {
		const binding = stalled();
		const { section } = startWebPosture(domain, { certstream: binding, deadlineMs: 100 });
		await vi.advanceTimersByTimeAsync(1);
		expect(binding.body.locked).toBe(true);
		await vi.advanceTimersByTimeAsync(100);
		const cert = (await section).results.find((check) => check.category === 'cert_posture');
		expect(cert?.checkStatus).toBe('timeout');
		expect(binding.cancel).toHaveBeenCalledOnce();
		expect(binding.body.locked).toBe(false);
	});

	it('does not open /cert-meta for an already cancelled web posture section', async () => {
		const fetch = vi.fn<typeof globalThis.fetch>().mockResolvedValue(Response.json({ issuer: 'Test CA' }));
		await startWebPosture('www.example.com', { certstream: { fetch }, signal: AbortSignal.abort() }).section;
		expect(fetch).not.toHaveBeenCalled();
	});
});
