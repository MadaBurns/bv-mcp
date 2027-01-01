// SPDX-License-Identifier: BUSL-1.1

import { afterEach, describe, expect, it, vi } from 'vitest';
import { BLACKVEIL_BRAND_DRIFT_RECEIVER } from '../src/lib/brand-drift-receiver';
import { BRAND_WEBHOOK_PEER_SECRET_KEYS, defaultDeliverWebhook, type DefaultWebhookDeliveryOptions } from '../src/queue/brand-audit-consumer';
import type { WatchNoticeFault } from '../src/lib/queue-failure-causes';
import { BRAND_AUDIT_WATCH_CHANGE_ROWS_MAX, BRAND_AUDIT_WATCH_WEBHOOK_MAX_BODY_BYTES } from '../src/schemas/brand-audit-watch-webhook';

const savedFetch = globalThis.fetch;

afterEach(() => {
	globalThis.fetch = savedFetch;
	vi.restoreAllMocks();
});

describe('defaultDeliverWebhook', () => {
	it('uses public safeFetch without an internal credential for customer URLs', async () => {
		const cancelled = vi.fn();
		const fetchMock = vi.fn().mockResolvedValue(new Response(new ReadableStream<Uint8Array>({ cancel: cancelled }), { status: 200 }));
		globalThis.fetch = fetchMock as unknown as typeof fetch;

		const delivered = await defaultDeliverWebhook('https://hooks.example.com/brand-audit', { auditId: 'audit-1' });

		expect(delivered).toBe(true);
		expect(cancelled).toHaveBeenCalledOnce();
		expect(fetchMock).toHaveBeenCalledOnce();
		const init = fetchMock.mock.calls[0]![1] as RequestInit;
		expect(init.redirect).toBe('manual');
		expect(init.signal).toBeInstanceOf(AbortSignal);
		expect(new Headers(init.headers).has('Authorization')).toBe(false);
	});

	it('uses the BV_WEB service binding and dedicated bearer only for the exact BlackVeil receiver', async () => {
		const authToken = 'w'.repeat(32);
		const bindingFetch = vi.fn().mockResolvedValue(new Response(null, { status: 204 }));
		const publicFetch = vi.fn();
		globalThis.fetch = publicFetch as unknown as typeof fetch;

		const delivered = await defaultDeliverWebhook(
			'https://www.blackveilsecurity.com/api/webhooks/brand-drift?t=watch-token',
			{ auditId: 'audit-1' },
			5_000,
			{
				blackVeilBinding: { fetch: bindingFetch as unknown as typeof fetch },
				authToken,
				peerAuthTokens: [],
			},
		);

		expect(delivered).toBe(true);
		expect(publicFetch).not.toHaveBeenCalled();
		expect(bindingFetch).toHaveBeenCalledOnce();
		const [requestUrl, init] = bindingFetch.mock.calls[0] as [string, RequestInit];
		expect(requestUrl).toBe('https://bv-web-internal/api/webhooks/brand-drift?t=watch-token');
		expect(new Headers(init.headers).get('Authorization')).toBe(`Bearer ${authToken}`);
		expect(init.redirect).toBe('manual');
	});

	it('delivers the full 200-row first-party contract through the trusted service binding', async () => {
		const bindingFetch = vi.fn().mockResolvedValue(new Response(null, { status: 204 }));
		const payload = {
			schemaVersion: 1,
			watchId: 'watch-max',
			auditId: 'audit-max',
			target: 'example.com',
			interval: 'daily',
			detectedAt: 1_750_000_000_000,
			previousHash: 'a'.repeat(64),
			currentHash: 'b'.repeat(64),
			changes: {
				added: Array.from({ length: BRAND_AUDIT_WATCH_CHANGE_ROWS_MAX }, (_, index) => ({
					domain: `candidate-${index}.example`,
					bucket: 'impersonation',
				})),
				removed: [],
				modified: [],
			},
		};

		await expect(
			defaultDeliverWebhook(
				'https://www.blackveilsecurity.com/api/webhooks/brand-drift?t=watch-token',
				payload,
				5_000,
				{
					blackVeilBinding: { fetch: bindingFetch as unknown as typeof fetch },
					authToken: 'w'.repeat(32),
					peerAuthTokens: [],
				},
			),
		).resolves.toBe(true);
		const init = bindingFetch.mock.calls[0]?.[1] as RequestInit;
		expect(JSON.parse(String(init.body)).changes.added).toHaveLength(BRAND_AUDIT_WATCH_CHANGE_ROWS_MAX);
	});

	it('rejects an encoded body above the explicit cross-worker limit before fetch', async () => {
		const publicFetch = vi.fn();
		globalThis.fetch = publicFetch as unknown as typeof fetch;

		await expect(
			defaultDeliverWebhook('https://hooks.example.com/brand-audit', {
				padding: 'x'.repeat(BRAND_AUDIT_WATCH_WEBHOOK_MAX_BODY_BYTES),
			}),
		).resolves.toBe(false);
		expect(publicFetch).not.toHaveBeenCalled();
	});

	it('fails trusted delivery closed when the binding or strong dedicated key is absent', async () => {
		const publicFetch = vi.fn();
		globalThis.fetch = publicFetch as unknown as typeof fetch;
		const target = 'https://www.blackveilsecurity.com/api/webhooks/brand-drift?t=watch-token';

		expect(await defaultDeliverWebhook(target, {}, 5_000)).toBe(false);
		expect(
			await defaultDeliverWebhook(target, {}, 5_000, {
				blackVeilBinding: { fetch: vi.fn() as unknown as typeof fetch },
				authToken: 'too-short',
				peerAuthTokens: [],
			}),
		).toBe(false);
		expect(
			await defaultDeliverWebhook(target, {}, 5_000, {
				blackVeilBinding: { fetch: vi.fn() as unknown as typeof fetch },
				authToken: 'w'.repeat(32),
			}),
		).toBe(false);
		expect(publicFetch).not.toHaveBeenCalled();
	});

	it('fails closed when the webhook bearer aliases any other MCP-held secret', async () => {
		const shared = 'shared-mcp-capability-value-32-bytes-minimum';
		const bindingFetch = vi.fn();
		const publicFetch = vi.fn();
		globalThis.fetch = publicFetch as unknown as typeof fetch;

		expect(BRAND_WEBHOOK_PEER_SECRET_KEYS).toEqual(
			expect.arrayContaining([
				'BV_API_KEY',
				'BV_WEB_INTERNAL_KEY',
				'BV_MCP_M365_KEY',
				'BV_MCP_OAUTH_MINT_KEY',
				'BV_MCP_OAUTH_REVOKE_KEY',
				'BV_MCP_TOOL_DELEGATION_KEY',
				'BV_MCP_WATCH_CLEANUP_KEY',
				'BV_MCP_TENANT_KEY',
				'BV_INTERNAL_DEV_KEY',
				'BV_INTERNAL_DEV_KEY_2',
				'CERTSPOTTER_TOKEN',
				'CF_ANALYTICS_TOKEN',
			]),
		);
		expect(
			await defaultDeliverWebhook('https://www.blackveilsecurity.com/api/webhooks/brand-drift?t=watch-token', {}, 5_000, {
				blackVeilBinding: { fetch: bindingFetch as unknown as typeof fetch },
				authToken: shared,
				peerAuthTokens: [undefined, shared],
			}),
		).toBe(false);
		expect(bindingFetch).not.toHaveBeenCalled();
		expect(publicFetch).not.toHaveBeenCalled();
	});

	it('never sends the capability to lookalike or customer hosts', async () => {
		const publicFetch = vi.fn().mockResolvedValue(new Response(null, { status: 204 }));
		const bindingFetch = vi.fn();
		globalThis.fetch = publicFetch as unknown as typeof fetch;
		const authToken = 'w'.repeat(32);

		// The lookalike is rejected by outbound URL policy before fetch; the
		// ordinary customer host is delivered publicly without the capability.
		expect(
			await defaultDeliverWebhook('https://www.blackveilsecurity.com.evil.example/api/webhooks/brand-drift?t=x', {}, 5_000, {
				blackVeilBinding: { fetch: bindingFetch as unknown as typeof fetch },
				authToken,
			}),
		).toBe(false);
		expect(
			await defaultDeliverWebhook('https://hooks.example.com/api/webhooks/brand-drift?t=x', {}, 5_000, {
				blackVeilBinding: { fetch: bindingFetch as unknown as typeof fetch },
				authToken,
			}),
		).toBe(true);

		expect(bindingFetch).not.toHaveBeenCalled();
		for (const [, init] of publicFetch.mock.calls as Array<[string, RequestInit]>) {
			expect(new Headers(init.headers).has('Authorization')).toBe(false);
			expect(init.redirect).toBe('manual');
		}
	});

	it('does not follow a trusted receiver redirect or fall back to public fetch', async () => {
		const cancelled = vi.fn();
		const bindingFetch = vi.fn().mockResolvedValue(
			new Response(new ReadableStream<Uint8Array>({ cancel: cancelled }), {
				status: 302,
				headers: { Location: 'https://attacker.example/collect' },
			}),
		);
		const publicFetch = vi.fn();
		globalThis.fetch = publicFetch as unknown as typeof fetch;

		const delivered = await defaultDeliverWebhook('https://www.blackveilsecurity.com/api/webhooks/brand-drift?t=watch-token', {}, 5_000, {
			blackVeilBinding: { fetch: bindingFetch as unknown as typeof fetch },
			authToken: 'w'.repeat(32),
			peerAuthTokens: [],
		});

		expect(delivered).toBe(false);
		expect(bindingFetch).toHaveBeenCalledOnce();
		expect(publicFetch).not.toHaveBeenCalled();
		expect(cancelled).toHaveBeenCalledOnce();
	});

	it('aborts a stalled delivery and returns false', async () => {
		let requestSignal: AbortSignal | null | undefined;
		globalThis.fetch = vi.fn().mockImplementation((_input: RequestInfo | URL, init?: RequestInit) => {
			requestSignal = init?.signal;
			return new Promise<Response>((_resolve, reject) => {
				init?.signal?.addEventListener('abort', () => reject(init.signal?.reason), { once: true });
			});
		}) as unknown as typeof fetch;

		const delivered = await defaultDeliverWebhook('https://hooks.example.com/brand-audit', { auditId: 'audit-1' }, 5);

		expect(delivered).toBe(false);
		expect(requestSignal?.aborted).toBe(true);
	});

	// #1676: every failure returned false and nothing said that it happened, or why.
	describe('says why a delivery failed', () => {
		const customerUrl = 'https://hooks.example.com/brand-audit?token=receiver-secret';
		const receiverUrl = `${BLACKVEIL_BRAND_DRIFT_RECEIVER}?t=watch-token`;
		const answering = (status: number) => vi.fn().mockImplementation(async () => new Response(null, { status }));
		const ownService = (fetchMock: unknown) => ({
			blackVeilBinding: { fetch: fetchMock as typeof fetch },
			authToken: 'w'.repeat(32),
			peerAuthTokens: [],
		});
		const refusing = () => vi.fn().mockRejectedValue(new Error('connect failed: https://hooks.example.com/brand-audit?token=receiver-secret'));
		const stalled = () =>
			vi.fn().mockImplementation(
				(_input: RequestInfo | URL, init?: RequestInit) =>
					new Promise<Response>((_resolve, reject) => {
						init?.signal?.addEventListener('abort', () => reject(init.signal?.reason), { once: true });
					}),
			);
		const failures = (spy: { mock: { calls: unknown[][] } }) =>
			spy.mock.calls.map(([line]) => String(line)).filter((line) => line.includes('watch_webhook_delivery_failed'));

		it.each([
			['a 500 answer', customerUrl, answering(500), { reason: 'http_status', statusClass: '5xx' }],
			['a redirect', customerUrl, answering(302), { reason: 'http_status', statusClass: '3xx' }],
			['a timeout', customerUrl, stalled(), { reason: 'timeout' }],
			['a refused connection', customerUrl, refusing(), { reason: 'request_failed' }],
			['a missing key', receiverUrl, answering(200), { reason: 'receiver_not_configured', ourFault: true }],
		])('%s writes one log line with its reason', async (_name, url, fetchMock, expected) => {
			globalThis.fetch = fetchMock as unknown as typeof fetch;
			const log = vi.spyOn(console, 'log').mockImplementation(() => {});

			expect(await defaultDeliverWebhook(url, { target: 'payload-marker.example' }, 20, { watchId: 'watch-1' })).toBe(false);

			const lines = failures(log);
			expect(lines).toHaveLength(1);
			expect(JSON.parse(lines[0]!).details).toEqual({ watchId: 'watch-1', ourFault: false, ...expected });
			expect(lines[0]).not.toMatch(/https?:|hooks\.example|receiver-secret|watch-token|payload-marker/);
		});

		it('ours: signing fails before the notice is sent to a customer address', async () => {
			const publicFetch = answering(204);
			globalThis.fetch = publicFetch as unknown as typeof fetch;
			const log = vi.spyOn(console, 'log').mockImplementation(() => {});
			vi.spyOn(crypto.subtle, 'importKey').mockRejectedValue(new Error('signing-secret-marker'));
			const onOurFault = vi.fn();

			const options = { watchId: 'watch-1', signingSecret: 's'.repeat(40), onOurFault };
			expect(await defaultDeliverWebhook(customerUrl, {}, 5_000, options)).toBe(false);

			expect(publicFetch).not.toHaveBeenCalled();
			expect(onOurFault.mock.calls).toEqual([['signing_failed']]);
			const lines = failures(log);
			expect(lines).toHaveLength(1);
			expect(JSON.parse(lines[0]!).details).toEqual({ watchId: 'watch-1', reason: 'signing_failed', ourFault: true });
			expect(lines[0]).not.toContain('signing-secret-marker');
		});

		it('a payload above the limit has its own reason', async () => {
			const log = vi.spyOn(console, 'log').mockImplementation(() => {});
			const onOurFault = vi.fn();
			await defaultDeliverWebhook(customerUrl, { padding: 'x'.repeat(BRAND_AUDIT_WATCH_WEBHOOK_MAX_BODY_BYTES) }, 20, {
				watchId: 'watch-1',
				onOurFault,
			});
			expect(onOurFault.mock.calls).toEqual([['payload_rejected']]);
			const lines = failures(log);
			expect(lines).toHaveLength(1);
			expect(JSON.parse(lines[0]!).details).toEqual({ watchId: 'watch-1', ourFault: true, reason: 'payload_too_large' });
		});

		it.each([customerUrl, receiverUrl])('counts a JSON encoding failure before contacting receiver %#', async (url) => {
			const fetchMock = answering(204);
			globalThis.fetch = fetchMock as unknown as typeof fetch;
			const log = vi.spyOn(console, 'log').mockImplementation(() => {});
			const onOurFault = vi.fn();
			const options = { watchId: 'watch-1', onOurFault, ...ownService(fetchMock) };
			expect(await defaultDeliverWebhook(url, { value: 1n }, 20, options)).toBe(false);
			expect(fetchMock).not.toHaveBeenCalled();
			expect(onOurFault.mock.calls).toEqual([['payload_rejected']]);
			expect(failures(log)).toHaveLength(1);
		});

		it('names the exact status of our own receiver, but only the class for a customer address', async () => {
			globalThis.fetch = answering(401) as unknown as typeof fetch;
			const log = vi.spyOn(console, 'log').mockImplementation(() => {});
			await defaultDeliverWebhook(receiverUrl, {}, 5_000, { watchId: 'watch-1', ...ownService(answering(401)) });
			await defaultDeliverWebhook(customerUrl, {}, 5_000, { watchId: 'watch-1' });
			const [own, customer] = failures(log).map((line) => JSON.parse(line).details);
			expect(own).toMatchObject({ statusClass: '4xx', status: '401' });
			expect(customer).not.toHaveProperty('status');
		});

		it('a delivery that arrives writes no failure line', async () => {
			globalThis.fetch = answering(204) as unknown as typeof fetch;
			const log = vi.spyOn(console, 'log').mockImplementation(() => {});
			expect(await defaultDeliverWebhook(customerUrl, {}, 5_000, { watchId: 'watch-1' })).toBe(true);
			expect(failures(log)).toHaveLength(0);
		});

		// Only a fault on our side reaches the operator alert.
		type FaultCase = [name: string, url: string, options: DefaultWebhookDeliveryOptions, publicFetch: unknown, cause: WatchNoticeFault | null];
		const faultCases: FaultCase[] = [
			['ours: a missing key', receiverUrl, {}, answering(200), 'receiver_not_configured'],
			['ours: our service does not answer', receiverUrl, ownService(stalled()), null, 'receiver_outage'],
			['ours: our service cannot be reached', receiverUrl, ownService(refusing()), null, 'receiver_outage'],
			['the customer: the address answers 404', customerUrl, {}, answering(404), null],
			['the customer: the address answers 500', customerUrl, {}, answering(500), null],
			['cannot be told: a customer address times out', customerUrl, {}, stalled(), null],
			['cannot be told: a customer address cannot be reached', customerUrl, {}, refusing(), null],
			...[302, 400, 404, 405, 413, 415, 422].map(
				(status): FaultCase => [`ours: our service answers ${status}`, receiverUrl, ownService(answering(status)), null, 'receiver_refused'],
			),
			...[408, 429, 500, 503].map(
				(status): FaultCase => [`ours: our service answers ${status}`, receiverUrl, ownService(answering(status)), null, 'receiver_outage'],
			),
			...[401, 403].map(
				(status): FaultCase => [`cannot be told: our service answers ${status}`, receiverUrl, ownService(answering(status)), null, null],
			),
			...[302, 400, 401, 408, 413, 422, 429, 503].map(
				(status): FaultCase => [`the customer: the address answers ${status}`, customerUrl, {}, answering(status), null],
			),
		];
		it.each(faultCases)('%s', async (_name, url, options, publicFetch, cause) => {
			globalThis.fetch = (publicFetch ?? vi.fn()) as unknown as typeof fetch;
			const log = vi.spyOn(console, 'log').mockImplementation(() => {});
			const onOurFault = vi.fn();

			expect(await defaultDeliverWebhook(url, {}, 20, { watchId: 'watch-1', onOurFault, ...options })).toBe(false);

			expect(onOurFault.mock.calls).toEqual(cause ? [[cause]] : []);
			const lines = failures(log);
			expect(lines).toHaveLength(1);
			expect(JSON.parse(lines[0]!).details.ourFault).toBe(cause !== null);
		});
	});
});
