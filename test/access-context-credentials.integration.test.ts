// SPDX-License-Identifier: BUSL-1.1

/**
 * What `get_access_context` says about stored credentials: trial keys and cached or looked-up customer keys
 * report their tier, a key that is not accepted says so, and only an unreadable store or key service says
 * unavailable. The diagnostic spends no trial use and changes no stored key;
 * a lookup at the key service counts against the shared limit.
 */

import { env, createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { resetQuotaCoordinatorState } from '../src/lib/quota-coordinator';
import { resetAllRateLimits } from '../src/lib/rate-limiter';

const metadata = { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'get_access_context', arguments: {} } };

async function sha256Hex(value: string): Promise<string> {
	const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value)));
	return Array.from(digest, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

/** The real KV namespace for reads, with every mutation recorded. */
function watchedKv() {
	const writes = vi.fn();
	const kv = {
		get: (key: string) => env.RATE_LIMIT.get(key),
		put: writes,
		delete: writes,
	} as unknown as KVNamespace;
	return { kv, writes };
}

function keyService(respond: () => Response): Fetcher {
	return { fetch: vi.fn(async () => respond()) } as unknown as Fetcher;
}

async function diagnose(token: string, overrides: Record<string, unknown> = {}) {
	const { kv, writes } = watchedKv();
	const { default: worker } = await import('../src');
	const ctx = createExecutionContext();
	const response = await worker.fetch(
		new Request('https://example.test/mcp', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '192.0.2.20', Authorization: `Bearer ${token}` },
			body: JSON.stringify(metadata),
		}),
		{
			...env,
			RATE_LIMIT: kv,
			BV_WEB: keyService(() => Response.json({ tier: null })),
			BV_WEB_INTERNAL_KEY: 'internal-key-for-the-lookup-binding-0123456789',
			...overrides,
		} as unknown as Env,
		ctx,
	);
	await waitOnExecutionContext(ctx);
	const text = await response.text();
	expect(writes).not.toHaveBeenCalled();
	expect(text).not.toContain(token);
	expect(text).not.toContain(await sha256Hex(token));
	const receipt = (JSON.parse(text) as { result: { structuredContent: Record<string, unknown> } }).result.structuredContent;
	return { status: response.status, receipt };
}

async function trialKey(maxUses: number) {
	const { createTrialKey } = await import('../src/lib/trial-keys');
	return createTrialKey(env.RATE_LIMIT, { label: 'spec', maxUses });
}

async function spendOneUse(hash: string) {
	const { resolveTrialKey } = await import('../src/lib/trial-keys');
	return resolveTrialKey(env.RATE_LIMIT, hash, undefined, env.QUOTA_COORDINATOR);
}

const rejected = { available: true, authenticated: false, effectiveTier: null, reason: 'credential_rejected' };
const unavailable = { available: false, authenticated: null, effectiveTier: null };

describe('access context for stored credentials', () => {
	beforeEach(async () => {
		resetAllRateLimits();
		await resetQuotaCoordinatorState(env.QUOTA_COORDINATOR);
	});

	it('reports a trial key tier without spending a use', async () => {
		const { rawKey, hash } = await trialKey(2);
		for (let i = 0; i < 3; i++) {
			const result = await diagnose(rawKey);
			expect(result.status).toBe(200);
			expect(result.receipt).toMatchObject({ available: true, authenticated: true, effectiveTier: 'developer' });
		}
		// Both uses are still there after three diagnostics.
		expect(await spendOneUse(hash)).toMatchObject({ authenticated: true, trialInfo: { usesRemaining: 1 } });
	});

	it('rejects a spent trial key, counting from strong state rather than the KV mirror', async () => {
		const { rawKey, hash } = await trialKey(1);
		const before = await env.RATE_LIMIT.get(`trial:${hash}`);
		await spendOneUse(hash);
		// A mirror that never saw the reservation must not make the key look usable.
		await env.RATE_LIMIT.put(`trial:${hash}`, before!);
		expect((await diagnose(rawKey)).receipt).toMatchObject(rejected);
	});

	it('rejects a revoked trial key even while KV still holds its record', async () => {
		const { revokeTrialKey } = await import('../src/lib/trial-keys');
		const { rawKey, hash } = await trialKey(5);
		const record = await env.RATE_LIMIT.get(`trial:${hash}`);
		await revokeTrialKey(env.RATE_LIMIT, hash, env.QUOTA_COORDINATOR);
		await env.RATE_LIMIT.put(`trial:${hash}`, record!);
		expect((await diagnose(rawKey)).receipt).toMatchObject(rejected);
	});

	it('reports a cached customer key tier without asking the key service', async () => {
		const token = 'synthetic-cached-customer-key';
		await env.RATE_LIMIT.put(`tier:${await sha256Hex(token)}`, JSON.stringify({ tier: 'enterprise', revokedAt: null }));
		const service = keyService(() => Response.json({ tier: null }));
		const result = await diagnose(token, { BV_WEB: service });
		expect(result.receipt).toMatchObject({ authenticated: true, effectiveTier: 'enterprise' });
		expect(service.fetch).not.toHaveBeenCalled();
	});

	it('rejects a cached revocation', async () => {
		const token = 'synthetic-cached-revoked-key';
		await env.RATE_LIMIT.put(`tier:${await sha256Hex(token)}`, JSON.stringify({ tier: 'free', revokedAt: Date.now() }));
		expect((await diagnose(token)).receipt).toMatchObject(rejected);
	});

	it('looks up an uncached customer key and caches nothing', async () => {
		const result = await diagnose('synthetic-uncached-customer-key', { BV_WEB: keyService(() => Response.json({ tier: 'developer' })) });
		expect(result.receipt).toMatchObject({ authenticated: true, effectiveTier: 'developer' });
	});

	it('rejects a key that nothing knows', async () => {
		const result = await diagnose('synthetic-typing-mistake');
		expect(result.status).toBe(200);
		expect(result.receipt).toMatchObject(rejected);
	});

	it('rejects an expired trial key', async () => {
		const { rawKey, hash } = await trialKey(5);
		const record = JSON.parse((await env.RATE_LIMIT.get(`trial:${hash}`))!) as Record<string, unknown>;
		await env.RATE_LIMIT.put(`trial:${hash}`, JSON.stringify({ ...record, expiresAt: Date.now() - 1000 }));
		expect((await diagnose(rawKey)).receipt).toMatchObject(rejected);
	});

	it('rejects a key whose trial record is corrupt, as an ordinary call does', async () => {
		const token = 'synthetic-corrupt-trial-key';
		await env.RATE_LIMIT.put(`trial:${await sha256Hex(token)}`, 'not json');
		expect((await diagnose(token)).receipt).toMatchObject(rejected);
	});

	it('spends the same lookup allowance as an ordinary call, wherever it runs', async () => {
		const { AUTH_RESOLUTION_MINUTE_LIMIT, resolveTier } = await import('../src/lib/tier-auth');
		const service = keyService(() => Response.json({ tier: 'developer' }));
		const auth = { ...env, BV_WEB: service, BV_WEB_INTERNAL_KEY: 'internal-key-for-the-lookup-binding-0123456789' };
		const attempt = (n: number, ip: string) =>
			resolveTier(`synthetic-guess-${n}`, auth, ip, 'https://example.test/mcp', { readOnly: true });
		// The shared window refills at each clock minute, so a run that crosses one gets up to twice the limit.
		let result: Awaited<ReturnType<typeof attempt>> | undefined;
		for (let i = 0; i <= 2 * AUTH_RESOLUTION_MINUTE_LIMIT && !result?.rateLimited; i++) {
			if (i % 20 === 0) resetAllRateLimits(); // Another isolate starts with an empty memory.
			result = await attempt(i, '192.0.2.21');
		}
		expect(result).toMatchObject({ authenticated: false, rateLimited: true });
	});

	it('says unavailable when the key service fails', async () => {
		const result = await diagnose('synthetic-during-outage', { BV_WEB: keyService(() => new Response('', { status: 500 })) });
		expect(result.status).toBe(503);
		expect(result.receipt).toMatchObject(unavailable);
	});

	it('says unavailable, not rejected, when the key store cannot be read', async () => {
		const broken = {
			get: async () => {
				throw new Error('store down');
			},
		} as unknown as KVNamespace;
		const result = await diagnose('synthetic-during-store-outage', { RATE_LIMIT: broken });
		expect(result.status).toBe(503);
		expect(result.receipt).toMatchObject(unavailable);
	});
});
