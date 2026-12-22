// SPDX-License-Identifier: BUSL-1.1

import { afterEach, describe, expect, it } from 'vitest';

/** Fires `count` anonymous explain_finding calls (no network) and returns how many were refused with 429. */
async function refusedCalls(count: number, ipFor: (index: number) => string, rateLimitKv?: KVNamespace): Promise<number> {
	const { executeMcpRequest } = await import('../src/mcp/execute');
	let refused = 0;
	for (let index = 0; index < count; index++) {
		const result = await executeMcpRequest({
			body: {
				jsonrpc: '2.0',
				id: index,
				method: 'tools/call',
				params: { name: 'explain_finding', arguments: { checkType: 'SPF', status: 'fail' } },
			},
			allowStreaming: false,
			batchMode: false,
			batchSize: 1,
			responseTransport: 'json',
			startTime: Date.now(),
			ip: ipFor(index),
			rateLimitKv,
			isAuthenticated: false,
			validateSession: false,
			serverVersion: 'test',
		});
		if (result.kind === 'response' && result.httpStatus === 429) refused++;
	}
	return refused;
}

describe('anonymous limits against IPv6 address rotation', () => {
	afterEach(async () => {
		const { resetAllRateLimits, resetGlobalDailyLimit } = await import('../src/lib/rate-limiter');
		resetAllRateLimits();
		resetGlobalDailyLimit();
	});

	it('control: one fixed address is refused after 50 calls', async () => {
		expect(await refusedCalls(70, () => '2001:db8:1:2::1')).toBe(20);
	});

	it('addresses rotated inside one /64 share the same allowance', async () => {
		expect(await refusedCalls(70, (index) => `2001:db8:1:2::${(index + 1).toString(16)}`)).toBe(20);
	});

	it('neighbouring /64s keep separate allowances', async () => {
		expect(await refusedCalls(70, (index) => `2001:db8:1:${index % 2}::1`)).toBe(0);
	});

	it('a client past its own daily cap no longer spends the total shared by every anonymous caller', async () => {
		const { FREE_IP_DAILY_LIMIT } = await import('../src/lib/config');
		const day = Math.floor(Date.now() / 86_400_000);
		const store = new Map([[`rl:ipday:2001:db8:1:2::/64:${day}`, String(FREE_IP_DAILY_LIMIT)]]);
		const kv = {
			get: async (key: string) => store.get(key) ?? null,
			put: async (key: string, value: string) => void store.set(key, value),
			delete: async (key: string) => void store.delete(key),
		} as unknown as KVNamespace;
		const globalKeys = () => [...store.keys()].filter((key) => key.includes('global'));

		expect(await refusedCalls(3, () => '2001:db8:1:2::9', kv)).toBe(3);
		expect(globalKeys()).toEqual([]);
		// Control: a client inside its cap is charged to the shared total.
		expect(await refusedCalls(1, () => '192.0.2.1', kv)).toBe(0);
		expect(globalKeys()).toHaveLength(1);
	});
});

describe('clientRateKey', () => {
	it.each([
		['2001:db8:1:2::1', '2001:db8:1:2::/64'],
		['2001:DB8:1:2:ffff:ffff:ffff:ffff', '2001:db8:1:2::/64'],
		['2001:0db8:0001:0002:0:0:0:1', '2001:db8:1:2::/64'],
		['2001:db8::1', '2001:db8:0:0::/64'],
		['::ffff:192.0.2.7', '192.0.2.7'],
		['::ffff:c000:207', '192.0.2.7'],
		['192.0.2.7', '192.0.2.7'],
		['unknown', 'unknown'],
		['bound-door', 'bound-door'],
		['key:0a1b2c3d', 'key:0a1b2c3d'],
		['', ''],
	])('%s counts as %s', async (input, expected) => {
		const { clientRateKey } = await import('../src/lib/client-ip');
		expect(clientRateKey(input)).toBe(expected);
		expect(clientRateKey(expected)).toBe(expected);
	});

	it('every exported per-client limiter counts one /64 as one client', async () => {
		const limiter = await import('../src/lib/rate-limiter');
		const { checkSessionCreateRateLimit } = await import('../src/lib/session');
		const { consumeCimdFetchRateLimit } = await import('../src/oauth/rate-limit');
		const { env } = await import('cloudflare:test');
		const kv = (env as unknown as { SESSION_STORE: KVNamespace }).SESSION_STORE;
		const allowed: Record<string, (ip: string, index: number) => boolean | Promise<boolean>> = {
			checkRateLimit: async (ip) => (await limiter.checkRateLimit(ip)).allowed,
			checkControlPlaneRateLimit: async (ip) => (await limiter.checkControlPlaneRateLimit(ip)).allowed,
			checkToolDailyRateLimit: async (ip) => (await limiter.checkToolDailyRateLimit(ip, 't', 5)).allowed,
			checkIpDailyLimit: async (ip) => (await limiter.checkIpDailyLimit(ip, undefined)).allowed,
			checkDistinctDomainDailyLimit: async (ip, index) => (await limiter.checkDistinctDomainDailyLimit(ip, `d${index}`, 5, kv)).allowed,
			acquireConcurrencySlot: (ip) => limiter.acquireConcurrencySlot(ip, 5).allowed,
			checkSessionCreateRateLimit: async (ip) => (await checkSessionCreateRateLimit(ip)).allowed,
			consumeCimdFetchRateLimit: async (ip) => !(await consumeCimdFetchRateLimit(kv, ip)).exceeded,
		};
		limiter.resetAllRateLimits();
		for (const [name, call] of Object.entries(allowed)) {
			let refused = false;
			for (let index = 0; index < 1_001 && !refused; index++) refused = !(await call(`2001:db8:9:9::${(index + 1).toString(16)}`, index));
			expect(refused, name).toBe(true);
		}
		// Release must free the slot acquire took, whichever address of the /64 it is given.
		for (let index = 0; index < 5; index++) limiter.releaseConcurrencySlot('2001:db8:9:9::abcd');
		expect(limiter.acquireConcurrencySlot('2001:db8:9:9::1', 1).allowed).toBe(true);
		limiter.resetConcurrencyLimits();
	});

	it('the owner allowlist still needs the exact address, not a neighbour in its /64', async () => {
		const { resolveTier } = await import('../src/lib/tier-auth');
		const env = { BV_API_KEY: 'synthetic-owner-key', OWNER_ALLOW_IPS: '2001:db8:1:2::1' };
		const tierFrom = async (ip: string) => (await resolveTier('synthetic-owner-key', env, ip, 'https://example.com/mcp')).tier;
		expect(await tierFrom('2001:db8:1:2::1')).toBe('owner');
		expect(await tierFrom('2001:db8:1:2::2')).toBe('partner');
	});
});
