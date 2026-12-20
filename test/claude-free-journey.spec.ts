// SPDX-License-Identifier: BUSL-1.1
import { createExecutionContext, env, waitOnExecutionContext } from 'cloudflare:test';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import worker from '../src';
import { FREE_DISTINCT_DOMAIN_DAILY_LIMIT, FREE_TOOL_DAILY_LIMITS } from '../src/lib/config';
import { resetAllRateLimits, resetGlobalDailyLimit } from '../src/lib/rate-limiter';
import { resetSessions } from '../src/lib/session';
import { createDohResponse } from './helpers/dns-mock';

// Durable Object storage persists between tests. Give each case its own synthetic IPs.

async function post(ip: string, method: string, params: object, session?: string) {
	const ctx = createExecutionContext();
	const request = new Request('https://example.test/mcp', {
		method: 'POST',
		headers: {
			'Content-Type': 'application/json',
			'CF-Connecting-IP': ip,
			'User-Agent': 'Claude-User',
			...(session && { 'Mcp-Session-Id': session }),
		},
		body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
	});
	const response = await worker.fetch(request, {
		...env, ENABLE_OAUTH: 'true', OAUTH_SIGNING_SECRET: 'a'.repeat(32), OAUTH_ISSUER: 'https://oauth.example.test',
	} as Env, ctx);
	await waitOnExecutionContext(ctx);
	return response;
}

async function connect(ip: string, name = 'claude-code') {
	const response = await post(ip, 'initialize', { clientInfo: { name, version: '1.0' }, capabilities: {}, protocolVersion: '2025-11-25' });
	expect(response.status).toBe(200);
	const session = response.headers.get('mcp-session-id');
	expect(session).toBeTruthy();
	return {
		session,
		list: () => post(ip, 'tools/list', {}, session!),
		check: (domain: string) => post(ip, 'tools/call', { name: 'check_spf', arguments: { domain } }, session!),
	};
}

function reset() {
	resetSessions();
	resetAllRateLimits();
	resetGlobalDailyLimit();
	vi.restoreAllMocks();
}

beforeEach(() => {
	reset();
	vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
		const url = new URL(input instanceof Request ? input.url : String(input));
		const name = url.searchParams.get('name') ?? '';
		const txt = ['TXT', '16'].includes(url.searchParams.get('type') ?? '');
		const type = txt ? 16 : 1;
		return createDohResponse([{ name, type }], [{ name, type, TTL: 60, data: txt ? '"v=spf1 -all"' : '192.0.2.1' }]);
	});
});
afterEach(reset);

describe('Anonymous connector sessions on synthetic proxy egress', () => {
	it('discovers tools, runs a measured SPF check and challenges a paid request', async () => {
		const sharedIp = '192.0.2.41';
		const client = await connect(sharedIp);
		const listing = await client.list();
		expect(listing.status).toBe(200);
		const tools = (await listing.json<{ result: { tools: { name: string }[] } }>()).result.tools;
		expect(tools.map((tool) => tool.name)).toEqual(expect.arrayContaining(['check_spf', 'batch_scan']));
		const reply = await client.check('first.example.com');
		expect(reply.status).toBe(200);
		expect(reply.headers.get('x-quota-tier')).toBe('free');
		expect(await reply.json()).toMatchObject({ result: { structuredContent: { passed: true } } });
		expect(globalThis.fetch).toHaveBeenCalled();
		const paid = await post(sharedIp, 'tools/call', { name: 'batch_scan', arguments: { domains: ['first.example.com'] } }, client.session!);
		expect(paid.status).toBe(401);
		expect(paid.headers.get('www-authenticate')).toContain('resource_metadata=');
		expect(await paid.json()).toMatchObject({ error: { code: -32003 } });
		const recovered = await client.check('first.example.com');
		expect(recovered.status).toBe(200);
		expect(recovered.headers.get('x-quota-tier')).toBe('free');
		expect(await recovered.json()).toMatchObject({ result: { structuredContent: { passed: true } } });
	});

	it('shares the tool allowance across sessions at one IP but isolates a separate egress IP', async () => {
		const sharedIp = '192.0.2.42';
		const independentIp = '198.51.100.42';
		const first = await connect(sharedIp);
		for (let i = 0; i < FREE_TOOL_DAILY_LIMITS.check_spf; i++) {
			const response = await first.check('same.example.com');
			expect(response.status).toBe(200);
			expect(response.headers.get('x-quota-remaining')).toBe(String(FREE_TOOL_DAILY_LIMITS.check_spf - i - 1));
		}
		const second = await connect(sharedIp, 'anthropic/claudeai');
		expect(second.session).not.toBe(first.session);
		expect((await second.list()).status).toBe(200);
		const blocked = await second.check('same.example.com');
		expect(blocked.status).toBe(429);
		expect(blocked.headers.get('x-quota-remaining')).toBe('0');
		expect(await blocked.json()).toMatchObject({ error: { message: expect.stringContaining('check_spf') } });
		const other = await connect(independentIp);
		const fresh = await other.check('same.example.com');
		expect(fresh.status).toBe(200);
		expect(fresh.headers.get('x-quota-remaining')).toBe(String(FREE_TOOL_DAILY_LIMITS.check_spf - 1));
	});

	it('shares the distinct domain budget while permitting a previously checked domain', async () => {
		const sharedIp = '192.0.2.43';
		const independentIp = '198.51.100.43';
		const first = await connect(sharedIp);
		for (let i = 0; i < FREE_DISTINCT_DOMAIN_DAILY_LIMIT; i++) {
			expect((await first.check(`target-${i}.example.com`)).status).toBe(200);
		}
		const second = await connect(sharedIp, 'anthropic/claudeai');
		const blocked = await second.check('new.example.com');
		expect(blocked.status).toBe(429);
		expect(await blocked.json()).toMatchObject({ error: { message: expect.stringContaining('distinct domains') } });
		expect((await second.check('target-0.example.com')).status).toBe(200);
		const other = await connect(independentIp);
		expect((await other.check('new.example.com')).status).toBe(200);
	});
});
