// SPDX-License-Identifier: BUSL-1.1

import { createExecutionContext, env, waitOnExecutionContext } from 'cloudflare:test';
import { afterEach, describe, expect, it, vi } from 'vitest';
import worker from '../src';
import { ACTIVE_SESSIONS, resetSessions, SESSION_TTL_MS } from '../src/lib/session';

async function rpc(method: string, session?: string) {
	const ctx = createExecutionContext();
	const params = method === 'initialize'
		? { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'anthropic/claudeai', version: '1' } }
		: {};
	const response = await worker.fetch(
		new Request('https://example.com/mcp', {
			method: 'POST',
			headers: {
				'Content-Type': 'application/json',
				'User-Agent': 'Claude-User',
				...(session && { 'Mcp-Session-Id': session, 'MCP-Protocol-Version': '2025-11-25' }),
			},
			body: JSON.stringify({ jsonrpc: '2.0', ...(method === 'notifications/initialized' ? {} : { id: 1 }), method, params }),
		}),
		env,
		ctx,
	);
	await waitOnExecutionContext(ctx);
	return response;
}

async function initialize() {
	const response = await rpc('initialize');
	expect(response.status).toBe(200);
	const session = response.headers.get('Mcp-Session-Id');
	if (!session) throw new Error('Missing session');
	expect((await rpc('notifications/initialized', session)).status).toBe(202);
	return session;
}

afterEach(() => {
	vi.restoreAllMocks();
	resetSessions();
});

// Isolate transport expiry from the shorter OAuth JWT lifetime. The simulated
// clock advances in the Worker only. At exactly 120 minutes KV could already
// have evicted a record, so this test pins the same-isolate comparison only.
describe('Claude connector idle session boundary', () => {
	it.each([119, 120, 121])('handles %i minutes since the last request', async (minutes) => {
		const now = Date.now();
		const clock = vi.spyOn(Date, 'now').mockReturnValue(now);
		expect(SESSION_TTL_MS).toBe(120 * 60_000);
		const session = await initialize();
		expect(ACTIVE_SESSIONS.has(session)).toBe(true);
		clock.mockReturnValue(now + minutes * 60_000);
		const result = await rpc('tools/list', session);
		if (minutes <= 120) {
			expect(result.status).toBe(200);
			expect(ACTIVE_SESSIONS.get(session)?.lastAccessedAt).toBe(now + minutes * 60_000);
			return;
		}
		expect(result.status).toBe(404);
		expect(result.headers.has('www-authenticate')).toBe(false);
		expect(ACTIVE_SESSIONS.has(session)).toBe(false);
		const replacement = await initialize();
		expect(replacement).not.toBe(session);
		expect((await rpc('tools/list', replacement)).status).toBe(200);
	});
});
