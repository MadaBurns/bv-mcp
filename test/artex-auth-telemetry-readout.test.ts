// SPDX-License-Identifier: BUSL-1.1

import { createExecutionContext, env, waitOnExecutionContext } from 'cloudflare:test';
import { expect, it, vi } from 'vitest';
import worker from '../src';

it.each([
	{ quotaAllowsLookup: true, expectedStatus: 401, expectedLookups: 1 },
	{ quotaAllowsLookup: false, expectedStatus: 429, expectedLookups: 0 },
])('measures ingress telemetry for HTTP $expectedStatus', async ({ quotaAllowsLookup, expectedStatus, expectedLookups }) => {
	const credential = 'synthetic-invalid-credential';
	const writeDataPoint = vi.fn();
	const send = vi.fn(async () => undefined);
	const put = vi.fn<(key: string) => Promise<void>>(async () => undefined);
	const lookup = vi.fn(async () => Response.json({ tier: null }));
	const dispatch = vi.fn(async () => ({
		allowed: quotaAllowsLookup,
		minuteRemaining: quotaAllowsLookup ? 59 : 0,
		hourRemaining: 599,
		retryAfterMs: quotaAllowsLookup ? undefined : 1500,
	}));
	const localEnv = {
		...env,
		BV_WEB: { fetch: lookup },
		BV_WEB_INTERNAL_KEY: 'synthetic-lookup-binding-key',
		MCP_ANALYTICS: { writeDataPoint },
		MCP_ANALYTICS_QUEUE: { send },
		RATE_LIMIT: { get: async () => null, put, delete: async () => undefined },
		QUOTA_COORDINATOR: { getByName: () => ({ dispatch }) },
	} as unknown as Env;
	const ctx = createExecutionContext();
	const request = new Request('https://example.test/mcp', {
		method: 'POST',
		headers: {
			Authorization: `Bearer ${credential}`,
			'CF-Connecting-IP': '192.0.2.10',
			'User-Agent': 'Claude-User synthetic-private',
			'Content-Type': 'application/json',
		},
		body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
	});
	const result = await worker.fetch(request, localEnv, ctx);
	await waitOnExecutionContext(ctx);
	expect(result.status).toBe(expectedStatus);
	expect(dispatch).toHaveBeenCalled();
	expect(lookup).toHaveBeenCalledTimes(expectedLookups);
	expect(await result.text()).not.toContain(credential);
	expect(writeDataPoint).toHaveBeenCalledOnce();
	expect(writeDataPoint).toHaveBeenCalledWith({
		indexes: ['mcp_http_error'],
		blobs: ['initialize', 'claude_connector', quotaAllowsLookup ? 'credential_rejected' : 'auth_throttled'],
		doubles: [expectedStatus],
	});
	expect(send).not.toHaveBeenCalled();
	expect(put.mock.calls.some(([key]) => String(key).startsWith('fuzz:'))).toBe(false);
});
