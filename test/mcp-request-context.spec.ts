// SPDX-License-Identifier: BUSL-1.1

import { createExecutionContext, env, waitOnExecutionContext } from 'cloudflare:test';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { hashForAnalytics } from '../src/lib/analytics';
import { openLegacySseStream, resetLegacySseState } from '../src/lib/legacy-sse';
import { createSession, resetSessions } from '../src/lib/session';

// Observe real HTTP dispatch so a route that bypasses the shared builder also fails.
vi.mock('../src/mcp/request', async (importOriginal) => {
	const actual = await importOriginal<typeof import('../src/mcp/request')>();
	return { ...actual, parseJsonRpcRequest: vi.fn(actual.parseJsonRpcRequest) };
});
vi.mock('../src/mcp/execute', async (importOriginal) => {
	const actual = await importOriginal<typeof import('../src/mcp/execute')>();
	return { ...actual, executeMcpRequest: vi.fn(actual.executeMcpRequest) };
});
vi.mock('../src/mcp/http-request', async (importOriginal) => {
	const actual = await importOriginal<typeof import('../src/mcp/http-request')>();
	return { ...actual, buildHttpExecutionOptions: vi.fn(actual.buildHttpExecutionOptions) };
});

afterEach(() => {
	resetLegacySseState();
	resetSessions();
	vi.clearAllMocks();
});

describe('MCP HTTP request construction', () => {
	it.each([
		{ legacy: false, batchSize: 0 },
		{ legacy: false, batchSize: 1 },
		{ legacy: false, batchSize: 2 },
		{ legacy: true, batchSize: 0 },
		{ legacy: true, batchSize: 1 },
		{ legacy: true, batchSize: 2 },
	])('parses once and preserves the transport contract (legacy=$legacy batchSize=$batchSize)', async ({ legacy, batchSize }) => {
		const batch = batchSize > 0;
		const accept = batchSize === 1 ? 'text/event-stream' : 'application/json';
		const { default: worker } = await import('../src');
		const { parseJsonRpcRequest } = await import('../src/mcp/request');
		const { executeMcpRequest } = await import('../src/mcp/execute');
		const { buildHttpExecutionOptions } = await import('../src/mcp/http-request');
		const sessionId = await createSession();
		const url = legacy
			? `https://example.test/mcp/messages?sessionId=${sessionId}&tool_profile=core`
			: 'https://example.test/mcp?tool_profile=core';
		if (legacy) openLegacySseStream(sessionId, url);
		const ping = { jsonrpc: '2.0', method: 'ping', id: 1 };
		const entries = batchSize === 2 ? [ping, { ...ping, id: 2 }] : [ping];
		const bindings = {
			...env,
			BV_API_KEY: 'synthetic-request-context',
			GLOBAL_DAILY_TOOL_LIMIT: '23456',
			ANALYTICS_PII_LEVEL: 'standard',
			SCAN_TIMEOUT_MS: '17000',
		};
		const request = new Request<unknown, IncomingRequestCfProperties>(url, {
			method: 'POST',
			cf: { asn: 64496, asOrganization: 'Example', country: 'NZ', colo: 'XYZ' } as IncomingRequestCfProperties,
			headers: {
				Authorization: 'Bearer ' + bindings.BV_API_KEY,
				'Content-Type': 'application/json',
				Accept: accept,
				'cf-ipcountry': 'AU',
				'Mcp-Session-Id': legacy ? 'ignored-legacy-header' : sessionId,
				'MCP-Protocol-Version': '2025-11-25',
				'cf-ray': 'synthetic-ray',
			},
			body: JSON.stringify(batch ? entries : ping),
		});
		const ctx = createExecutionContext();
		const response = await worker.fetch(request, bindings, ctx);
		await waitOnExecutionContext(ctx);
		expect(response.status).toBe(legacy ? 202 : 200);
		const calls = vi.mocked(executeMcpRequest).mock.calls;
		expect(calls.map(([options]) => options.body)).toEqual(entries);
		for (const [options] of calls) {
			expect(options).toMatchObject({
				sessionId,
				existingSessionId: sessionId,
				sessionHash: hashForAnalytics(sessionId),
				isAuthenticated: true,
				correlationId: 'synthetic-ray',
				country: 'NZ',
				asn: 64496,
				asOrg: 'Example',
				globalDailyLimit: 23456,
				analyticsPiiLevel: 'standard',
				scanTimeoutMs: 17000,
				batchMode: batch,
				batchSize: entries.length,
				allowStreaming: !legacy && !batch,
				responseTransport: legacy || accept === 'text/event-stream' ? 'sse' : 'json',
				validateSession: !legacy,
				createSessionOnInitialize: !legacy,
			});
			expect(options.keyHash).toHaveLength(64);
			expect(options.principalId).toBe(options.keyHash);
			expect(options.analyticsKeyHash).toBe(options.keyHash?.slice(0, 16));
			expect(options.toolProfile).toBe(legacy ? undefined : 'core');
			expect(options.accept).toBe(legacy ? undefined : accept);
			expect(options.colo).toBe(legacy ? undefined : 'XYZ');
			expect(options.protocolVersionHeader).toBe(legacy ? undefined : '2025-11-25');
		}
		expect(parseJsonRpcRequest).toHaveBeenCalledTimes(1);
		expect(buildHttpExecutionOptions).toHaveBeenCalledTimes(1);
	});
});
