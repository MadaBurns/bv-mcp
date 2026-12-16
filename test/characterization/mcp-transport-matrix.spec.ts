// SPDX-License-Identifier: BUSL-1.1

import { createExecutionContext, env, waitOnExecutionContext } from 'cloudflare:test';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import worker, { type AppEnv } from '../../src';
import { McpHttpClient } from '../../src/cli/mcp-http-client';
import { IN_MEMORY_CACHE } from '../../src/lib/cache';
import type { JsonRpcRequest } from '../../src/lib/json-rpc';
import { resetQuotaCoordinatorState } from '../../src/lib/quota-coordinator';
import { resetAllRateLimits, resetAllRateLimitsKv } from '../../src/lib/rate-limiter';
import { resetSessions } from '../../src/lib/session';
import { executeMcpRequest, type ExecuteMcpRequestOptions } from '../../src/mcp/execute';
import { createStdioServer, type StdioServer } from '../../src/stdio';
import { mockFetchError, mockTxtRecords, setupFetchMock } from '../helpers/dns-mock';

function options(body: JsonRpcRequest): ExecuteMcpRequestOptions {
	return {
		body,
		allowStreaming: false,
		batchMode: false,
		batchSize: 1,
		responseTransport: 'json',
		startTime: Date.now(),
		ip: '203.0.113.10',
		isAuthenticated: true,
		validateSession: false,
		createSessionOnInitialize: false,
		serverVersion: 'characterization',
	};
}

const endpoint = 'https://example.test/mcp';
const protocol = '2025-06-18';
const explanation = { checkType: 'SPF', status: 'fail', format: 'full' };
const { restore } = setupFetchMock();

type Exchange = { rpc: JsonRpcRequest; sent: Headers; received: Headers; status: number };

async function send(request: Request, bindings: AppEnv['Bindings'] = env) {
	const ctx = createExecutionContext();
	const response = await worker.fetch(request, bindings, ctx);
	await waitOnExecutionContext(ctx);
	return response;
}

async function terminate(session: string) {
	const headers = { 'mcp-session-id': session, 'mcp-protocol-version': protocol };
	const response = await send(new Request(endpoint, { method: 'DELETE', headers }));
	expect(response.status).toBe(204);
}

// Capture the CLI's actual requests, including its initialized notification. The client
// consumes the Worker's SSE responses and the same JSON-RPC messages can be replayed on stdio.
async function connectHttp(bindings: AppEnv['Bindings'] = env) {
	const exchanges: Exchange[] = [];
	const client = new McpHttpClient({
		endpoint,
		fetchFn: async (input, init) => {
			const request = new Request(input, init);
			const rpc = JSON.parse(String(init?.body)) as JsonRpcRequest;
			const response = await send(request, bindings);
			exchanges.push({ rpc, sent: request.headers, received: response.headers, status: response.status });
			return response;
		},
	});
	const serverInfo = await client.connect();
	expect(exchanges.map(({ rpc, status }) => [rpc.method, status])).toEqual([
		['initialize', 200],
		['notifications/initialized', 202],
	]);
	const session = exchanges[0].received.get('mcp-session-id');
	if (!session) throw new Error('Worker did not issue a session');
	expect(exchanges[1].sent.get('mcp-session-id')).toBe(session);
	expect(exchanges[1].sent.get('mcp-protocol-version')).toBe(protocol);
	return { client, exchanges, session, serverInfo };
}

async function replay(stdio: StdioServer, rpc: JsonRpcRequest) {
	const lines = await stdio.handleMessage(JSON.stringify(rpc));
	expect(lines).toHaveLength(1);
	const reply = JSON.parse(lines[0]) as { result: unknown };
	expect(reply).toMatchObject({ jsonrpc: '2.0', id: rpc.id });
	expect(reply).not.toHaveProperty('error');
	return reply.result;
}

async function connectBoth() {
	const { client, exchanges, serverInfo } = await connectHttp();
	const stdio = createStdioServer();
	expect(await replay(stdio, exchanges[0].rpc)).toMatchObject({ protocolVersion: protocol, serverInfo });
	expect(await stdio.handleMessage(JSON.stringify(exchanges[1].rpc))).toEqual([]);
	return { client, exchanges, stdio };
}

describe('MCP transport characterization', () => {
	beforeEach(async () => {
		resetSessions();
		resetAllRateLimits();
		await resetQuotaCoordinatorState(env.QUOTA_COORDINATOR);
		await resetAllRateLimitsKv(env.RATE_LIMIT);
		mockFetchError(new Error('Unexpected outbound request'));
	});

	afterEach(() => {
		restore();
		IN_MEMORY_CACHE.clear();
	});

	it('preserves the complete ordered catalog and schemas across HTTP, stdio and direct sessionless execution', async () => {
		const { client, exchanges, stdio } = await connectBoth();
		const tools = await client.listTools();
		const { rpc, received } = exchanges[2];
		expect(received.get('content-type')).toContain('text/event-stream');
		expect(tools.find((tool) => tool.name === 'check_spf')).toMatchObject({
			inputSchema: { required: ['domain'] },
			outputSchema: { type: 'object' },
		});
		expect(await replay(stdio, rpc)).toEqual({ tools });
		const direct = await executeMcpRequest(options(rpc));
		expect(direct).toMatchObject({ kind: 'response', httpStatus: 200 });
		if (direct.kind !== 'response') throw new Error('expected response');
		expect(direct.payload).toEqual({ jsonrpc: '2.0', id: rpc.id, result: { tools } });
	});

	it('preserves structured results and keeps the full-format compatibility comment only on stdio', async () => {
		const { client, exchanges, stdio } = await connectBoth();
		const result = await client.callTool('explain_finding', explanation);
		expect(result.structuredContent).toMatchObject({ checkType: 'SPF', status: 'fail' });
		expect(result.content).toHaveLength(1);
		// HTTP signals structured-content support through its version header. Stdio has no such header.
		const comment = `<!-- STRUCTURED_RESULT\n${JSON.stringify(result.structuredContent)}\nSTRUCTURED_RESULT -->`;
		expect(await replay(stdio, exchanges[2].rpc)).toEqual({
			...result,
			content: [...result.content, { type: 'text', text: comment }],
		});
	});

	it('returns the same compact SPF evidence from independent DNS lookups', async () => {
		const { client, exchanges, stdio } = await connectBoth();
		mockTxtRecords(['v=spf1 -all']);
		const result = await client.callTool('check_spf', { domain: 'example.com', format: 'compact' });
		expect(globalThis.fetch).toHaveBeenCalled();
		expect(result.structuredContent).toMatchObject({ category: 'spf', passed: true });

		IN_MEMORY_CACHE.clear();
		mockTxtRecords(['v=spf1 -all']);
		expect(await replay(stdio, exchanges[2].rpc)).toEqual(result);
		expect(globalThis.fetch).toHaveBeenCalled();
	});

	it('returns the same tool-level error for a missing domain without performing a lookup', async () => {
		const { client, exchanges, stdio } = await connectBoth();
		const result = await client.callTool('check_spf', {});
		expect(result).toMatchObject({ isError: true, content: [{ text: expect.stringContaining('domain') }] });
		expect(await replay(stdio, exchanges[2].rpc)).toEqual(result);
		expect(globalThis.fetch).not.toHaveBeenCalled();
	});

	it('rejects access context inside a one-item batch on both transports', async () => {
		const { stdio, exchanges } = await connectBoth();
		const request = { jsonrpc: '2.0', id: 8, method: 'tools/call', params: { name: 'get_access_context', arguments: {} } };
		const body = JSON.stringify([request]);
		const headers = new Headers(exchanges[1].sent);
		headers.set('accept', 'application/json');
		const response = await send(new Request(endpoint, { method: 'POST', headers, body }));
		expect(response.status).toBe(400);
		expect(await response.json()).toMatchObject({ id: null, error: { code: -32600 } });

		const [reply] = await stdio.handleMessage(body);
		expect(JSON.parse(reply)).toMatchObject([{ id: request.id, error: { code: -32600 } }]);
		// A single JSON-RPC object remains a valid diagnostic request on stdio.
		expect(await replay(stdio, request)).toHaveProperty('structuredContent');
		expect(globalThis.fetch).not.toHaveBeenCalled();
	});

	it('reinitializes once for read-only discovery after session termination and never replays an unmarked call', async () => {
		const { client, exchanges, session } = await connectHttp();
		const tools = await client.listTools();
		await terminate(session);
		await expect(client.callTool('explain_finding', explanation)).rejects.toMatchObject({ status: 404 });
		expect(await client.listTools()).toEqual(tools);
		const recovery = exchanges.slice(3);
		expect(recovery.map(({ rpc, status }) => [rpc.method, status])).toEqual([
			['tools/call', 404],
			['tools/list', 404],
			['initialize', 200],
			['notifications/initialized', 202],
			['tools/list', 200],
		]);
		const replacement = recovery[2].received.get('mcp-session-id');
		if (!replacement) throw new Error('Worker did not issue a replacement session');
		expect(replacement).not.toBe(session);
		expect(recovery[3].sent.get('mcp-session-id')).toBe(replacement);
		expect(recovery[4].sent.get('mcp-session-id')).toBe(replacement);

		await terminate(replacement);
		await expect(client.listTools()).rejects.toMatchObject({ status: 404 });
		expect(exchanges).toHaveLength(9);
	});

	it('surfaces a paid-tool challenge without retrying the call or looking up a domain', async () => {
		const { client, exchanges } = await connectHttp({
			...env,
			ENABLE_OAUTH: 'true',
			OAUTH_SIGNING_SECRET: 'a'.repeat(32),
			OAUTH_ISSUER: 'https://issuer.example.test',
		});
		await expect(client.callTool('batch_scan', { domains: ['example.test'] }, { readOnly: true })).rejects.toMatchObject({
			kind: 'remote',
			status: 401,
			rpcCode: -32003,
		});
		expect(exchanges).toHaveLength(3);
		expect(exchanges[2].received.get('www-authenticate')).toContain('resource_metadata=');
		expect(globalThis.fetch).not.toHaveBeenCalled();
	});

	it('suppresses notifications consistently on the direct execution path', async () => {
		const result = await executeMcpRequest(options({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} }));
		expect(result).toEqual({ kind: 'notification' });
	});
});
