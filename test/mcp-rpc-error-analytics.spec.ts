// SPDX-License-Identifier: BUSL-1.1

import { afterEach, describe, expect, it, vi } from 'vitest';
import { env } from 'cloudflare:test';
import { createAnalyticsClient, type McpRequestOutcome } from '../src/lib/analytics';
import * as detector from '../src/lib/fuzzing-detector';
import * as limits from '../src/lib/rate-limiter';
import * as sessions from '../src/lib/session';
import { executeMcpRequest, type ExecuteMcpRequestOptions } from '../src/mcp/execute';
import { buildAuthRequiredResponse, buildTierQuotaExceededResponse } from '../src/mcp/responses';

function capture(overrides: Partial<ExecuteMcpRequestOptions> = {}) {
	const requests: { outcome?: string; code?: number }[] = [];
	const options: ExecuteMcpRequestOptions = {
		body: { jsonrpc: '2.0', id: 1, method: 'ping' },
		allowStreaming: false,
		batchMode: false,
		batchSize: 1,
		responseTransport: 'json',
		startTime: Date.now(),
		ip: '192.0.2.1',
		isAuthenticated: false,
		validateSession: false,
		serverVersion: '1.0.0',
		...overrides,
		analytics: createAnalyticsClient({
			writeDataPoint({ indexes, blobs, doubles }) {
				if (indexes?.[0] === 'mcp_request') requests.push({ outcome: blobs?.[12], code: doubles?.[1] });
			},
		}),
	};
	return { options, requests };
}

afterEach(() => {
	vi.restoreAllMocks();
	limits.resetAllRateLimits();
	limits.resetGlobalDailyLimit();
	sessions.resetSessions();
});

describe('mcp_request error code (double2)', () => {
	const cases: [string, Partial<ExecuteMcpRequestOptions>, McpRequestOutcome, number][] = [
		['bad params', { body: { jsonrpc: '2.0', id: 1, method: 'tools/call', params: {} } }, 'invalid_request', -32602],
		[
			'batched initialize',
			{ body: { jsonrpc: '2.0', id: 1, method: 'initialize' }, batchMode: true, batchSize: 2 },
			'invalid_request',
			-32600,
		],
		['missing session', { validateSession: true }, 'session_missing', -32600],
		['expired session', { validateSession: true, sessionId: 'a'.repeat(64) }, 'session_invalid', -32600],
		['unknown method', { body: { jsonrpc: '2.0', id: 1, method: 'unknown/method' } }, 'rpc_error', -32601],
		[
			'global quota',
			{ body: { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'check_spf' } }, globalDailyLimit: 0 },
			'rate_limited',
			-32029,
		],
	];

	it.each(cases)('records the wire code exactly once for %s', async (_, overrides, outcome, code) => {
		const { options, requests } = capture(overrides);
		expect(await executeMcpRequest(options)).toMatchObject({ payload: { error: { code } } });
		expect(requests).toEqual([{ outcome, code: Math.abs(code) }]);
	});

	it('records the control-plane SSE denial and the initialize dispatch denial', async () => {
		vi.spyOn(limits, 'checkControlPlaneRateLimit').mockResolvedValueOnce({ allowed: false, minuteRemaining: 0, hourRemaining: 0 });
		vi.spyOn(sessions, 'checkSessionCreateRateLimit').mockResolvedValueOnce({ allowed: false, remaining: 0 });
		const { options, requests } = capture({ accept: 'text/event-stream', responseTransport: 'sse' });
		for (const method of ['ping', 'initialize']) {
			const id = 'multiline\nidentifier';
			const response = await executeMcpRequest({ ...options, body: { jsonrpc: '2.0', id, method } });
			expect(response).toMatchObject({ httpStatus: 429, payload: { id, error: { code: -32029 } } });
		}
		expect(requests).toEqual(Array(2).fill({ outcome: 'rate_limited', code: 32029 }));
	});

	it('records auth and tier quota denials once each', () => {
		const { options, requests } = capture();
		const denial = {
			tier: 'developer' as const,
			counter: 'check_spf',
			limit: 1,
			result: { allowed: false, remaining: 0, limit: 1 },
			message: 'Synthetic quota denial',
		};
		const auth = buildAuthRequiredResponse(1, 'check_spf', 'tools/call', options, '1', undefined);
		const quota = buildTierQuotaExceededResponse(2, denial, 'tools/call', options, {}, '2', undefined);
		expect(auth.payload).toMatchObject({ error: { code: -32001 } });
		expect(quota.payload).toMatchObject({ error: { code: -32029 } });
		expect(requests).toEqual([
			{ outcome: 'auth_required', code: 32001 },
			{ outcome: 'rate_limited', code: 32029 },
		]);
	});

	it('keeps validation text out of analytics and preserves the existing fuzz classifier inputs', async () => {
		const classify = vi.spyOn(detector, 'classifyError').mockReturnValue(null);
		const { options } = capture({ rateLimitKv: env.RATE_LIMIT });
		const events = vi.spyOn(options.analytics!, 'emitRequestEvent');
		const bad = await executeMcpRequest({ ...options, body: { jsonrpc: '2.0', id: 1, method: 'tools/call', params: {} } });
		expect(bad).toMatchObject({ payload: { error: { code: -32602, message: expect.stringContaining('Invalid params') } } });
		expect(events).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ jsonRpcErrorCode: -32602 }));
		expect(JSON.stringify(events.mock.calls)).not.toContain('Invalid params');
		expect(classify).not.toHaveBeenCalled();

		await executeMcpRequest({ ...options, body: { jsonrpc: '2.0', id: 2, method: 'unknown/method' }, isAuthenticated: true });
		expect(classify).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ jsonRpcCode: -32601, dispatchPath: 'dispatch' }));
	});

	it('keeps zero for success, notifications and tool errors in successful envelopes', async () => {
		const { options, requests } = capture();
		await executeMcpRequest(options);
		await executeMcpRequest({ ...options, body: { jsonrpc: '2.0', method: 'notifications/initialized' } });
		await executeMcpRequest({ ...options, body: { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'unknown_tool' } } });
		expect(requests).toEqual([
			{ outcome: 'rpc_ok', code: 0 },
			{ outcome: 'notification', code: 0 },
			{ outcome: 'tool_error', code: 0 },
		]);
	});
});
