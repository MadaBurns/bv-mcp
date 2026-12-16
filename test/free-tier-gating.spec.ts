// SPDX-License-Identifier: BUSL-1.1

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { resetAllRateLimits, resetGlobalDailyLimit, resetConcurrencyLimits } from '../src/lib/rate-limiter';
import { resetSessions } from '../src/lib/session';
import type { ExecuteMcpRequestOptions } from '../src/mcp/execute';
import type { JsonRpcRequest } from '../src/lib/json-rpc';

/** The `WWW-Authenticate` value index.ts supplies as `unauthChallenge` when OAuth is ready. */
const CHALLENGE = 'Bearer resource_metadata="https://dns-mcp.example.test/.well-known/oauth-protected-resource", scope="mcp"';

/** Build a minimal valid ExecuteMcpRequestOptions for testing */
function baseOptions(overrides: Partial<ExecuteMcpRequestOptions> = {}): ExecuteMcpRequestOptions {
	return {
		body: { jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} } as JsonRpcRequest,
		allowStreaming: false,
		batchMode: false,
		batchSize: 1,
		responseTransport: 'json',
		startTime: Date.now(),
		ip: '203.0.113.1',
		isAuthenticated: false,
		validateSession: false,
		serverVersion: '2.3.0',
		...overrides,
	};
}

beforeEach(() => {
	resetAllRateLimits();
	resetGlobalDailyLimit();
	resetConcurrencyLimits();
	resetSessions();
});

afterEach(() => {
	// REQUIRED, not optional: tests below use vi.doMock('../src/mcp/dispatch'),
	// and doMock only affects imports resolved AFTER it. Earlier tests in this
	// file already import ../src/mcp/execute, so without resetModules the cached
	// graph (holding the REAL dispatch) wins and those mocks silently no-op —
	// the tool then executes for real against unmocked fetch, making the test
	// depend on live CT-source wall-clock timing. Matches mcp-execute.spec.ts.
	vi.restoreAllMocks();
	vi.resetModules();
});

// ---------------------------------------------------------------------------
// Paid-gated tool enforcement (HTTP 401 + challenge when unauthenticated, 403 when signed in)
// ---------------------------------------------------------------------------

describe('executeMcpRequest — paid-gated tool enforcement', () => {
	it('returns HTTP 401 + WWW-Authenticate challenge with UPGRADE_REQUIRED body for unauthenticated caller hitting discover_subdomains', async () => {
		const { executeMcpRequest } = await import('../src/mcp/execute');
		const result = await executeMcpRequest(
			baseOptions({
				body: {
					jsonrpc: '2.0',
					id: 100,
					method: 'tools/call',
					params: { name: 'discover_subdomains', arguments: { domain: 'example.com' } },
				} as JsonRpcRequest,
				isAuthenticated: false,
				unauthChallenge: CHALLENGE,
			}),
		);

		expect(result.kind).toBe('response');
		if (result.kind !== 'response') throw new Error('expected response');
		// 401 + challenge starts OAuth. Existing clients still receive the code and upgrade fields.
		expect(result.httpStatus).toBe(401);
		expect(result.headers['www-authenticate']).toBe(CHALLENGE);
		const payload = result.payload as {
			error: {
				code: number;
				message: string;
				data?: { upgrade?: { channel: string; url: string; tool: string; tier_required: string; cta: string } };
			};
		};
		expect(payload.error.code).toBe(-32003);
		expect(payload.error.message).toMatch(/^Sign in.*discover_subdomains/i);
		expect(payload.error.message).not.toMatch(/upgrade required|contact us/i);
		// discover_subdomains enumerates → sales channel (never a self-serve unlock)
		expect(payload.error.data?.upgrade).toMatchObject({
			channel: 'sales',
			url: 'https://blackveilsecurity.com/contact',
			tool: 'discover_subdomains',
			tier_required: 'developer',
		});
		// Enriched actionable surface: a ready-to-display CTA co-located in the
		// structured data (so a programmatic client need not parse the prose message),
		// naming the gated tool.
		expect(payload.error.data?.upgrade?.cta).toMatch(/^Sign in/i);
		expect(payload.error.data?.upgrade?.cta).toContain('discover_subdomains');
		expect(result.useErrorEnvelope).toBe(true);
	});

	it('carries a self-serve enriched data.upgrade CTA (HTTP 401 + challenge) for an unauthenticated caller hitting batch_scan', async () => {
		const { executeMcpRequest } = await import('../src/mcp/execute');
		const result = await executeMcpRequest(
			baseOptions({
				body: {
					jsonrpc: '2.0',
					id: 110,
					method: 'tools/call',
					params: { name: 'batch_scan', arguments: { domains: ['example.com'] } },
				} as JsonRpcRequest,
				isAuthenticated: false,
				unauthChallenge: CHALLENGE,
			}),
		);

		expect(result.kind).toBe('response');
		if (result.kind !== 'response') throw new Error('expected response');
		expect(result.httpStatus).toBe(401);
		expect(result.headers['www-authenticate']).toBe(CHALLENGE);
		const payload = result.payload as {
			error: {
				code: number;
				message: string;
				data?: { upgrade?: { channel: string; url: string; tool: string; tier_required: string; cta: string } };
			};
		};
		expect(payload.error.code).toBe(-32003);
		// batch_scan is a bounded multi-domain tool → self-serve upgrade channel.
		expect(payload.error.data?.upgrade).toMatchObject({
			channel: 'self_serve',
			url: 'https://www.blackveilsecurity.com/contact?service=mcp-developer',
			tool: 'batch_scan',
			tier_required: 'developer',
		});
		// Existing subscribers should sign in before considering a plan change.
		const cta = payload.error.data?.upgrade?.cta;
		expect(cta).toMatch(/^Sign in/i);
		expect(cta).toContain('batch_scan');
		expect(cta).toContain('developer');
	});

	it('keeps HTTP 403 with no WWW-Authenticate for an unauthenticated paid-tool call when no challenge is supplied (OAuth unavailable)', async () => {
		const { executeMcpRequest } = await import('../src/mcp/execute');
		const result = await executeMcpRequest(
			baseOptions({
				body: {
					jsonrpc: '2.0',
					id: 111,
					method: 'tools/call',
					params: { name: 'discover_subdomains', arguments: { domain: 'example.com' } },
				} as JsonRpcRequest,
				isAuthenticated: false,
			}),
		);

		expect(result.kind).toBe('response');
		if (result.kind !== 'response') throw new Error('expected response');
		expect(result.httpStatus).toBe(403);
		expect(result.headers['www-authenticate']).toBeUndefined();
		expect((result.payload as { error: { code: number } }).error.code).toBe(-32003);
		expect(result.payload).toMatchObject({ error: { message: expect.stringMatching(/^Upgrade required/i) } });
	});

	it('returns HTTP 403 for authenticated free-tier caller hitting simulate_attack_paths', async () => {
		const { executeMcpRequest } = await import('../src/mcp/execute');
		const result = await executeMcpRequest(
			baseOptions({
				body: {
					jsonrpc: '2.0',
					id: 101,
					method: 'tools/call',
					params: { name: 'simulate_attack_paths', arguments: { domain: 'example.com' } },
				} as JsonRpcRequest,
				isAuthenticated: true,
				tierAuthResult: { authenticated: true, tier: 'free', keyHash: 'k_test' },
				authTier: 'free',
				// Supplied on purpose: a signed-in caller re-authenticating cannot help, so it must stay a plain 403.
				unauthChallenge: CHALLENGE,
			}),
		);

		expect(result.kind).toBe('response');
		if (result.kind !== 'response') throw new Error('expected response');
		expect(result.httpStatus).toBe(403);
		expect(result.headers['www-authenticate']).toBeUndefined();
		const payload = result.payload as { error: { code: number; message: string } };
		expect(payload.error.code).toBe(-32003);
	});

	it('returns HTTP 403 for authenticated agent-tier caller hitting batch_scan', async () => {
		const { executeMcpRequest } = await import('../src/mcp/execute');
		const result = await executeMcpRequest(
			baseOptions({
				body: {
					jsonrpc: '2.0',
					id: 102,
					method: 'tools/call',
					params: { name: 'batch_scan', arguments: { domains: ['example.com'] } },
				} as JsonRpcRequest,
				isAuthenticated: true,
				tierAuthResult: { authenticated: true, tier: 'agent', keyHash: 'k_agent' },
				authTier: 'agent',
				unauthChallenge: CHALLENGE,
			}),
		);

		expect(result.kind).toBe('response');
		if (result.kind !== 'response') throw new Error('expected response');
		expect(result.httpStatus).toBe(403);
		expect(result.headers['www-authenticate']).toBeUndefined();
		expect(result.payload).toMatchObject({
			error: {
				code: -32003,
				message: expect.stringMatching(/^Upgrade required/i),
				data: {
					upgrade: {
						cta: expect.stringMatching(/^Upgrade/i),
						url: 'https://www.blackveilsecurity.com/contact?service=mcp-developer',
					},
				},
			},
		});
	});

	it('does NOT return HTTP 403 for authenticated developer-tier caller hitting discover_subdomains', async () => {
		// developer tier is allowed; mock dispatch to succeed
		vi.doMock('../src/mcp/dispatch', () => ({
			dispatchMcpMethod: vi.fn().mockResolvedValue({
				kind: 'success',
				payload: { jsonrpc: '2.0', id: 103, result: { content: [] } },
				headers: {},
				newSessionId: undefined,
				logTool: 'discover_subdomains',
				logCategory: 'tool',
				logResult: 'ok',
				logDetails: {},
			}),
		}));
		vi.doMock('../src/lib/rate-limiter', async (importOriginal) => {
			const actual = await importOriginal<typeof import('../src/lib/rate-limiter')>();
			return {
				...actual,
				checkToolDailyRateLimit: vi.fn().mockResolvedValue({ allowed: true, remaining: 499, limit: 500 }),
				acquireConcurrencySlot: vi.fn().mockReturnValue({ allowed: true, active: 1, limit: 10 }),
				releaseConcurrencySlot: vi.fn(),
			};
		});

		const { executeMcpRequest } = await import('../src/mcp/execute');
		const result = await executeMcpRequest(
			baseOptions({
				body: {
					jsonrpc: '2.0',
					id: 103,
					method: 'tools/call',
					params: { name: 'discover_subdomains', arguments: { domain: 'example.com' } },
				} as JsonRpcRequest,
				isAuthenticated: true,
				tierAuthResult: { authenticated: true, tier: 'developer', keyHash: 'k_dev' },
				authTier: 'developer',
			}),
		);

		expect(result.kind).toBe('response');
		if (result.kind !== 'response') throw new Error('expected response');
		expect(result.httpStatus).not.toBe(403);
		const payload403 = result.payload as { error?: { code: number } } | undefined;
		expect(payload403?.error?.code).not.toBe(-32003);
	});

	it('does NOT return HTTP 403 for unauthenticated caller hitting non-gated check_spf', async () => {
		// check_spf is a regular tool; the call will go through normal quota checks
		// and eventually hit dispatch. Mock dispatch to succeed.
		vi.doMock('../src/lib/rate-limiter', async (importOriginal) => {
			const actual = await importOriginal<typeof import('../src/lib/rate-limiter')>();
			return {
				...actual,
				checkGlobalDailyLimit: vi.fn().mockResolvedValue({ allowed: true, remaining: 499_999, limit: 500_000 }),
				checkIpDailyLimit: vi.fn().mockResolvedValue({ allowed: true, remaining: 99, limit: 100 }),
				checkRateLimit: vi.fn().mockResolvedValue({ allowed: true, minuteRemaining: 49, hourRemaining: 299 }),
				checkToolDailyRateLimit: vi.fn().mockResolvedValue({ allowed: true, remaining: 199, limit: 200 }),
				acquireConcurrencySlot: vi.fn().mockReturnValue({ allowed: true, active: 1, limit: 3 }),
				releaseConcurrencySlot: vi.fn(),
			};
		});
		vi.doMock('../src/mcp/dispatch', () => ({
			dispatchMcpMethod: vi.fn().mockResolvedValue({
				kind: 'success',
				payload: { jsonrpc: '2.0', id: 104, result: { content: [] } },
				headers: {},
				newSessionId: undefined,
				logTool: 'check_spf',
				logCategory: 'tool',
				logResult: 'ok',
				logDetails: {},
			}),
		}));

		const { executeMcpRequest } = await import('../src/mcp/execute');
		const result = await executeMcpRequest(
			baseOptions({
				body: {
					jsonrpc: '2.0',
					id: 104,
					method: 'tools/call',
					params: { name: 'check_spf', arguments: { domain: 'example.com' } },
				} as JsonRpcRequest,
				isAuthenticated: false,
			}),
		);

		expect(result.kind).toBe('response');
		if (result.kind !== 'response') throw new Error('expected response');
		expect(result.httpStatus).not.toBe(403);
		const payloadSpf = result.payload as { error?: { code: number } } | undefined;
		expect(payloadSpf?.error?.code).not.toBe(-32003);
	});
});
