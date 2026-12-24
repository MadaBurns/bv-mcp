import { env, createExecutionContext, waitOnExecutionContext, SELF } from 'cloudflare:test';
import { describe, it, expect, beforeEach, vi, afterEach } from 'vitest';
import worker, { resolveM365PrincipalIdentity } from '../src';
import { checkDistinctDomainDailyLimitWithCoordinator, resetQuotaCoordinatorState } from '../src/lib/quota-coordinator';
import { checkToolDailyRateLimit, resetAllRateLimits, resetAllRateLimitsKv } from '../src/lib/rate-limiter';
import { getLegacyStreamCount, resetLegacySseState } from '../src/lib/legacy-sse';
import { resetSessions } from '../src/lib/session';
import { ACTIVE_SESSIONS } from '../src/lib/session-memory';
import { pinRateLimitWindow } from './helpers/rate-limit-window';

const TEST_API_KEY = 'test-api-key';

describe('M365 principal identity contract', () => {
	it('keeps raw-credential lookup separate from canonical OAuth tenant identity', () => {
		expect(
			resolveM365PrincipalIdentity({
				authenticated: true,
				tier: 'developer',
				keyHash: 'a'.repeat(64),
				credentialHash: 'b'.repeat(64),
			}),
		).toEqual({ kind: 'api_key', credentialHash: 'b'.repeat(64) });
		expect(
			resolveM365PrincipalIdentity({
				authenticated: true,
				tier: 'enterprise',
				keyHash: 'c'.repeat(64),
				oauthTenantId: 'tenant_123',
			}),
		).toEqual({ kind: 'oauth_tenant', tenantId: 'tenant_123', principalId: 'c'.repeat(64) });
		expect(resolveM365PrincipalIdentity({ authenticated: true, tier: 'owner', keyHash: 'd'.repeat(64) })).toBeUndefined();
		expect(resolveM365PrincipalIdentity({ authenticated: false })).toBeUndefined();
	});
});

function parseSseMessage<T>(body: string): T {
	const dataLine = body.split('\n').find((line) => line.startsWith('data: '));
	if (!dataLine) throw new Error(`Expected SSE data line in response: ${body}`);
	return JSON.parse(dataLine.slice('data: '.length)) as T;
}

function parseSseEvent(body: string, eventName: string): string {
	const lines = body.split('\n');
	const eventLineIndex = lines.findIndex((line) => line === `event: ${eventName}`);
	if (eventLineIndex === -1) {
		throw new Error(`Expected SSE event ${eventName} in response: ${body}`);
	}

	const dataLine = lines.slice(eventLineIndex + 1).find((line) => line.startsWith('data: '));
	if (!dataLine) {
		throw new Error(`Expected SSE data line for event ${eventName}: ${body}`);
	}

	return dataLine.slice('data: '.length);
}

async function readSseChunk(response: Response): Promise<string> {
	const reader = response.body?.getReader();
	if (!reader) throw new Error('Expected response body stream');
	const { value, done } = await reader.read();
	reader.releaseLock();
	if (done || !value) throw new Error('Expected SSE chunk');
	return new TextDecoder().decode(value);
}

/** Helper: initialize a session and return the Mcp-Session-Id */
async function initSession(options?: { authToken?: string; targetEnv?: Env }): Promise<string> {
	const request = new Request('http://example.com/mcp', {
		method: 'POST',
		headers: {
			'Content-Type': 'application/json',
			...(options?.authToken ? { Authorization: `Bearer ${options.authToken}` } : {}),
		},
		body: JSON.stringify({ jsonrpc: '2.0', id: 0, method: 'initialize', params: {} }),
	});
	const ctx = createExecutionContext();
	const response = await worker.fetch(request, options?.targetEnv ?? env, ctx);
	await waitOnExecutionContext(ctx);
	const sessionId = response.headers.get('mcp-session-id');
	if (!sessionId) throw new Error('initSession: no Mcp-Session-Id returned');
	return sessionId;
}

describe('DNS Security MCP Server', () => {
	describe('POST /mcp - body size limit', () => {
		it('returns 413 Payload Too Large for requests over 10KB', async () => {
			const bigString = 'a'.repeat(10 * 1024);
			const payload = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { big: bigString } });
			expect(Buffer.byteLength(payload)).toBeGreaterThan(10 * 1024);
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: payload,
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(413);
			const body = await response.text();
			expect(body).toMatch(/too large|payload/i);
		});
	});

	describe('MCP CORS preflight', () => {
		it('allows standard Streamable HTTP protocol and resumability headers', async () => {
			const request = new Request('http://example.com/mcp', {
				method: 'OPTIONS',
				headers: {
					Origin: 'http://example.com',
					'Access-Control-Request-Method': 'POST',
					'Access-Control-Request-Headers': 'MCP-Protocol-Version, Mcp-Method, Last-Event-ID',
				},
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);

			expect(response.status).toBe(204);
			const allowedHeaders = response.headers.get('access-control-allow-headers')?.toLowerCase() ?? '';
			expect(allowedHeaders).toContain('mcp-protocol-version');
			expect(allowedHeaders).toContain('mcp-method');
			expect(allowedHeaders).toContain('last-event-id');
		});
	});

	beforeEach(async () => {
		resetAllRateLimits();
		resetSessions();
		resetLegacySseState();
		await resetQuotaCoordinatorState(env.QUOTA_COORDINATOR);
		await resetAllRateLimitsKv(env.RATE_LIMIT);
	});

	afterEach(() => {
		vi.restoreAllMocks();
		vi.useRealTimers();
	});

	describe('POST /mcp - Content-Type validation', () => {
		it('accepts application/json', async () => {
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(200);
		});

		it('accepts application/json with charset parameter', async () => {
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json; charset=utf-8' },
				body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(200);
		});

		it('accepts missing Content-Type for client compatibility', async () => {
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
			});
			// Fetch API defaults string body to text/plain — strip it to simulate no Content-Type
			request.headers.delete('content-type');
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(200);
		});

		it('rejects text/plain with 415', async () => {
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'text/plain' },
				body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(415);
			const body = await response.text();
			expect(body).toContain('Unsupported Media Type');
		});

		it('rejects multipart/form-data with 415', async () => {
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'multipart/form-data' },
				body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(415);
		});

		it('rejects application/xml with 415', async () => {
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'application/xml' },
				body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(415);
		});
	});

	describe('POST /mcp - optional bearer auth', () => {
		it('runs unauthenticated when BV_API_KEY is unset/empty', async () => {
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(200);
		});

		it('allows missing bearer token through as unauthenticated when auth is configured', async () => {
			const authEnv = { ...env, BV_API_KEY: TEST_API_KEY } as Env;
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, authEnv, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(200);
			expect(response.headers.get('mcp-session-id')).toBeTruthy();
		});

		it('returns 401 JSON-RPC error when auth token is invalid', async () => {
			const authEnv = { ...env, BV_API_KEY: TEST_API_KEY } as Env;
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: {
					'Content-Type': 'application/json',
					Authorization: 'Bearer wrong-token',
				},
				body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, authEnv, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(401);
			const body = (await response.json()) as { error: { code: number } };
			expect(body.error.code).toBe(-32001);
		});

		it('bounds unique uncached bearer validation attempts per client IP', async () => {
			const bvWeb = {
				fetch: vi.fn().mockResolvedValue(Response.json({ tier: null })),
			} as unknown as Fetcher;
			const authEnv = {
				...env,
				RATE_LIMIT: undefined,
				QUOTA_COORDINATOR: undefined,
				BV_WEB: bvWeb,
				BV_WEB_INTERNAL_KEY: 'internal-key',
			} as unknown as Parameters<typeof worker.fetch>[1];
			let response: Response | undefined;

			for (let i = 0; i <= 60; i++) {
				const request = new Request('http://example.com/mcp', {
					method: 'POST',
					headers: {
						'Content-Type': 'application/json',
						'cf-connecting-ip': '203.0.113.247',
						Authorization: `Bearer unique-invalid-token-${i}`,
					},
					body: JSON.stringify({ jsonrpc: '2.0', id: i, method: 'initialize', params: {} }),
				}) as unknown as Parameters<typeof worker.fetch>[0];
				const ctx = createExecutionContext();
				response = await worker.fetch(request, authEnv, ctx);
				await waitOnExecutionContext(ctx);
			}

			expect(bvWeb.fetch).toHaveBeenCalledTimes(60);
			expect(response?.status).toBe(429);
			expect(response?.headers.get('x-ratelimit-limit')).toBe('60');
			expect(response?.headers.get('retry-after')).toBeTruthy();
		});

		it('accepts valid bearer token when auth is required', async () => {
			const authEnv = { ...env, BV_API_KEY: TEST_API_KEY } as Env;
			const sessionId = await initSession({ authToken: TEST_API_KEY, targetEnv: authEnv });
			expect(sessionId).toBeTruthy();
		});

		it('rejects unrecognized api_key query param', async () => {
			const authEnv = { ...env, BV_API_KEY: TEST_API_KEY } as Env;
			const request = new Request('http://example.com/mcp?api_key=wrong-key', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, authEnv, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(401);
		});

		it('accepts valid api_key query param as bearer equivalent', async () => {
			const authEnv = { ...env, BV_API_KEY: TEST_API_KEY } as Env;
			const request = new Request(`http://example.com/mcp?api_key=${TEST_API_KEY}`, {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, authEnv, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(200);
			expect(response.headers.get('mcp-session-id')).toBeTruthy();
		});

		it('Authorization header takes precedence over api_key query param', async () => {
			const authEnv = { ...env, BV_API_KEY: TEST_API_KEY } as Env;
			const request = new Request('http://example.com/mcp?api_key=wrong-key', {
				method: 'POST',
				headers: {
					'Content-Type': 'application/json',
					Authorization: `Bearer ${TEST_API_KEY}`,
				},
				body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, authEnv, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(200);
			expect(response.headers.get('mcp-session-id')).toBeTruthy();
		});
	});

	describe('GET /reports - owner principal integrity', () => {
		it('uses the full 256-bit authenticated principal for the owner lookup', async () => {
			let boundValues: unknown[] = [];
			const brandAuditDb = {
				prepare: vi.fn((sql: string) => ({
					bind: (...values: unknown[]) => {
						if (sql.startsWith('SELECT t.pdf_r2_key')) boundValues = values;
						return { first: async () => null };
					},
				})),
				batch: vi.fn(async () => [
					{ success: true, results: [], meta: { changes: 0 } },
					{ success: true, results: [], meta: { changes: 0 } },
				]),
			} as unknown as D1Database;
			const authEnv = {
				...env,
				BV_API_KEY: TEST_API_KEY,
				BV_WEB: undefined,
				BV_WEB_INTERNAL_KEY: undefined,
				RATE_LIMIT: undefined,
				QUOTA_COORDINATOR: undefined,
				BRAND_AUDIT_DB: brandAuditDb,
				BRAND_REPORTS: {} as R2Bucket,
			} as unknown as Env;
			const request = new Request('http://example.com/reports/audit-1/example.com.pdf', {
				headers: { Authorization: `Bearer ${TEST_API_KEY}` },
			});
			const ctx = createExecutionContext();

			const response = await worker.fetch(request, authEnv, ctx);
			await waitOnExecutionContext(ctx);

			const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(TEST_API_KEY)));
			const fullPrincipal = Array.from(digest)
				.map((byte) => byte.toString(16).padStart(2, '0'))
				.join('');
			expect(response.status).toBe(404);
			expect(fullPrincipal).toHaveLength(64);
			expect(boundValues).toEqual(['audit-1', 'example.com', fullPrincipal]);
		});
	});

	describe('GET /health', () => {
		it('returns status ok (unit style)', async () => {
			const request = new Request('http://example.com/health');
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(200);
			const body = (await response.json()) as { status: string; service: string };
			expect(body.status).toBe('ok');
			expect(body.service).toBe('bv-dns-security-mcp');
		});

		it('returns status ok (integration style)', async () => {
			const response = await SELF.fetch('http://example.com/health');
			expect(response.status).toBe(200);
			const body = (await response.json()) as { status: string; service: string };
			expect(body.status).toBe('ok');
			expect(body.service).toBe('bv-dns-security-mcp');
		});

		// F5 — owner-gated deep readiness mode. The cheap default path stays
		// untouched (no auth, no binding I/O); ?deep=1 requires an owner credential.
		it('cheap default path does NOT include a bindings block', async () => {
			const request = new Request('http://example.com/health');
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(200);
			const body = (await response.json()) as Record<string, unknown>;
			expect(body.status).toBe('ok');
			expect(body.bindings).toBeUndefined();
		});

		it('deep mode without an owner credential is 403', async () => {
			const authEnv = { ...env, BV_API_KEY: TEST_API_KEY } as Env;
			const request = new Request('http://example.com/health?deep=1');
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, authEnv, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(403);
			const body = (await response.json()) as { error: string };
			expect(body.error).toBe('forbidden');
		});

		it('deep mode with a wrong bearer is 403', async () => {
			const authEnv = { ...env, BV_API_KEY: TEST_API_KEY } as Env;
			const request = new Request('http://example.com/health?deep=1', {
				headers: { Authorization: 'Bearer wrong-token' },
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, authEnv, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(403);
		});

		it('deep mode with an owner credential returns per-binding status', async () => {
			const authEnv = { ...env, BV_API_KEY: TEST_API_KEY } as Env;
			const request = new Request('http://example.com/health?deep=1', {
				headers: { Authorization: `Bearer ${TEST_API_KEY}` },
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, authEnv, ctx);
			await waitOnExecutionContext(ctx);
			// 200 when probes pass, 503 if a provisioned binding errors — either way
			// the body must carry a per-binding status map.
			expect([200, 503]).toContain(response.status);
			const body = (await response.json()) as {
				status: string;
				service: string;
				bindings: { scanCache: string; quotaCoordinator: string };
			};
			expect(body.service).toBe('bv-dns-security-mcp');
			expect(body.bindings).toBeDefined();
			expect(['ok', 'error', 'absent']).toContain(body.bindings.scanCache);
			expect(['ok', 'error', 'absent']).toContain(body.bindings.quotaCoordinator);
		});

		it('deep mode accepts only the dedicated roaming credential off the owner allowlist', async () => {
			const roamingKey = 'roaming-owner-fixture-'.repeat(3);
			const authEnv = {
				...env,
				BV_API_KEY: TEST_API_KEY,
				BV_ROAMING_OWNER_KEY: roamingKey,
				BV_ROAMING_OWNER_EXPIRES_AT: new Date(Date.now() + 60_000).toISOString(),
				OWNER_ALLOW_IPS: '192.0.2.10',
			} as Env;
			for (const [key, allowed] of [[roamingKey, true], [TEST_API_KEY, false]] as const) {
				const ctx = createExecutionContext();
				const response = await worker.fetch(new Request('http://example.test/health?deep=1', {
					headers: { Authorization: `Bearer ${key}`, 'CF-Connecting-IP': '198.51.100.20' },
				}), authEnv, ctx);
				await waitOnExecutionContext(ctx);
				if (allowed) {
					expect([200, 503]).toContain(response.status);
					expect((await response.json() as { bindings?: unknown }).bindings).toBeDefined();
				} else expect(response.status).toBe(403);
			}
		});

		it('deep mode rejects an expired roaming credential even off the owner allowlist', async () => {
			const roamingKey = 'expired-roaming-fixture-'.repeat(3);
			const authEnv = {
				...env,
				BV_ROAMING_OWNER_KEY: roamingKey,
				BV_ROAMING_OWNER_EXPIRES_AT: new Date(Date.now() - 1).toISOString(),
				OWNER_ALLOW_IPS: '192.0.2.10',
			} as Env;
			const ctx = createExecutionContext();
			const response = await worker.fetch(new Request('http://example.test/health?deep=1', {
				headers: { Authorization: `Bearer ${roamingKey}`, 'CF-Connecting-IP': '198.51.100.20' },
			}), authEnv, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(403);
		});

		it('deep mode reports production-critical binding presence beyond scan cache and quota coordinator', async () => {
			const authEnv = {
				...env,
				BV_API_KEY: TEST_API_KEY,
				REQUIRE_PRODUCTION_BINDINGS: 'true',
			} as Env & Record<string, unknown>;
			const request = new Request('http://example.com/health?deep=1', {
				headers: { Authorization: `Bearer ${TEST_API_KEY}` },
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, authEnv as Env, ctx);
			await waitOnExecutionContext(ctx);
			const body = (await response.json()) as {
				status: string;
				bindings: Record<string, string>;
			};
			expect(response.status).toBe(503);
			expect(body.status).toBe('degraded');
			// `brandAuditDb` is deliberately NOT in this list. SQ-69 declared a REAL
			// `d1Databases: ['BRAND_AUDIT_DB']` binding in vitest.config.mts so the
			// brand-audit D1 assertions execute against SQLite instead of a hand-rolled
			// mock that only string-matched SQL. That binding is genuinely present in the
			// test runtime, so the health endpoint correctly reports it `ok` here. The
			// six below are still unbound, and still drive the 503 + `degraded` asserted
			// above, so this case keeps its teeth.
			for (const key of ['tenantRegistryDb', 'scannerQueue', 'brandReports', 'brandAuditQueue', 'brandAuditPdfQueue', 'alertWebhook']) {
				expect(body.bindings[key]).toBe('absent');
			}
			expect(body.bindings.brandAuditDb).toBe('ok');
		});
	});

	describe('POST /mcp - initialize', () => {
		it('returns server info, capabilities, and Mcp-Session-Id header', async () => {
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(200);
			const body = (await response.json()) as {
				jsonrpc: string;
				id: number;
				result: {
					protocolVersion: string;
					serverInfo: { name: string; description: string };
					instructions: string;
					capabilities: { prompts: { listChanged: boolean } };
				};
			};
			expect(body.jsonrpc).toBe('2.0');
			expect(body.id).toBe(1);
			expect(body.result.serverInfo.name).toBe('BlackVeil DNS');
			expect(body.result.serverInfo.description).toBeTruthy();
			// Request sent params:{} (no protocolVersion) → negotiation returns the server's latest.
			expect(body.result.protocolVersion).toBe('2025-11-25');
			expect(typeof body.result.instructions).toBe('string');
			expect(body.result.instructions.length).toBeGreaterThan(0);
			expect(body.result.capabilities.prompts).toEqual({ listChanged: false });
			const sessionId = response.headers.get('mcp-session-id');
			expect(sessionId).toBeTruthy();
			expect(sessionId!.length).toBeGreaterThanOrEqual(32);
		});

		it('echoes the client-requested protocolVersion when supported', async () => {
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26' } }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(200);
			const body = (await response.json()) as { result: { protocolVersion: string } };
			expect(body.result.protocolVersion).toBe('2025-03-26');
		});

		it('throttles excessive initialize calls from one IP', async () => {
			// Pin the clock so all requests fall in one per-minute rate-limit window.
			// The limiter keys its window by Math.floor(Date.now() / 60_000); a loop that
			// straddles a wall-clock minute boundary splits the count across two windows so
			// neither reaches the limit → flaky 200 instead of 429 (esp. under slow CI).
			vi.spyOn(Date, 'now').mockReturnValue(Date.UTC(2026, 0, 1, 12, 30, 30));
			let lastResponse: Response | undefined;
			for (let i = 0; i < 31; i++) {
				const request = new Request('http://example.com/mcp', {
					method: 'POST',
					headers: {
						'Content-Type': 'application/json',
						'cf-connecting-ip': '198.51.100.200',
					},
					body: JSON.stringify({ jsonrpc: '2.0', id: i + 1000, method: 'initialize', params: {} }),
				});
				const ctx = createExecutionContext();
				lastResponse = await worker.fetch(request, env, ctx);
				await waitOnExecutionContext(ctx);
			}

			expect(lastResponse).toBeDefined();
			expect(lastResponse!.status).toBe(429);
			expect(lastResponse!.headers.get('retry-after')).toBeTruthy();
		});
	});

	describe('POST /mcp - tools/list', () => {
		it('returns all tools', async () => {
			const sessionId = await initSession();
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', 'Mcp-Session-Id': sessionId },
				body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			const body = (await response.json()) as { result: { tools: Array<{ name: string }> } };
			const { TOOLS } = await import('../src/schemas/tool-definitions');
			const { INTERNAL_ONLY_TOOLS } = await import('../src/lib/config');
			// The public tools/list excludes internal-only tools (e.g. map_registrar_products).
			expect(body.result.tools).toHaveLength(TOOLS.length - INTERNAL_ONLY_TOOLS.size);
			const toolNames = body.result.tools.map((t) => t.name);
			expect(toolNames).not.toContain('map_registrar_products');
			expect(toolNames).toContain('check_spf');
			expect(toolNames).toContain('check_dmarc');
			expect(toolNames).toContain('check_bimi');
			expect(toolNames).toContain('check_tlsrpt');
			expect(toolNames).toContain('check_lookalikes');
			expect(toolNames).toContain('scan_domain');
			expect(toolNames).toContain('compare_baseline');
			expect(toolNames).toContain('explain_finding');
		});
	});

	describe('POST /mcp - resources/list', () => {
		it('returns resource list', async () => {
			const sessionId = await initSession();
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', 'Mcp-Session-Id': sessionId },
				body: JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'resources/list', params: {} }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			const body = (await response.json()) as { result: { resources: Array<{ uri: string }> } };
			expect(body.result.resources.length).toBeGreaterThan(0);
		});
	});

	describe('POST /mcp - resources/read', () => {
		it('returns resource content for valid URI', async () => {
			const sessionId = await initSession();
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', 'Mcp-Session-Id': sessionId },
				body: JSON.stringify({
					jsonrpc: '2.0',
					id: 20,
					method: 'resources/read',
					params: { uri: 'dns-security://guides/security-checks' },
				}),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(200);
			const body = (await response.json()) as { result: { contents: Array<{ uri: string; text: string }> } };
			expect(body.result.contents).toBeDefined();
			expect(body.result.contents.length).toBeGreaterThan(0);
			expect(body.result.contents[0].uri).toBe('dns-security://guides/security-checks');
		});
	});

	describe('POST /mcp - ping', () => {
		it('returns empty result for ping method', async () => {
			const sessionId = await initSession();
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', 'Mcp-Session-Id': sessionId },
				body: JSON.stringify({ jsonrpc: '2.0', id: 21, method: 'ping', params: {} }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(200);
			const body = (await response.json()) as { jsonrpc: string; id: number; result: Record<string, never> };
			expect(body.jsonrpc).toBe('2.0');
			expect(body.id).toBe(21);
			expect(body.result).toEqual({});
		});
	});

	describe('POST /mcp - notifications', () => {
		it('returns 202 for notifications/initialized (no id)', async () => {
			const sessionId = await initSession();
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', 'Mcp-Session-Id': sessionId },
				body: JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(202);
		});

		it('returns 202 for other notifications (no id)', async () => {
			const sessionId = await initSession();
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', 'Mcp-Session-Id': sessionId },
				body: JSON.stringify({ jsonrpc: '2.0', method: 'notifications/some_event' }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(202);
		});

		it('returns 202 for notification with null id', async () => {
			const sessionId = await initSession();
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', 'Mcp-Session-Id': sessionId },
				body: JSON.stringify({ jsonrpc: '2.0', id: null, method: 'notifications/initialized' }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(202);
		});
	});

	describe('POST /mcp - JSON-RPC id validation', () => {
		it('rejects non-string/number/null id (object)', async () => {
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ jsonrpc: '2.0', id: { invalid: true }, method: 'initialize', params: {} }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(400);
			const body = (await response.json()) as { error: { code: number; message: string } };
			expect(body.error.code).toBe(-32600);
			expect(body.error.message).toContain('Invalid JSON-RPC id');
		});

		it('rejects boolean id', async () => {
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ jsonrpc: '2.0', id: true, method: 'initialize', params: {} }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(400);
			const body = (await response.json()) as { error: { code: number; message: string } };
			expect(body.error.code).toBe(-32600);
		});
	});

	describe('POST /mcp - invalid requests', () => {
		it('rejects invalid JSON', async () => {
			const consoleSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: '{"secret":"should-not-appear',
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(400);
			const body = (await response.json()) as { error: { code: number } };
			expect(body.error.code).toBe(-32700);
			const logged = consoleSpy.mock.calls.map((call) => String(call[0])).join('\n');
			expect(logged).not.toContain('should-not-appear');
			// Parsing now precedes authentication; an unreadable diagnostic must
			// return without ordinary request logging or stateful auth resolution.
			expect(consoleSpy).not.toHaveBeenCalled();
		});

		it('rejects invalid JSON-RPC', async () => {
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ method: 'test' }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(400);
			const body = (await response.json()) as { error: { code: number } };
			expect(body.error.code).toBe(-32600);
		});

		it('returns method not found for unknown methods', async () => {
			const sessionId = await initSession();
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', 'Mcp-Session-Id': sessionId },
				body: JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'unknown/method', params: {} }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			const body = (await response.json()) as { error: { code: number } };
			expect(body.error.code).toBe(-32601);
		});

		it('rejects non-initialize requests without session ID', async () => {
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ jsonrpc: '2.0', id: 10, method: 'tools/list', params: {} }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(400);
			const body = (await response.json()) as { error: { message: string } };
			expect(body.error.message).toContain('session');
		});
	});

	describe('POST /mcp - batch requests', () => {
		it('returns a JSON array for mixed request and notification batches', async () => {
			const sessionId = await initSession();
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', 'Mcp-Session-Id': sessionId },
				body: JSON.stringify([
					{ jsonrpc: '2.0', id: 41, method: 'ping', params: {} },
					{ jsonrpc: '2.0', method: 'notifications/initialized' },
					{ jsonrpc: '2.0', id: 42, method: 'tools/list', params: {} },
				]),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(200);
			const body = (await response.json()) as Array<{ id: number; result?: unknown }>;
			expect(body).toHaveLength(2);
			expect(body.map((entry) => entry.id)).toEqual([41, 42]);
			expect(body[0]?.result).toEqual({});
			expect(body[1]?.result).toHaveProperty('tools');
		});

		it('returns 202 for notification-only batches', async () => {
			const sessionId = await initSession();
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', 'Mcp-Session-Id': sessionId },
				body: JSON.stringify([
					{ jsonrpc: '2.0', method: 'notifications/initialized' },
					{ jsonrpc: '2.0', method: 'notifications/some_event' },
				]),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(202);
		});

		it('rejects an anonymous batch above four messages before catalog fan-out', async () => {
			const sessionId = await initSession();
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: {
					'Content-Type': 'application/json',
					'Mcp-Session-Id': sessionId,
					'cf-connecting-ip': '203.0.113.104',
				},
				body: JSON.stringify(
					Array.from({ length: 5 }, (_, index) => ({ jsonrpc: '2.0', id: index + 1, method: 'tools/list', params: {} })),
				),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);

			expect(response.status).toBe(400);
			const body = (await response.json()) as { error: { message: string } };
			expect(body.error.message).toContain('Batch size exceeds maximum of 4 requests');
		});

		it('returns an SSE event for batch responses when the client accepts event-stream', async () => {
			const sessionId = await initSession();
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: {
					'Content-Type': 'application/json',
					Accept: 'application/json, text/event-stream',
					'Mcp-Session-Id': sessionId,
				},
				body: JSON.stringify([
					{ jsonrpc: '2.0', id: 51, method: 'ping', params: {} },
					{ jsonrpc: '2.0', id: 52, method: 'tools/list', params: {} },
				]),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(200);
			expect(response.headers.get('content-type')).toBe('text/event-stream');
			const body = parseSseMessage<Array<{ id: number }>>(await response.text());
			expect(body.map((entry) => entry.id)).toEqual([51, 52]);
		});

		it('returns an error payload when initialize is batched with other messages', async () => {
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify([
					{ jsonrpc: '2.0', id: 61, method: 'initialize', params: {} },
					{ jsonrpc: '2.0', id: 62, method: 'ping', params: {} },
				]),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(200);
			const body = (await response.json()) as Array<{ id: number; error?: { code: number; message: string } }>;
			expect(body[0]?.id).toBe(61);
			expect(body[0]?.error?.code).toBe(-32600);
			expect(body[0]?.error?.message).toContain('initialize cannot be batched');
			expect(body[1]?.id).toBe(62);
			expect(body[1]?.error?.message).toContain('session');
		});
	});

	describe('POST /mcp - tools/call domain validation', () => {
		it('accepts scan alias and runs scan_domain', async () => {
			const sessionId = await initSession();
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', 'Mcp-Session-Id': sessionId },
				body: JSON.stringify({
					jsonrpc: '2.0',
					id: 4.5,
					method: 'tools/call',
					params: { name: 'scan', arguments: { domain: 'example.com' } },
				}),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(200);
			const body = (await response.json()) as { result: { content: Array<{ text: string }>; isError?: boolean } };
			expect(body.result.isError).toBeUndefined();
			expect(body.result.content[0].text).toContain('DNS Security Scan');
		});

		it('rejects localhost domains', async () => {
			const sessionId = await initSession();
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', 'Mcp-Session-Id': sessionId },
				body: JSON.stringify({
					jsonrpc: '2.0',
					id: 5,
					method: 'tools/call',
					params: { name: 'check_spf', arguments: { domain: 'localhost' } },
				}),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			const body = (await response.json()) as { result: { content: Array<{ text: string }>; isError: boolean } };
			expect(body.result.isError).toBe(true);
			expect(body.result.content[0].text).toContain('Error');
		});

		it('rejects .local domains', async () => {
			const sessionId = await initSession();
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', 'Mcp-Session-Id': sessionId },
				body: JSON.stringify({
					jsonrpc: '2.0',
					id: 6,
					method: 'tools/call',
					params: { name: 'check_spf', arguments: { domain: 'test.local' } },
				}),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			const body = (await response.json()) as { result: { content: Array<{ text: string }>; isError: boolean } };
			expect(body.result.isError).toBe(true);
		});

		it('rejects short-form loopback literals', async () => {
			const sessionId = await initSession();
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', 'Mcp-Session-Id': sessionId },
				body: JSON.stringify({
					jsonrpc: '2.0',
					id: 6.1,
					method: 'tools/call',
					params: { name: 'check_spf', arguments: { domain: '127.1' } },
				}),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(200);
			const body = (await response.json()) as { result: { content: Array<{ text: string }>; isError: boolean } };
			expect(body.result.isError).toBe(true);
			expect(body.result.content[0].text).toContain('Domain validation failed');
		});

		it('rejects octal loopback literals', async () => {
			const sessionId = await initSession();
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', 'Mcp-Session-Id': sessionId },
				body: JSON.stringify({
					jsonrpc: '2.0',
					id: 6.2,
					method: 'tools/call',
					params: { name: 'check_spf', arguments: { domain: '0177.0.0.1' } },
				}),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(200);
			const body = (await response.json()) as { result: { content: Array<{ text: string }>; isError: boolean } };
			expect(body.result.isError).toBe(true);
			expect(body.result.content[0].text).toContain('Domain validation failed');
		});

		it('rejects public IPv4 literals', async () => {
			const sessionId = await initSession();
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', 'Mcp-Session-Id': sessionId },
				body: JSON.stringify({
					jsonrpc: '2.0',
					id: 6.3,
					method: 'tools/call',
					params: { name: 'check_ssl', arguments: { domain: '192.0.2.53' } },
				}),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(200);
			const body = (await response.json()) as { result: { content: Array<{ text: string }>; isError: boolean } };
			expect(body.result.isError).toBe(true);
			expect(body.result.content[0].text).toContain('Domain validation failed');
		});

		it('rejects alternate numeric forms of public IPv4 literals', async () => {
			const sessionId = await initSession();
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', 'Mcp-Session-Id': sessionId },
				body: JSON.stringify({
					jsonrpc: '2.0',
					id: 6.4,
					method: 'tools/call',
					params: { name: 'check_ssl', arguments: { domain: '0x8.0x8.0x8.0x8' } },
				}),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(200);
			const body = (await response.json()) as { result: { content: Array<{ text: string }>; isError: boolean } };
			expect(body.result.isError).toBe(true);
			expect(body.result.content[0].text).toContain('Domain validation failed');
		});

		it('rejects domains longer than 253 characters', async () => {
			const sessionId = await initSession();
			const domain254 = ['a'.repeat(63), 'b'.repeat(63), 'c'.repeat(63), 'd'.repeat(62)].join('.');
			expect(domain254.length).toBe(254);

			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', 'Mcp-Session-Id': sessionId },
				body: JSON.stringify({
					jsonrpc: '2.0',
					id: 11,
					method: 'tools/call',
					params: { name: 'check_spf', arguments: { domain: domain254 } },
				}),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(200);
			const body = (await response.json()) as { result: { content: Array<{ text: string }>; isError: boolean } };
			expect(body.result.isError).toBe(true);
			expect(body.result.content[0].text).toContain('Error');
		});
	});

	describe('POST /mcp - explain_finding', () => {
		it('returns explanation for known finding', async () => {
			const sessionId = await initSession();
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', 'Mcp-Session-Id': sessionId },
				body: JSON.stringify({
					jsonrpc: '2.0',
					id: 7,
					method: 'tools/call',
					params: { name: 'explain_finding', arguments: { checkType: 'SPF', status: 'fail' } },
				}),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			const body = (await response.json()) as { result: { content: Array<{ text: string }> } };
			expect(body.result.content[0].text).toContain('SPF');
			expect(body.result.content[0].text).toContain('Recommendation');
		});
	});

	describe('Streamable HTTP transport - SSE', () => {
		it('POST with Accept: text/event-stream returns SSE', async () => {
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: {
					'Content-Type': 'application/json',
					Accept: 'text/event-stream, application/json',
				},
				body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(200);
			expect(response.headers.get('content-type')).toBe('text/event-stream');
			expect(response.headers.get('mcp-session-id')).toBeTruthy();
			const text = await response.text();
			expect(text).toContain('event: message');
			// Request sent params:{} (no protocolVersion) → negotiation returns the server's latest.
			expect(text).toContain('"protocolVersion":"2025-11-25"');
		});

		it('GET /mcp returns SSE stream with valid session', async () => {
			const sessionId = await initSession();
			const request = new Request('http://example.com/mcp', {
				method: 'GET',
				headers: {
					Accept: 'text/event-stream',
					'Mcp-Session-Id': sessionId,
				},
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(200);
			expect(response.headers.get('content-type')).toBe('text/event-stream');
		});

		it('GET /mcp rejects invalid session ID', async () => {
			const request = new Request('http://example.com/mcp', {
				method: 'GET',
				headers: {
					Accept: 'text/event-stream',
					'Mcp-Session-Id': 'nonexistent-session-id',
				},
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(404);
			const body = (await response.json()) as { error: { message: string } };
			expect(body.error.message).toContain('session expired or terminated');
		});

		it('GET /mcp returns 405 (per MCP spec) when Accept cannot satisfy text/event-stream', async () => {
			// MCP 2025-06-18 Streamable HTTP: a GET to the MCP endpoint returns an SSE stream or
			// 405 Method Not Allowed — 405, not 406, is the status clients handle as "use POST".
			const request = new Request('http://example.com/mcp', {
				method: 'GET',
				headers: {
					Accept: 'application/json',
				},
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(405);
			expect(response.headers.get('allow')).toContain('POST');
		});

		it('GET /mcp accepts a wildcard Accept (*/*) for the SSE stream — passes the accept gate', async () => {
			// RFC 9110 content negotiation: `Accept: */*` DOES accept text/event-stream, so it must
			// not be rejected at the SSE-accept gate. It should fall through to the normal session
			// check (400 missing session), NOT 405/406.
			const request = new Request('http://example.com/mcp', {
				method: 'GET',
				headers: {
					Accept: '*/*',
				},
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(400);
			const body = (await response.json()) as { error: { message: string } };
			expect(body.error.message).toContain('missing session');
		});

		it('GET /mcp requires an existing session header', async () => {
			const request = new Request('http://example.com/mcp', {
				method: 'GET',
				headers: {
					Accept: 'text/event-stream',
				},
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(400);
			const body = (await response.json()) as { error: { message: string } };
			expect(body.error.message).toContain('missing session');
		});
	});

	describe('Claude Desktop compatibility', () => {
		it('supports the Claude Desktop remote connector lifecycle over Streamable HTTP', async () => {
			const initializeRequest = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: {
					'Content-Type': 'application/json',
					Accept: 'application/json, text/event-stream',
					'User-Agent': 'Claude-Desktop/1.0',
				},
				body: JSON.stringify({
					jsonrpc: '2.0',
					id: 1,
					method: 'initialize',
					params: {
						protocolVersion: '2025-03-26',
						capabilities: {},
						clientInfo: {
							name: 'Claude Desktop',
							version: '1.0.0',
						},
					},
				}),
			});
			const initCtx = createExecutionContext();
			const initializeResponse = await worker.fetch(initializeRequest, env, initCtx);
			await waitOnExecutionContext(initCtx);

			expect(initializeResponse.status).toBe(200);
			expect(initializeResponse.headers.get('content-type')).toBe('text/event-stream');
			const sessionId = initializeResponse.headers.get('mcp-session-id');
			expect(sessionId).toBeTruthy();

			const initializeBody = parseSseMessage<{
				result: { protocolVersion: string; serverInfo: { name: string } };
			}>(await initializeResponse.text());
			expect(initializeBody.result.protocolVersion).toBe('2025-03-26');
			expect(initializeBody.result.serverInfo.name).toBe('BlackVeil DNS');

			const initializedNotification = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: {
					'Content-Type': 'application/json',
					Accept: 'application/json, text/event-stream',
					'Mcp-Session-Id': sessionId!,
					'User-Agent': 'Claude-Desktop/1.0',
				},
				body: JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
			});
			const initializedCtx = createExecutionContext();
			const initializedResponse = await worker.fetch(initializedNotification, env, initializedCtx);
			await waitOnExecutionContext(initializedCtx);
			expect(initializedResponse.status).toBe(202);

			const toolsListRequest = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: {
					'Content-Type': 'application/json',
					Accept: 'application/json, text/event-stream',
					'Mcp-Session-Id': sessionId!,
					'User-Agent': 'Claude-Desktop/1.0',
				},
				body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }),
			});
			const toolsListCtx = createExecutionContext();
			const toolsListResponse = await worker.fetch(toolsListRequest, env, toolsListCtx);
			await waitOnExecutionContext(toolsListCtx);

			expect(toolsListResponse.status).toBe(200);
			expect(toolsListResponse.headers.get('content-type')).toBe('text/event-stream');
			const toolsListBody = parseSseMessage<{
				result: { tools: Array<{ name: string }> };
			}>(await toolsListResponse.text());
			expect(toolsListBody.result.tools.some((tool) => tool.name === 'scan_domain')).toBe(true);
			expect(toolsListBody.result.tools.some((tool) => tool.name === 'explain_finding')).toBe(true);

			const notificationsRequest = new Request('http://example.com/mcp', {
				method: 'GET',
				headers: {
					Accept: 'text/event-stream',
					'Mcp-Session-Id': sessionId!,
					'User-Agent': 'Claude-Desktop/1.0',
				},
			});
			const notificationsCtx = createExecutionContext();
			const notificationsResponse = await worker.fetch(notificationsRequest, env, notificationsCtx);
			await waitOnExecutionContext(notificationsCtx);
			expect(notificationsResponse.status).toBe(200);
			expect(notificationsResponse.headers.get('content-type')).toBe('text/event-stream');
		});

		it('streams Claude Desktop style tools/call responses over SSE', async () => {
			const sessionId = await initSession();

			const initializedNotification = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: {
					'Content-Type': 'application/json',
					Accept: 'application/json, text/event-stream',
					'Mcp-Session-Id': sessionId,
					'User-Agent': 'Claude-Desktop/1.0',
				},
				body: JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
			});
			const initializedCtx = createExecutionContext();
			const initializedResponse = await worker.fetch(initializedNotification, env, initializedCtx);
			await waitOnExecutionContext(initializedCtx);
			expect(initializedResponse.status).toBe(202);

			const toolCallRequest = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: {
					'Content-Type': 'application/json',
					Accept: 'application/json, text/event-stream',
					'Mcp-Session-Id': sessionId,
					'User-Agent': 'Claude-Desktop/1.0',
				},
				body: JSON.stringify({
					jsonrpc: '2.0',
					id: 3,
					method: 'tools/call',
					params: {
						name: 'explain_finding',
						arguments: { checkType: 'SPF', status: 'fail' },
					},
				}),
			});
			const toolCallCtx = createExecutionContext();
			const toolCallResponse = await worker.fetch(toolCallRequest, env, toolCallCtx);
			await waitOnExecutionContext(toolCallCtx);

			expect(toolCallResponse.status).toBe(200);
			expect(toolCallResponse.headers.get('content-type')).toBe('text/event-stream');
			const toolCallBody = parseSseMessage<{
				result: { content: Array<{ text: string }> };
			}>(await toolCallResponse.text());
			expect(toolCallBody.result.content[0].text).toContain('SPF');
			expect(toolCallBody.result.content[0].text).toContain('Recommendation');
		});
	});

	describe('Legacy HTTP+SSE transport', () => {
		it('opens a legacy SSE stream on /mcp/sse and emits the endpoint event', async () => {
			const request = new Request('http://example.com/mcp/sse', {
				method: 'GET',
				headers: {
					Accept: 'text/event-stream',
				},
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);

			expect(response.status).toBe(200);
			expect(response.headers.get('content-type')).toBe('text/event-stream');
			expect(response.headers.get('mcp-session-id')).toBeTruthy();

			const firstChunk = await readSseChunk(response);
			const endpoint = parseSseEvent(firstChunk, 'endpoint');
			expect(endpoint).toContain('/mcp/messages?sessionId=');
		});

		it('rate-limits authenticated legacy SSE creation and caps concurrent streams per credential', async () => {
			vi.useFakeTimers();
			vi.setSystemTime(new Date('2026-08-27T00:00:00Z'));
			const authEnv = { ...env, BV_API_KEY: TEST_API_KEY } as Env;
			const openResponses: Response[] = [];
			for (let index = 0; index < 30; index++) {
				const ctx = createExecutionContext();
				const response = await worker.fetch(
					new Request('http://example.com/mcp/sse', {
						method: 'GET',
						headers: {
							Accept: 'text/event-stream',
							Authorization: `Bearer ${TEST_API_KEY}`,
							'CF-Connecting-IP': `198.51.100.${index + 1}`,
						},
					}),
					authEnv,
					ctx,
				);
				await waitOnExecutionContext(ctx);
				expect(response.status).toBe(200);
				openResponses.push(response);
			}

			const blockedCtx = createExecutionContext();
			const blocked = await worker.fetch(
				new Request('http://example.com/mcp/sse', {
					method: 'GET',
					headers: {
						Accept: 'text/event-stream',
						Authorization: `Bearer ${TEST_API_KEY}`,
						'CF-Connecting-IP': '203.0.113.250',
					},
				}),
				authEnv,
				blockedCtx,
			);
			await waitOnExecutionContext(blockedCtx);

			expect(blocked.status).toBe(429);
			expect(blocked.headers.get('retry-after')).toBeTruthy();
			expect(ACTIVE_SESSIONS.size).toBe(30);
			expect(getLegacyStreamCount()).toBe(30);

			// Once the minute creation window rolls, a new request reaches the
			// concurrent-stream admission gate. It is rejected without replacing an
			// active peer, and its just-created session is tombstoned again.
			await vi.advanceTimersByTimeAsync(61_000);
			const concurrentCtx = createExecutionContext();
			const concurrentBlocked = await worker.fetch(
				new Request('http://example.com/mcp/sse', {
					method: 'GET',
					headers: {
						Accept: 'text/event-stream',
						Authorization: `Bearer ${TEST_API_KEY}`,
						'CF-Connecting-IP': '192.0.2.250',
					},
				}),
				authEnv,
				concurrentCtx,
			);
			await waitOnExecutionContext(concurrentCtx);
			expect(concurrentBlocked.status).toBe(429);
			expect(await concurrentBlocked.text()).toContain('Too many concurrent');
			expect(ACTIVE_SESSIONS.size).toBe(30);
			expect(getLegacyStreamCount()).toBe(30);

			await Promise.all(openResponses.map((response) => response.body?.cancel()));
		});

		it('rejects a valid session without a local SSE stream before executing a tool', async () => {
			const sessionId = await initSession();
			const fetchSpy = vi.spyOn(globalThis, 'fetch');
			const ctx = createExecutionContext();
			const response = await worker.fetch(
				new Request(`http://example.com/mcp/messages?sessionId=${sessionId}`, {
					method: 'POST',
					headers: { 'Content-Type': 'application/json' },
					body: JSON.stringify({
						jsonrpc: '2.0',
						id: 1,
						method: 'tools/call',
						params: { name: 'check_spf', arguments: { domain: 'example.test' } },
					}),
				}),
				env,
				ctx,
			);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(404);
			expect(await response.text()).toContain('legacy SSE stream unavailable');
			expect(fetchSpy).not.toHaveBeenCalled();
		});

		it('returns completed responses over HTTP when the SSE stream closes during execution', async () => {
			const { getLegacyStreamRecord } = await import('../src/lib/legacy-sse');
			const openCtx = createExecutionContext();
			const streamResponse = await worker.fetch(
				new Request('http://example.com/mcp/sse', {
					headers: { Accept: 'text/event-stream' },
				}),
				env,
				openCtx,
			);
			await waitOnExecutionContext(openCtx);
			const endpoint = parseSseEvent(await readSseChunk(streamResponse), 'endpoint');
			const sessionId = streamResponse.headers.get('mcp-session-id')!;
			// Simulate a disconnect between the admission check and response delivery.
			getLegacyStreamRecord(sessionId)!.controller!.close();
			const ctx = createExecutionContext();
			const response = await worker.fetch(
				new Request(endpoint, {
					method: 'POST',
					headers: { 'Content-Type': 'application/json' },
					body: JSON.stringify({ jsonrpc: '2.0', id: 7, method: 'tools/list' }),
				}),
				env,
				ctx,
			);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(409);
			const payload = (await response.json()) as { error: { data: { responses: { id: number; result: { tools: unknown[] } }[] } } };
			expect(payload.error.data.responses[0].id).toBe(7);
			expect(payload.error.data.responses[0].result.tools.length).toBeGreaterThan(0);
		});

		it('delivers initialize responses over the legacy SSE stream', async () => {
			const openRequest = new Request('http://example.com/mcp/sse', {
				method: 'GET',
				headers: {
					Accept: 'text/event-stream',
				},
			});
			const openCtx = createExecutionContext();
			const streamResponse = await worker.fetch(openRequest, env, openCtx);
			await waitOnExecutionContext(openCtx);

			const endpointChunk = await readSseChunk(streamResponse);
			const endpoint = parseSseEvent(endpointChunk, 'endpoint');
			const sessionId = streamResponse.headers.get('mcp-session-id');
			expect(sessionId).toBeTruthy();

			const initializeRequest = new Request(endpoint, {
				method: 'POST',
				headers: {
					'Content-Type': 'application/json',
				},
				body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
			});
			const initializeCtx = createExecutionContext();
			const initializeResponse = await worker.fetch(initializeRequest, env, initializeCtx);
			await waitOnExecutionContext(initializeCtx);

			expect(initializeResponse.status).toBe(202);

			const messageChunk = await readSseChunk(streamResponse);
			const payload = parseSseMessage<{
				result: { protocolVersion: string; serverInfo: { name: string } };
			}>(messageChunk);
			// Request sent params:{} (no protocolVersion) → negotiation returns the server's latest.
			expect(payload.result.protocolVersion).toBe('2025-11-25');
			expect(payload.result.serverInfo.name).toBe('BlackVeil DNS');

			const deleteRequest = new Request('http://example.com/mcp', {
				method: 'DELETE',
				headers: { 'Mcp-Session-Id': sessionId! },
			});
			const deleteCtx = createExecutionContext();
			const deleteResponse = await worker.fetch(deleteRequest, env, deleteCtx);
			await waitOnExecutionContext(deleteCtx);
			expect(deleteResponse.status).toBe(204);
		});

		it('rejects an anonymous legacy batch containing five requests before dispatch', async () => {
			const openRequest = new Request('http://example.com/mcp/sse', {
				method: 'GET',
				headers: { Accept: 'text/event-stream' },
			});
			const openCtx = createExecutionContext();
			const streamResponse = await worker.fetch(openRequest, env, openCtx);
			await waitOnExecutionContext(openCtx);
			const endpoint = parseSseEvent(await readSseChunk(streamResponse), 'endpoint');
			const batch = Array.from({ length: 5 }, (_, index) => ({
				jsonrpc: '2.0',
				id: index + 1,
				method: 'tools/list',
				params: {},
			}));

			const postCtx = createExecutionContext();
			const response = await worker.fetch(
				new Request(endpoint, {
					method: 'POST',
					headers: { 'Content-Type': 'application/json' },
					body: JSON.stringify(batch),
				}),
				env,
				postCtx,
			);
			await waitOnExecutionContext(postCtx);

			expect(response.status).toBe(400);
			expect(await response.text()).toContain('Batch size exceeds maximum of 4 requests');
			await streamResponse.body?.cancel();
		});
	});

	describe('Streamable HTTP transport - DELETE session', () => {
		it('DELETE /mcp terminates session', async () => {
			const sessionId = await initSession();
			const delReq = new Request('http://example.com/mcp', {
				method: 'DELETE',
				headers: { 'Mcp-Session-Id': sessionId },
			});
			const ctx1 = createExecutionContext();
			const delRes = await worker.fetch(delReq, env, ctx1);
			await waitOnExecutionContext(ctx1);
			expect(delRes.status).toBe(204);

			const postReq = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', 'Mcp-Session-Id': sessionId },
				body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
			});
			const ctx2 = createExecutionContext();
			const postRes = await worker.fetch(postReq, env, ctx2);
			await waitOnExecutionContext(ctx2);
			expect(postRes.status).toBe(404);
		});

		it('DELETE /mcp rejects invalid session', async () => {
			const request = new Request('http://example.com/mcp', {
				method: 'DELETE',
				headers: { 'Mcp-Session-Id': 'nonexistent' },
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(404);
		});
	});

	describe('Rate limiting', () => {
		it('authenticated tools/call requests bypass rate limiting', async () => {
			const authEnv = { ...env, BV_API_KEY: TEST_API_KEY } as Env;
			const sessionId = await initSession({ authToken: TEST_API_KEY, targetEnv: authEnv });
			// Send 15 tools/call requests with valid auth — all should succeed
			for (let i = 0; i < 15; i++) {
				const request = new Request('http://example.com/mcp', {
					method: 'POST',
					headers: {
						'Content-Type': 'application/json',
						Authorization: `Bearer ${TEST_API_KEY}`,
						'Mcp-Session-Id': sessionId,
					},
					body: JSON.stringify({
						jsonrpc: '2.0',
						id: i + 1,
						method: 'tools/call',
						params: { name: 'explain_finding', arguments: { checkType: 'SPF', status: 'fail' } },
					}),
				});
				const ctx = createExecutionContext();
				const response = await worker.fetch(request, authEnv, ctx);
				await waitOnExecutionContext(ctx);
				expect(response.status).toBe(200);
				expect(response.headers.has('x-ratelimit-limit')).toBe(false);
			}
		});

		it('unauthenticated tools/call requests are rate-limited', async () => {
			const sessionId = await initSession();
			let rateLimited = false;
			for (let i = 0; i < 51; i++) {
				const request = new Request('http://example.com/mcp', {
					method: 'POST',
					headers: {
						'Content-Type': 'application/json',
						'Mcp-Session-Id': sessionId,
					},
					body: JSON.stringify({
						jsonrpc: '2.0',
						id: i + 1,
						method: 'tools/call',
						params: { name: 'explain_finding', arguments: { checkType: 'SPF', status: 'fail' } },
					}),
				});
				const ctx = createExecutionContext();
				const response = await worker.fetch(request, env, ctx);
				await waitOnExecutionContext(ctx);
				const body = (await response.json()) as { error?: { code: number } };
				if (body.error?.code === -32029) {
					rateLimited = true;
					break;
				}
			}
			expect(rateLimited).toBe(true);
		});

		it('tools/call notifications consume exactly one rate-limit unit per request', async () => {
			// The limit counts per clock minute, so a run that crosses one would be allowed more.
			pinRateLimitWindow();
			const sessionId = await initSession();

			for (let i = 0; i < 50; i++) {
				const notificationRequest = new Request('http://example.com/mcp', {
					method: 'POST',
					headers: {
						'Content-Type': 'application/json',
						'Mcp-Session-Id': sessionId,
					},
					body: JSON.stringify({
						jsonrpc: '2.0',
						method: 'tools/call',
						params: { name: 'explain_finding', arguments: { checkType: 'SPF', status: 'fail' } },
					}),
				});
				const ctx = createExecutionContext();
				const response = await worker.fetch(notificationRequest, env, ctx);
				await waitOnExecutionContext(ctx);
				expect(response.status).toBe(202);
			}

			const blockedRequest = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: {
					'Content-Type': 'application/json',
					'Mcp-Session-Id': sessionId,
				},
				body: JSON.stringify({
					jsonrpc: '2.0',
					method: 'tools/call',
					params: { name: 'explain_finding', arguments: { checkType: 'SPF', status: 'fail' } },
				}),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(blockedRequest, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(429);
		});

		it('unauthenticated scan_domain requests are capped at 25/day', async () => {
			// Fake only Date: the quota windows read the clock. Faking setTimeout too froze the
			// scan's own timers (DoH retry backoff, per-check killer, scan ceiling), so one slow
			// DoH answer hung the case until the test timeout.
			vi.useFakeTimers({ toFake: ['Date'] });
			vi.setSystemTime(new Date('2026-03-07T00:00:00Z'));
			// The quota is under test, not the scan: answer every outbound fetch with an empty
			// NXDOMAIN. Live scans made this case take 8-14s alone, and it passed fast in the
			// full file only because the scan alias case above had left example.com in the
			// in-memory scan cache.
			vi.spyOn(globalThis, 'fetch').mockImplementation(
				async () =>
					new Response(JSON.stringify({ Status: 3, TC: false, RD: true, RA: true, AD: false, CD: false, Question: [], Answer: [] }), {
						status: 200,
						headers: { 'content-type': 'application/dns-json' },
					}),
			);

			try {
				const sessionId = await initSession();

				for (let i = 0; i < 25; i++) {
					const request = new Request('http://example.com/mcp', {
						method: 'POST',
						headers: {
							'Content-Type': 'application/json',
							'Mcp-Session-Id': sessionId,
							'cf-connecting-ip': '203.0.113.77',
						},
						body: JSON.stringify({
							jsonrpc: '2.0',
							id: i + 200,
							method: 'tools/call',
							params: { name: 'scan_domain', arguments: { domain: 'example.com' } },
						}),
					});
					const ctx = createExecutionContext();
					const response = await worker.fetch(request, env, ctx);
					await waitOnExecutionContext(ctx);
					expect(response.status).toBe(200);
					vi.advanceTimersByTime(61_000);
				}

				const blockedRequest = new Request('http://example.com/mcp', {
					method: 'POST',
					headers: {
						'Content-Type': 'application/json',
						'Mcp-Session-Id': sessionId,
						'cf-connecting-ip': '203.0.113.77',
					},
					body: JSON.stringify({
						jsonrpc: '2.0',
						id: 210,
						method: 'tools/call',
						params: { name: 'scan_domain', arguments: { domain: 'example.com' } },
					}),
				});
				const ctx = createExecutionContext();
				const blockedResponse = await worker.fetch(blockedRequest, env, ctx);
				await waitOnExecutionContext(ctx);
				expect(blockedResponse.status).toBe(429);
				expect(blockedResponse.headers.get('x-quota-limit')).toBe('25');
				expect(blockedResponse.headers.get('x-quota-remaining')).toBe('0');

				const body = (await blockedResponse.json()) as { error: { code: number; message: string } };
				expect(body.error.code).toBe(-32029);
				expect(body.error.message).toContain('scan_domain');
				expect(body.error.message).toContain('25 requests per day');
			} finally {
				vi.useRealTimers();
			}
		});

		it('ignores x-forwarded-for and quotas the shared "unknown" bucket when cf-connecting-ip is absent', async () => {
			// Security: x-forwarded-for is attacker-controlled. Rotating XFF must NOT
			// mint a fresh per-IP daily-quota bucket. Without cf-connecting-ip, every
			// request lands in the shared 'unknown' bucket — so 25 hits exhaust the
			// daily cap and a 26th from a different spoofed XFF still 429s.
			// Seed the shared 'unknown' bucket to the 25/day cap directly: /badge now
			// validates the domain BEFORE consuming any counter, so malformed-domain
			// requests no longer drain it.
			for (let i = 0; i < 25; i++) {
				expect((await checkToolDailyRateLimit('unknown', 'scan_domain', 25, env.RATE_LIMIT, env.QUOTA_COORDINATOR)).allowed).toBe(true);
			}
			const seededRequest = new Request('http://example.com/badge/example.com', {
				headers: { 'x-forwarded-for': '198.51.100.20' },
			});
			const seededCtx = createExecutionContext();
			const seededResponse = await worker.fetch(seededRequest, env, seededCtx);
			await waitOnExecutionContext(seededCtx);
			expect(seededResponse.status).toBe(429);

			// Rotating XFF must NOT mint a fresh bucket — all 'unknown' IPs share one,
			// so the next request 429s regardless of the spoofed forwarding header.
			const differentIpRequest = new Request('http://example.com/badge/example.com', {
				headers: { 'x-forwarded-for': '203.0.113.30' },
			});
			const differentIpCtx = createExecutionContext();
			const differentIpResponse = await worker.fetch(differentIpRequest, env, differentIpCtx);
			await waitOnExecutionContext(differentIpCtx);
			expect(differentIpResponse.status).toBe(429);
		});

		it('applies the distinct-domain/day cap on /badge (12, not the 25 per-tool cap)', async () => {
			// Audit FIND-1: the public /badge handler runs the full scan engine
			// unauthenticated but previously only enforced per-IP + per-tool caps,
			// letting one IP scan up to 25 DISTINCT domains/day here (vs the 12
			// intended by executeMcpRequest). It must now mirror the tighter
			// distinct-domain cap. Seed the authoritative coordinator to the limit so
			// a FRESH distinct domain trips the cap without running 12 real scans; the
			// check runs BEFORE scanDomain, so no fan-out occurs.
			vi.useFakeTimers();
			vi.setSystemTime(new Date('2026-03-08T00:00:00Z'));
			try {
				const ip = '203.0.113.44';
				// FREE_DISTINCT_DOMAIN_DAILY_LIMIT is 12.
				for (let index = 0; index < 12; index += 1) {
					expect((await checkDistinctDomainDailyLimitWithCoordinator(ip, `seed-${index}`, 12, env.QUOTA_COORDINATOR))?.allowed).toBe(true);
				}

				const request = new Request('http://example.com/badge/example.com', {
					headers: { 'cf-connecting-ip': ip },
				});
				const ctx = createExecutionContext();
				const response = await worker.fetch(request, env, ctx);
				await waitOnExecutionContext(ctx);

				expect(response.status).toBe(429);
				expect(response.headers.get('Content-Type')).toBe('image/svg+xml');
				expect(response.headers.get('Cache-Control')).toBe('no-store');
			} finally {
				vi.useRealTimers();
			}
		});

		it('badge: an invalid domain is 400 + no-store and makes no limiter call', async () => {
			const kvCalls: string[] = [];
			const spyKv = new Proxy({}, { get: (_t, prop) => (...args: unknown[]) => { kvCalls.push(`${String(prop)}:${String(args[0])}`); return Promise.resolve(null); } }) as unknown as KVNamespace;
			const coordinatorCalls: string[] = [];
			const spyCoordinator = {
				getByName: (name: string) => { coordinatorCalls.push(name); throw new Error('limiter must not be consulted'); },
				idFromName: (name: string) => { coordinatorCalls.push(name); throw new Error('limiter must not be consulted'); },
			} as unknown as DurableObjectNamespace;
			const spyEnv = { ...env, RATE_LIMIT: spyKv, QUOTA_COORDINATOR: spyCoordinator } as unknown as Env;

			const request = new Request('http://example.com/badge/example.invalid', { headers: { 'cf-connecting-ip': '203.0.113.61' } });
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, spyEnv, ctx);
			await waitOnExecutionContext(ctx);

			expect(response.status).toBe(400);
			expect(response.headers.get('Content-Type')).toBe('image/svg+xml');
			expect(response.headers.get('Cache-Control')).toBe('no-store');
			expect(kvCalls).toEqual([]);
			expect(coordinatorCalls).toEqual([]);
		});

		it('badge: the per-IP rate and tool-daily counters use the same shard routing as /mcp', async () => {
			const routing = { enabled: true, salt: 'badge-shard-salt' };
			const ip = '203.0.113.62';
			// Trip the distinct-domain cap (sharded) so the request ends before any scan.
			for (let index = 0; index < 12; index += 1) {
				expect((await checkDistinctDomainDailyLimitWithCoordinator(ip, `seed-${index}`, 12, env.QUOTA_COORDINATOR, routing))?.allowed).toBe(true);
			}
			const names: string[] = [];
			const recordingCoordinator = {
				getByName: (name: string) => {
					names.push(name);
					return env.QUOTA_COORDINATOR.getByName(name);
				},
			} as unknown as DurableObjectNamespace;
			const shardedEnv = {
				...env,
				QUOTA_COORDINATOR: recordingCoordinator,
				QUOTA_SHARDING_ENABLED: 'true',
				QUOTA_SHARD_SALT: routing.salt,
			} as unknown as Env;

			const request = new Request('http://example.com/badge/example.com', { headers: { 'cf-connecting-ip': ip } });
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, shardedEnv, ctx);
			await waitOnExecutionContext(ctx);

			expect(response.status).toBe(429);
			// Only the global daily cap stays on the singleton; rate, tool-daily and
			// distinct-domain counters all land on quota shards.
			expect(names.filter((name) => name === 'global-quota-coordinator')).toHaveLength(1);
			expect(names.filter((name) => name.startsWith('quota-shard-')).length).toBeGreaterThanOrEqual(3);
		});

		it('unhandled handler throw goes through app.onError as a JSON-RPC envelope, not text/plain', async () => {
			const throwingEnv = { ...env } as Env;
			Object.defineProperty(throwingEnv, 'RATE_LIMIT', {
				get() {
					throw new Error('boom');
				},
			});
			const request = new Request('http://example.com/badge/example.com', { headers: { 'cf-connecting-ip': '203.0.113.63' } });
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, throwingEnv, ctx);
			await waitOnExecutionContext(ctx);

			expect(response.status).toBe(500);
			expect(response.headers.get('Content-Type')).toContain('application/json');
			expect(await response.json()).toEqual({
				jsonrpc: '2.0',
				id: null,
				error: { code: -32603, message: 'Internal server error' },
			});
		});

		it('owner-scoped brand tool detection normalises the tool name like dispatch does', async () => {
			const { includesOwnerScopedBrandOperation } = await import('../src');
			const call = (name: unknown) => ({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name } });
			expect(includesOwnerScopedBrandOperation([call('brand_audit_status')])).toBe(true);
			expect(includesOwnerScopedBrandOperation([call('Brand_Audit_Status')])).toBe(true);
			expect(includesOwnerScopedBrandOperation([call('  brand_audit_status ')])).toBe(true);
			expect(includesOwnerScopedBrandOperation([call('scan_domain')])).toBe(false);
			expect(includesOwnerScopedBrandOperation([call(42)])).toBe(false);
		});

		it('authenticated scan_domain requests are not subject to free daily cap', async () => {
			const authEnv = { ...env, BV_API_KEY: TEST_API_KEY } as Env;
			const sessionId = await initSession({ authToken: TEST_API_KEY, targetEnv: authEnv });

			for (let i = 0; i < 6; i++) {
				const request = new Request('http://example.com/mcp', {
					method: 'POST',
					headers: {
						'Content-Type': 'application/json',
						Authorization: `Bearer ${TEST_API_KEY}`,
						'Mcp-Session-Id': sessionId,
						'cf-connecting-ip': '203.0.113.88',
					},
					body: JSON.stringify({
						jsonrpc: '2.0',
						id: i + 300,
						method: 'tools/call',
						params: { name: 'scan_domain', arguments: { domain: 'example.com' } },
					}),
				});
				const ctx = createExecutionContext();
				const response = await worker.fetch(request, authEnv, ctx);
				await waitOnExecutionContext(ctx);
				expect(response.status).toBe(200);
				expect(response.headers.get('x-quota-tier')).toBe('owner');
				expect(response.headers.get('x-quota-limit')).toBe('Infinity');
			}
		});

		it('protocol methods use a separate control-plane budget from tools/call', async () => {
			// Exhaust the rate limit with tools/call requests first
			const sessionId = await initSession();
			for (let i = 0; i < 51; i++) {
				const request = new Request('http://example.com/mcp', {
					method: 'POST',
					headers: {
						'Content-Type': 'application/json',
						'Mcp-Session-Id': sessionId,
					},
					body: JSON.stringify({
						jsonrpc: '2.0',
						id: i + 100,
						method: 'tools/call',
						params: { name: 'explain_finding', arguments: { checkType: 'SPF', status: 'fail' } },
					}),
				});
				const ctx = createExecutionContext();
				await worker.fetch(request, env, ctx);
				await waitOnExecutionContext(ctx);
			}

			// Protocol methods should still work because they no longer share the tools/call budget.

			const protocolMethods = [
				{ method: 'initialize', params: {} },
				{ method: 'tools/list', params: {} },
				{ method: 'ping', params: {} },
				{ method: 'resources/list', params: {} },
			];
			for (const { method, params } of protocolMethods) {
				const headers: Record<string, string> = { 'Content-Type': 'application/json' };
				if (method !== 'initialize') headers['Mcp-Session-Id'] = sessionId;
				const request = new Request('http://example.com/mcp', {
					method: 'POST',
					headers,
					body: JSON.stringify({ jsonrpc: '2.0', id: 50, method, params }),
				});
				const ctx = createExecutionContext();
				const response = await worker.fetch(request, env, ctx);
				await waitOnExecutionContext(ctx);
				expect(response.status, `${method} should use a separate control-plane budget`).toBe(200);
			}
		});

		it('meters established-session ping traffic without charging the tool budget', async () => {
			// Keep all 65 requests in one fixed-window bucket. On slower CI runners,
			// this loop can otherwise cross a wall-clock minute and reset the count.
			vi.spyOn(Date, 'now').mockReturnValue(Date.UTC(2026, 0, 1, 12, 31, 30));
			const sessionId = await initSession();

			// The first 60 protocol messages fit the dedicated control-plane minute
			// budget; the rest are denied instead of amplifying responses indefinitely.
			for (let i = 0; i < 65; i++) {
				const request = new Request('http://example.com/mcp', {
					method: 'POST',
					headers: {
						'Content-Type': 'application/json',
						'Mcp-Session-Id': sessionId,
						'cf-connecting-ip': '203.0.113.55',
					},
					body: JSON.stringify({ jsonrpc: '2.0', id: i + 500, method: 'ping', params: {} }),
				});
				const ctx = createExecutionContext();
				const response = await worker.fetch(request, env, ctx);
				await waitOnExecutionContext(ctx);
				expect(response.status).toBe(i < 60 ? 200 : 429);
			}

			// tools/call has an independent quota stack and remains available.
			const toolCtx = createExecutionContext();
			const toolResponse = await worker.fetch(
				new Request('http://example.com/mcp', {
					method: 'POST',
					headers: {
						'Content-Type': 'application/json',
						'Mcp-Session-Id': sessionId,
						'cf-connecting-ip': '203.0.113.55',
					},
					body: JSON.stringify({
						jsonrpc: '2.0',
						id: 600,
						method: 'tools/call',
						params: { name: 'explain_finding', arguments: { checkType: 'SPF', status: 'fail' } },
					}),
				}),
				env,
				toolCtx,
			);
			await waitOnExecutionContext(toolCtx);
			expect(toolResponse.status).toBe(200);
		});
	});

	describe('Session lifecycle', () => {
		/** Helper: terminate a session via DELETE so subsequent requests see it as expired */
		async function terminateSession(sessionId: string): Promise<void> {
			const delReq = new Request('http://example.com/mcp', {
				method: 'DELETE',
				headers: { 'Mcp-Session-Id': sessionId },
			});
			const ctx = createExecutionContext();
			const delRes = await worker.fetch(delReq, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(delRes.status).toBe(204);
		}

		it('returns HTTP 404 (not 200) for expired sessions when client accepts SSE', async () => {
			const sessionId = await initSession();
			await terminateSession(sessionId);

			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: {
					'Content-Type': 'application/json',
					Accept: 'application/json, text/event-stream',
					'Mcp-Session-Id': sessionId,
				},
				body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);

			// Must be HTTP 404 so MCP clients detect session expiry and re-initialize
			expect(response.status).toBe(404);
		});

		it('rehydrates an active server-issued KV session after an isolate cache miss', async () => {
			const sessionId = await initSession();
			// Simulate a different isolate: remove only the local cache entry while the
			// authoritative, unexpired server-issued record remains in SESSION_STORE.
			ACTIVE_SESSIONS.delete(sessionId);

			const toolRequest = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: {
					'Content-Type': 'application/json',
					'Mcp-Session-Id': sessionId,
				},
				body: JSON.stringify({
					jsonrpc: '2.0',
					id: 101,
					method: 'tools/call',
					params: {
						name: 'explain_finding',
						arguments: { checkType: 'SPF', status: 'fail' },
					},
				}),
			});
			const toolCtx = createExecutionContext();
			const toolResponse = await worker.fetch(toolRequest, env, toolCtx);
			await waitOnExecutionContext(toolCtx);

			expect(toolResponse.status).toBe(200);
			// No new session ID header — this is the same still-active session,
			// rehydrated from its durable server-issued record.
			const recoveredSessionId = toolResponse.headers.get('mcp-session-id');
			expect(recoveredSessionId).toBeNull();

			const toolBody = (await toolResponse.json()) as {
				result?: { content?: Array<{ type: string; text: string }> };
				error?: { message?: string };
			};
			expect(toolBody.error).toBeUndefined();
			expect(Array.isArray(toolBody.result?.content)).toBe(true);

			// Follow-up request with the same active session ID succeeds.
			const followupRequest = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: {
					'Content-Type': 'application/json',
					'Mcp-Session-Id': sessionId,
				},
				body: JSON.stringify({ jsonrpc: '2.0', id: 102, method: 'tools/list', params: {} }),
			});
			const followupCtx = createExecutionContext();
			const followupResponse = await worker.fetch(followupRequest, env, followupCtx);
			await waitOnExecutionContext(followupCtx);

			expect(followupResponse.status).toBe(200);
		});

		it('rejects notifications/initialized without the assigned session ID', async () => {
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: {
					'Content-Type': 'application/json',
				},
				body: JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);

			expect(response.status).toBe(400);
		});

		it('rejects notifications with a terminated session ID', async () => {
			const sessionId = await initSession();
			await terminateSession(sessionId);

			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: {
					'Content-Type': 'application/json',
					'Mcp-Session-Id': sessionId,
				},
				body: JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);

			expect(response.status).toBe(404);
		});

		it('completes full re-initialization after session termination (Claude Desktop flow)', async () => {
			// Step 1: Initialize and get session
			const sessionId = await initSession();

			// Step 2: Terminate the session (simulates expiry)
			await terminateSession(sessionId);

			// Step 3: tools/list with terminated session → 404
			const expiredRequest = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: {
					'Content-Type': 'application/json',
					Accept: 'application/json, text/event-stream',
					'Mcp-Session-Id': sessionId,
				},
				body: JSON.stringify({ jsonrpc: '2.0', id: 10, method: 'tools/list', params: {} }),
			});
			const ctx1 = createExecutionContext();
			const expiredResponse = await worker.fetch(expiredRequest, env, ctx1);
			await waitOnExecutionContext(ctx1);
			expect(expiredResponse.status).toBe(404);

			// Step 4: Re-initialize with fresh session
			const reInitRequest = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: {
					'Content-Type': 'application/json',
					Accept: 'application/json, text/event-stream',
				},
				body: JSON.stringify({ jsonrpc: '2.0', id: 11, method: 'initialize', params: {} }),
			});
			const ctx2 = createExecutionContext();
			const reInitResponse = await worker.fetch(reInitRequest, env, ctx2);
			await waitOnExecutionContext(ctx2);
			expect(reInitResponse.status).toBe(200);
			const newSessionId = reInitResponse.headers.get('mcp-session-id');
			expect(newSessionId).toBeTruthy();
			expect(newSessionId).not.toBe(sessionId);

			// Step 5: notifications/initialized with new session → 202
			const notifRequest = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: {
					'Content-Type': 'application/json',
					'Mcp-Session-Id': newSessionId!,
				},
				body: JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
			});
			const ctx3 = createExecutionContext();
			const notifResponse = await worker.fetch(notifRequest, env, ctx3);
			await waitOnExecutionContext(ctx3);
			expect(notifResponse.status).toBe(202);

			// Step 6: tools/list with new session → 200
			const toolsRequest = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: {
					'Content-Type': 'application/json',
					Accept: 'application/json, text/event-stream',
					'Mcp-Session-Id': newSessionId!,
				},
				body: JSON.stringify({ jsonrpc: '2.0', id: 12, method: 'tools/list', params: {} }),
			});
			const ctx4 = createExecutionContext();
			const toolsResponse = await worker.fetch(toolsRequest, env, ctx4);
			await waitOnExecutionContext(ctx4);
			expect(toolsResponse.status).toBe(200);
		});

		it('returns HTTP 404 for legacy SSE POST with terminated session', async () => {
			// Open legacy SSE stream
			const openRequest = new Request('http://example.com/mcp/sse', {
				method: 'GET',
				headers: { Accept: 'text/event-stream' },
			});
			const openCtx = createExecutionContext();
			const streamResponse = await worker.fetch(openRequest, env, openCtx);
			await waitOnExecutionContext(openCtx);
			const endpointChunk = await readSseChunk(streamResponse);
			const endpoint = parseSseEvent(endpointChunk, 'endpoint');
			const sessionId = streamResponse.headers.get('mcp-session-id');
			expect(sessionId).toBeTruthy();

			// Terminate the session
			await terminateSession(sessionId!);

			// POST to legacy endpoint with terminated session → must get HTTP 404 directly
			const request = new Request(endpoint, {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);

			// Must be HTTP 404 directly, not HTTP 202 with undeliverable SSE message
			expect(response.status).toBe(404);
			const body = (await response.json()) as { error: { message: string } };
			expect(body.error.message).toContain('session expired or terminated');
		});
	});

	describe('404 fallback', () => {
		it('returns 404 for unknown routes', async () => {
			const request = new Request('http://example.com/unknown');
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(404);
		});
	});

	describe('OAuth well-known endpoints', () => {
		it('returns 404 for OAuth discovery when OAuth is disabled', async () => {
			const request = new Request('http://example.com/.well-known/oauth-authorization-server');
			const ctx = createExecutionContext();
			// Deliberately override the deployment's generated literal flag to test the disabled boundary.
			const response = await worker.fetch(request, { ...env, ENABLE_OAUTH: 'false' as Env['ENABLE_OAUTH'] }, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(404);
		});

		it('returns RFC 8414 metadata for /.well-known/oauth-authorization-server', async () => {
			const request = new Request('http://example.com/.well-known/oauth-authorization-server');
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(200);
			expect(response.headers.get('content-type')).toContain('application/json');
			const body = (await response.json()) as Record<string, unknown>;
			expect(body.issuer).toBeTypeOf('string');
			expect(body.authorization_endpoint).toMatch(/\/oauth\/authorize$/);
			expect(body.token_endpoint).toMatch(/\/oauth\/token$/);
			expect(body.code_challenge_methods_supported).toEqual(['S256']);
			expect(body.grant_types_supported).toEqual(['authorization_code', 'urn:ietf:params:oauth:grant-type:jwt-bearer']);
			expect(body.authorization_grant_profiles_supported).toEqual(['urn:ietf:params:oauth:grant-profile:id-jag']);
		});

		it('returns RFC 9728 metadata for /.well-known/oauth-protected-resource', async () => {
			const request = new Request('http://example.com/.well-known/oauth-protected-resource');
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(200);
			expect(response.headers.get('content-type')).toContain('application/json');
			const body = (await response.json()) as Record<string, unknown>;
			expect(body.resource).toBeTypeOf('string');
			expect(Array.isArray(body.authorization_servers)).toBe(true);
		});

		it('returns metadata for path-suffixed variants (RFC 8414 / RFC 9728)', async () => {
			// Spec-compliant clients probe /.well-known/<type>/<path> derived from the
			// resource URL, e.g. /.well-known/oauth-protected-resource/mcp. Both the
			// bare and path-suffixed variants must serve the same metadata document.
			for (const path of ['/.well-known/oauth-authorization-server/mcp', '/.well-known/oauth-protected-resource/mcp']) {
				const request = new Request(`http://example.com${path}`);
				const ctx = createExecutionContext();
				const response = await worker.fetch(request, env, ctx);
				await waitOnExecutionContext(ctx);
				expect(response.status).toBe(200);
				expect(response.headers.get('content-type')).toContain('application/json');
			}
		});

		it('returns parseable JSON bodies (no SyntaxError for mcp-remote)', async () => {
			for (const path of [
				'/.well-known/oauth-authorization-server',
				'/.well-known/oauth-authorization-server/mcp',
				'/.well-known/oauth-protected-resource',
				'/.well-known/oauth-protected-resource/mcp',
			]) {
				const request = new Request(`http://example.com${path}`);
				const ctx = createExecutionContext();
				const response = await worker.fetch(request, env, ctx);
				await waitOnExecutionContext(ctx);
				const text = await response.clone().text();
				expect(() => JSON.parse(text)).not.toThrow();
			}
		});
	});

	describe('gradeBadge', () => {
		it('renders an explicit unknown badge for an ungraded scan, never the literal "null"', async () => {
			const { gradeBadge } = await import('../src/lib/badge');
			const svg = gradeBadge(null);
			expect(svg).toContain('unknown');
			expect(svg).not.toContain('>null<');
			expect(svg).not.toMatch(/>\s*F\s*</);
			expect(svg.startsWith('<svg')).toBe(true);
		});

		it('still renders a real grade unchanged', async () => {
			const { gradeBadge } = await import('../src/lib/badge');
			expect(gradeBadge('A+')).toContain('A+');
			expect(gradeBadge('F')).toContain('F');
		});
	});

	describe('OAuth challenge on unauthenticated paid-tool calls (lazy auth)', () => {
		const PRM = 'https://oauth.example.test/.well-known/oauth-protected-resource';
		const oauthEnv = {
			...env,
			ENABLE_OAUTH: 'true',
			OAUTH_SIGNING_SECRET: 'a'.repeat(32),
			OAUTH_ISSUER: 'https://oauth.example.test',
		} as Env;

		const CLAUDE_CHALLENGE = `Bearer resource_metadata="${PRM}", scope="mcp"`;

		async function callPaidTool(targetEnv: Env, bearer?: string): Promise<Response> {
			const sessionId = await initSession({ targetEnv });
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: {
					'Content-Type': 'application/json',
					'Mcp-Session-Id': sessionId,
					...(bearer ? { Authorization: `Bearer ${bearer}` } : {}),
				},
				body: JSON.stringify({
					jsonrpc: '2.0',
					id: 7,
					method: 'tools/call',
					params: { name: 'discover_subdomains', arguments: { domain: 'example.com' } },
				}),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, targetEnv, ctx);
			await waitOnExecutionContext(ctx);
			return response;
		}

		it('returns 401 + WWW-Authenticate (resource_metadata, scope) for a bearer-less paid-only tools/call when OAuth is ready', async () => {
			const response = await callPaidTool(oauthEnv);
			expect(response.status).toBe(401);
			expect(response.headers.get('www-authenticate')).toBe(CLAUDE_CHALLENGE);
			// Body is unchanged so existing clients keep parsing the upgrade affordance.
			const body = (await response.json()) as { error: { code: number; data?: { upgrade?: { tool: string } } } };
			expect(body.error.code).toBe(-32003);
			expect(body.error.data?.upgrade?.tool).toBe('discover_subdomains');
		});

		it("returns the documented 401 challenge for Claude's real request shape (Accept json+SSE)", async () => {
			const sessionId = await initSession({ targetEnv: oauthEnv });
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: {
					Accept: 'application/json, text/event-stream',
					'Content-Type': 'application/json',
					'Mcp-Session-Id': sessionId,
				},
				body: JSON.stringify({
					jsonrpc: '2.0',
					id: 9,
					method: 'tools/call',
					params: { name: 'discover_subdomains', arguments: { domain: 'example.com' } },
				}),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, oauthEnv, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(401);
			expect(response.headers.get('www-authenticate')).toBe(CLAUDE_CHALLENGE);
			const text = await response.text();
			const payload = text.trimStart().startsWith('{') ? text : (text.split('\n').find((l) => l.startsWith('data:')) ?? '').slice(5);
			const body = JSON.parse(payload) as { error: { code: number; data?: { upgrade?: unknown } } };
			expect(body.error.code).toBe(-32003);
			expect(body.error.data?.upgrade).toBeDefined();
		});

		it('keeps the legacy 403 with no challenge when OAuth is not enabled (self-host: the PRM URL would 404)', async () => {
			const response = await callPaidTool({ ...env, ENABLE_OAUTH: undefined } as unknown as Env);
			expect(response.status).toBe(403);
			expect(response.headers.get('www-authenticate')).toBeNull();
			const body = (await response.json()) as { error: { code: number } };
			expect(body.error.code).toBe(-32003);
		});

		it('adds error="invalid_token" to the challenge when a presented bearer is rejected', async () => {
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', Authorization: 'Bearer not-a-valid-token' },
				body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, { ...oauthEnv, BV_API_KEY: TEST_API_KEY } as Env, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(401);
			expect(response.headers.get('www-authenticate')).toBe(
				`Bearer error="invalid_token", error_description="The access token is expired or invalid", resource_metadata="${PRM}", scope="mcp"`,
			);
		});

		it('exposes WWW-Authenticate to browser clients via CORS', async () => {
			const sessionId = await initSession({ targetEnv: oauthEnv });
			const request = new Request('http://example.com/mcp', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', Origin: 'http://example.com', 'Mcp-Session-Id': sessionId },
				body: JSON.stringify({
					jsonrpc: '2.0',
					id: 8,
					method: 'tools/call',
					params: { name: 'discover_subdomains', arguments: { domain: 'example.com' } },
				}),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, oauthEnv, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.headers.get('access-control-expose-headers')).toContain('WWW-Authenticate');
			expect(response.headers.get('access-control-expose-headers')).toContain('Retry-After');
		});
	});
});
