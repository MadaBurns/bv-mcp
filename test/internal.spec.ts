import { env, createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { describe, it, expect, afterEach, vi, beforeEach } from 'vitest';
import worker from '../src';
import { resetAllRateLimits } from '../src/lib/rate-limiter';
import { resetSessions } from '../src/lib/session';
import { IN_MEMORY_CACHE } from '../src/lib/cache';

// These tests cover dispatch behaviour and the network guard, not bearer auth.
// Set REQUIRE_INTERNAL_AUTH=false to opt out of the bearer requirement and
// preserve the original test intent (FIND-12 secure-by-default is validated
// separately in test/internal-auth-default.audit.test.ts).
const testEnv = { ...env, REQUIRE_INTERNAL_AUTH: 'false' } as typeof env & { REQUIRE_INTERNAL_AUTH: string };

afterEach(() => {
	resetAllRateLimits();
	resetSessions();
});

describe('Internal service binding routes', () => {
	describe('guard middleware', () => {
		it('returns 404 when cf-connecting-ip header is present (public internet)', async () => {
			const request = new Request<unknown, IncomingRequestCfProperties>('http://example.com/internal/tools/call', {
				method: 'POST',
				headers: {
					'Content-Type': 'application/json',
					'cf-connecting-ip': '192.0.2.1',
				},
				body: JSON.stringify({ name: 'check_spf', arguments: { domain: 'example.com' } }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, testEnv, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(404);
		});

		it('ignores forwarded public IP headers and allows service-binding-shaped requests', async () => {
			const { mockTxtRecords } = await import('./helpers/dns-mock');
			mockTxtRecords(['v=spf1 -all']);

			const request = new Request<unknown, IncomingRequestCfProperties>('http://example.com/internal/tools/call', {
				method: 'POST',
				headers: {
					'Content-Type': 'application/json',
					'x-forwarded-for': '198.51.100.20',
				},
				body: JSON.stringify({ name: 'check_spf', arguments: { domain: 'example.com' } }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, testEnv, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(200);
		});

		it('allows requests without cf-connecting-ip header (service binding)', async () => {
			const { mockTxtRecords } = await import('./helpers/dns-mock');
			mockTxtRecords(['v=spf1 -all']);

			const request = new Request<unknown, IncomingRequestCfProperties>('http://example.com/internal/tools/call', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ name: 'check_spf', arguments: { domain: 'example.com' } }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, testEnv, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(200);
		});
	});

	describe('recon backend wiring', () => {
		// Regression (2026-06-23): the internal door built tool options without
		// reconBinding/reconAuthToken, so scan_buckets_* / osint_* always degraded to
		// the "unprovisioned" stub even with BV_RECON bound — silently stalling the
		// bv2-ops recon-sweep queue. This asserts the door reaches the recon worker.
		it('passes BV_RECON through the internal door so scan_buckets_start reaches bv2-recon', async () => {
			const reconFetch = vi.fn(
				async (_input: RequestInfo | URL) =>
					new Response(JSON.stringify({ scanId: 'test-scan-123', status: 'started' }), {
						status: 200,
						headers: { 'Content-Type': 'application/json' },
					}),
			);
			const reconEnv = {
				...testEnv,
				BV_RECON: { fetch: reconFetch },
				BV_RECON_KEY: 'test-recon-key',
			} as typeof testEnv;
			const request = new Request<unknown, IncomingRequestCfProperties>('http://example.com/internal/tools/call', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ name: 'scan_buckets_start', arguments: { target: 'example.com' } }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, reconEnv, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(200);
			expect(reconFetch).toHaveBeenCalled();
			expect(String(reconFetch.mock.calls[0]?.[0])).toContain('/buckets/api/scan/trigger');
		});

		// Regression: the door's tool-name limit was 30 characters, shorter than these two
		// registered start tools, so every such call was answered 400 before dispatch.
		it.each(['osint_investigate_infrastructure_start', 'osint_investigate_supply_chain_start'])(
			'lets %s through the internal door to bv2-recon',
			async (name) => {
				const reconFetch = vi.fn(
					async (_input: RequestInfo | URL) =>
						new Response(JSON.stringify({ investigationId: 'test-investigation-123', status: 'started' }), {
							status: 200,
							headers: { 'Content-Type': 'application/json' },
						}),
				);
				const reconEnv = {
					...testEnv,
					BV_RECON: { fetch: reconFetch },
					BV_RECON_KEY: 'test-recon-key',
				} as typeof testEnv;
				const request = new Request<unknown, IncomingRequestCfProperties>('http://example.com/internal/tools/call', {
					method: 'POST',
					headers: { 'Content-Type': 'application/json' },
					body: JSON.stringify({ name, arguments: { query: 'example.com' } }),
				});
				const ctx = createExecutionContext();
				const response = await worker.fetch(request, reconEnv, ctx);
				await waitOnExecutionContext(ctx);
				expect(response.status).toBe(200);
				expect(reconFetch).toHaveBeenCalled();
			},
		);
	});

	describe('brand-audit subsystem wiring', () => {
		// Regression: the internal door built tool options without brandAuditDb/
		// brandAuditQueue (only the public /mcp path wired them), so the async
		// discover_brand_domains_start / brand_audit_batch_start tools short-circuited
		// to `unprovisioned` with no auditId over the door — the bv2-ops brand-discovery
		// sweep polled forever and stored nothing. This asserts the door reaches the
		// D1 store + queue so the async producer actually enqueues.
		it('passes BRAND_AUDIT_DB/QUEUE through the internal door so discover_brand_domains_start enqueues', async () => {
			const queueSend = vi.fn(async () => {});
			const dbRun = vi.fn(async () => ({ success: true }));
			// Minimal chainable D1 stub: prepare().bind().run()
			const brandAuditDb = {
				prepare: () => ({ bind: () => ({ run: dbRun }) }),
			};
			const brandEnv = {
				...testEnv,
				BRAND_AUDIT_DB: brandAuditDb,
				BRAND_AUDIT_QUEUE: { send: queueSend },
			} as unknown as typeof testEnv;
			const request = new Request<unknown, IncomingRequestCfProperties>('http://example.com/internal/tools/call', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ name: 'discover_brand_domains_start', arguments: { domain: 'example.com' } }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, brandEnv, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(200);
			// Both bindings threaded → the async producer wrote the audit row and
			// enqueued the discovery job (never reaches enqueue if the door left
			// brandAuditDb/brandAuditQueue undefined → unprovisioned short-circuit).
			expect(dbRun).toHaveBeenCalled();
			expect(queueSend).toHaveBeenCalled();
		});
	});

	describe('POST /internal/tools/call', () => {
		it('dispatches check_spf and returns raw result', async () => {
			const { mockTxtRecords } = await import('./helpers/dns-mock');
			mockTxtRecords(['v=spf1 -all']);

			const request = new Request<unknown, IncomingRequestCfProperties>('http://example.com/internal/tools/call', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ name: 'check_spf', arguments: { domain: 'example.com' } }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, testEnv, ctx);
			await waitOnExecutionContext(ctx);

			expect(response.status).toBe(200);
			const result = (await response.json()) as { content: { type: string; text: string }[]; isError?: boolean };
			expect(result.content).toHaveLength(2);
			expect(result.content[0].text).toContain('SPF');
			expect(result.isError).toBeUndefined();
		});

		it('returns 400 when name is missing', async () => {
			const request = new Request<unknown, IncomingRequestCfProperties>('http://example.com/internal/tools/call', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ arguments: { domain: 'example.com' } }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, testEnv, ctx);
			await waitOnExecutionContext(ctx);

			expect(response.status).toBe(400);
			const result = (await response.json()) as { isError: boolean };
			expect(result.isError).toBe(true);
		});

		it('returns error result for unknown tool', async () => {
			const request = new Request<unknown, IncomingRequestCfProperties>('http://example.com/internal/tools/call', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ name: 'check_nonexistent', arguments: { domain: 'example.com' } }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, testEnv, ctx);
			await waitOnExecutionContext(ctx);

			expect(response.status).toBe(200);
			const result = (await response.json()) as { isError: boolean; content: { text: string }[] };
			expect(result.isError).toBe(true);
			expect(result.content[0].text).toContain('Unknown tool');
		});

		it('returns domain validation error for invalid domain', async () => {
			const request = new Request<unknown, IncomingRequestCfProperties>('http://example.com/internal/tools/call', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ name: 'check_spf', arguments: { domain: 'not a domain!' } }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, testEnv, ctx);
			await waitOnExecutionContext(ctx);

			expect(response.status).toBe(200);
			const result = (await response.json()) as { isError: boolean };
			expect(result.isError).toBe(true);
		});

		it('skips rate limiting for service binding requests', async () => {
			const { mockTxtRecords } = await import('./helpers/dns-mock');
			mockTxtRecords(['v=spf1 -all']);

			// Make 60 requests rapidly — should never get 429
			// Service binding calls bypass all rate limiting since they
			// hit /internal/* instead of /mcp and have no cf-connecting-ip
			for (let i = 0; i < 60; i++) {
				const request = new Request<unknown, IncomingRequestCfProperties>('http://example.com/internal/tools/call', {
					method: 'POST',
					headers: { 'Content-Type': 'application/json' },
					body: JSON.stringify({ name: 'check_spf', arguments: { domain: 'example.com' } }),
				});
				const ctx = createExecutionContext();
				const response = await worker.fetch(request, testEnv, ctx);
				await waitOnExecutionContext(ctx);
				expect(response.status).not.toBe(429);
			}
		});

		it('returns raw CheckResult when format=structured', async () => {
			const { mockTxtRecords } = await import('./helpers/dns-mock');
			mockTxtRecords(['v=spf1 -all']);

			const request = new Request<unknown, IncomingRequestCfProperties>(
				'http://example.com/internal/tools/call?format=structured',
				{
					method: 'POST',
					headers: { 'Content-Type': 'application/json' },
					body: JSON.stringify({ name: 'check_spf', arguments: { domain: 'example.com' } }),
				},
			);
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, testEnv, ctx);
			await waitOnExecutionContext(ctx);

			expect(response.status).toBe(200);
			const body = (await response.json()) as { result: { category: string; passed: boolean; score: number; findings: unknown[] }; isError: boolean };
			expect(body.isError).toBe(false);
			expect(body.result).toBeDefined();
			expect(body.result.category).toBe('spf');
			expect(typeof body.result.score).toBe('number');
			expect(typeof body.result.passed).toBe('boolean');
			expect(Array.isArray(body.result.findings)).toBe(true);
		});

		it('returns MCP-framed response when format param is absent', async () => {
			const { mockTxtRecords } = await import('./helpers/dns-mock');
			mockTxtRecords(['v=spf1 -all']);

			const request = new Request<unknown, IncomingRequestCfProperties>(
				'http://example.com/internal/tools/call',
				{
					method: 'POST',
					headers: { 'Content-Type': 'application/json' },
					body: JSON.stringify({ name: 'check_spf', arguments: { domain: 'example.com' } }),
				},
			);
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, testEnv, ctx);
			await waitOnExecutionContext(ctx);

			expect(response.status).toBe(200);
			const body = (await response.json()) as { content: { type: string; text: string }[]; result?: unknown };
			expect(body.content).toBeDefined();
			expect(body.content[0].type).toBe('text');
			expect(body.result).toBeUndefined();
		});

		it('surfaces structuredContent as top-level result for custom-shape tools with format=structured (additive)', async () => {
			const { httpResponse, createDohResponse } = await import('./helpers/dns-mock');

			globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
				const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
				if (url.startsWith('https://example.com') || url.startsWith('http://example.com')) {
					return Promise.resolve(httpResponse('', 200));
				}
				return Promise.resolve(createDohResponse([{ name: 'example.com', type: 1 }], []));
			});

			const request = new Request<unknown, IncomingRequestCfProperties>(
				'http://example.com/internal/tools/call?format=structured',
				{
					method: 'POST',
					headers: { 'Content-Type': 'application/json' },
					body: JSON.stringify({ name: 'scan_domain', arguments: { domain: 'example.com' } }),
				},
			);
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, testEnv, ctx);
			await waitOnExecutionContext(ctx);

			expect(response.status).toBe(200);
			const body = (await response.json()) as { content?: unknown; structuredContent?: unknown; result?: Record<string, unknown> };
			// scan_domain (and prioritize_portfolio_leads / map_registrar_products) set structuredContent
			// but produce no CheckResult. It is surfaced under the top-level `result` field
			// the internal door contract uses — so bv-web's door (which reads payload.result)
			// gets the report instead of undefined.
			expect(body.result).toBeDefined();
			expect(body.result).toEqual(body.structuredContent);
			// ADDITIVE: the MCP-framed content is still present (no existing caller breaks).
			expect(body.content).toBeDefined();
		});

		it('scan_domain over the internal door keeps the full structured payload (compact trimming is not applied)', async () => {
			const { httpResponse, createDohResponse } = await import('./helpers/dns-mock');
			globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
				const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
				if (url.startsWith('https://example.com') || url.startsWith('http://example.com')) {
					return Promise.resolve(httpResponse('', 200));
				}
				return Promise.resolve(createDohResponse([{ name: 'example.com', type: 1 }], []));
			});

			const request = new Request<unknown, IncomingRequestCfProperties>('http://example.com/internal/tools/call?format=structured', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ name: 'scan_domain', arguments: { domain: 'example.com' } }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, testEnv, ctx);
			await waitOnExecutionContext(ctx);

			const body = (await response.json()) as { structuredContent?: { findings?: Array<{ detail?: unknown }> } };
			expect(body.structuredContent).not.toHaveProperty('compactDetailOmitted');
			expect(body.structuredContent?.findings?.every((f) => typeof f.detail === 'string')).toBe(true);
		});
	});

	describe('agent-chat caller allowlist (/internal/tools/call)', () => {
		it('rejects a non-allowlisted tool when X-BV-Caller is agent-chat', async () => {
			const request = new Request<unknown, IncomingRequestCfProperties>('http://example.com/internal/tools/call', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', 'X-BV-Caller': 'agent-chat' },
				body: JSON.stringify({ name: 'query_signins', arguments: { tenantId: 't1' } }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, testEnv, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(403);
			const json = (await response.json()) as { error?: string };
			expect(json.error).toBe('agent_tool_not_allowed');
		});

		it('allows an allowlisted tool for the agent-chat caller', async () => {
			const { mockTxtRecords } = await import('./helpers/dns-mock');
			mockTxtRecords(['v=spf1 -all']);
			const request = new Request<unknown, IncomingRequestCfProperties>('http://example.com/internal/tools/call', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', 'X-BV-Caller': 'agent-chat' },
				body: JSON.stringify({ name: 'check_spf', arguments: { domain: 'example.com' } }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, testEnv, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(200);
		});

		it('allows the scan alias for the agent-chat caller (normalized before the check)', async () => {
			const { mockTxtRecords } = await import('./helpers/dns-mock');
			mockTxtRecords(['v=spf1 -all']);
			const request = new Request<unknown, IncomingRequestCfProperties>('http://example.com/internal/tools/call', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', 'X-BV-Caller': 'agent-chat' },
				body: JSON.stringify({ name: 'scan', arguments: { domain: 'example.com' } }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, testEnv, ctx);
			await waitOnExecutionContext(ctx);
			// scan_domain fans out across ~19 checks, only one of which is SPF-mocked here;
			// the gate passing (not a 403) is what this case proves, so assert that the
			// normalized alias was NOT rejected rather than a full 200.
			expect(response.status).not.toBe(403);
		});

		it('does not gate non-agent internal callers', async () => {
			const { mockTxtRecords } = await import('./helpers/dns-mock');
			mockTxtRecords(['v=spf1 -all']);
			const request = new Request<unknown, IncomingRequestCfProperties>('http://example.com/internal/tools/call', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' }, // no X-BV-Caller
				body: JSON.stringify({ name: 'check_spf', arguments: { domain: 'example.com' } }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, testEnv, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(200);
		});

		it('rejects a deprecated alias that resolves to a non-allowlisted tool', async () => {
			const request = new Request<unknown, IncomingRequestCfProperties>('http://example.com/internal/tools/call', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', 'X-BV-Caller': 'agent-chat' },
				body: JSON.stringify({ name: 'generate_fix_plan', arguments: {} }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, testEnv, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(403);
		});
	});

	describe('agent-chat caller allowlist (/internal/tools/batch)', () => {
		it('rejects a non-allowlisted batch tool for the agent-chat caller', async () => {
			const request = new Request('http://example.com/internal/tools/batch', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', 'X-BV-Caller': 'agent-chat' },
				body: JSON.stringify({ tool: 'discover_subdomains', domains: ['example.com'] }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, testEnv, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(403);
			const json = (await response.json()) as { error?: string };
			expect(json.error).toBe('agent_tool_not_allowed');
		});

		it('allows an allowlisted batch tool for the agent-chat caller', async () => {
			const { mockTxtRecords } = await import('./helpers/dns-mock');
			mockTxtRecords(['v=spf1 -all']);
			const request = new Request<unknown, IncomingRequestCfProperties>('http://example.com/internal/tools/batch', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json', 'X-BV-Caller': 'agent-chat' },
				body: JSON.stringify({ tool: 'check_spf', domains: ['example.com'] }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, testEnv, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).toBe(200);
		});

		it('does not gate non-agent batch callers', async () => {
			const request = new Request<unknown, IncomingRequestCfProperties>('http://example.com/internal/tools/batch', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ tool: 'discover_subdomains', domains: ['example.com'] }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, testEnv, ctx);
			await waitOnExecutionContext(ctx);
			expect(response.status).not.toBe(403);
		});
	});

	describe('POST /internal/tools/batch', () => {
		beforeEach(() => {
			IN_MEMORY_CACHE.clear();
		});

		it('returns 400 when domains is missing', async () => {
			const request = new Request<unknown, IncomingRequestCfProperties>('http://example.com/internal/tools/batch', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({}),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, testEnv, ctx);
			await waitOnExecutionContext(ctx);

			expect(response.status).toBe(400);
			const body = (await response.json()) as { error: string };
			expect(body.error).toContain('domains');
		});

		it('returns 400 when domains is empty array', async () => {
			const request = new Request<unknown, IncomingRequestCfProperties>('http://example.com/internal/tools/batch', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ domains: [] }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, testEnv, ctx);
			await waitOnExecutionContext(ctx);

			expect(response.status).toBe(400);
		});

		it('returns 400 when batch exceeds 500 domains', async () => {
			const domains = Array.from({ length: 501 }, (_, i) => `domain${i}.com`);
			const request = new Request<unknown, IncomingRequestCfProperties>('http://example.com/internal/tools/batch', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ domains }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, testEnv, ctx);
			await waitOnExecutionContext(ctx);

			expect(response.status).toBe(400);
			const body = (await response.json()) as { error: string };
			expect(body.error).toContain('500');
		});

		it('rejects mutating tools before any batch fan-out occurs', async () => {
			const queueSend = vi.fn(async () => {});
			const request = new Request<unknown, IncomingRequestCfProperties>('http://example.com/internal/tools/batch', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ domains: ['example.com', 'example.org'], tool: 'discover_brand_domains_start' }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, { ...testEnv, BRAND_AUDIT_QUEUE: { send: queueSend } }, ctx);
			await waitOnExecutionContext(ctx);

			expect(response.status).toBe(403);
			expect(await response.json()).toEqual({ error: 'batch_tool_not_allowed' });
			expect(queueSend).not.toHaveBeenCalled();
		});

		it('scans multiple domains and returns results with summary', async () => {
			const { mockTxtRecords } = await import('./helpers/dns-mock');
			mockTxtRecords(['v=spf1 -all']);

			const request = new Request<unknown, IncomingRequestCfProperties>('http://example.com/internal/tools/batch', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({
					domains: ['example.com', 'example.org'],
					tool: 'check_spf',
				}),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, testEnv, ctx);
			await waitOnExecutionContext(ctx);

			expect(response.status).toBe(200);
			const body = (await response.json()) as {
				results: { domain: string; result: unknown; isError: boolean }[];
				summary: { total: number; succeeded: number; failed: number };
			};
			expect(body.results).toHaveLength(2);
			expect(body.summary.total).toBe(2);
			expect(body.summary.succeeded).toBe(2);
			expect(body.summary.failed).toBe(0);
			expect(body.results[0].domain).toBe('example.com');
			expect(body.results[1].domain).toBe('example.org');
		});

		it('defaults tool to scan_domain when omitted', async () => {
			const { httpResponse, createDohResponse } = await import('./helpers/dns-mock');

			globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
				const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
				if (url.startsWith('https://example.com') || url.startsWith('http://example.com')) {
					return Promise.resolve(httpResponse('', 200));
				}
				return Promise.resolve(createDohResponse([{ name: 'example.com', type: 1 }], []));
			});

			const request = new Request<unknown, IncomingRequestCfProperties>('http://example.com/internal/tools/batch', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ domains: ['example.com'] }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, testEnv, ctx);
			await waitOnExecutionContext(ctx);

			expect(response.status).toBe(200);
			const body = (await response.json()) as {
				results: { domain: string; result: { content: { text: string }[] }; isError: boolean }[];
				summary: { total: number; succeeded: number; failed: number };
			};
			expect(body.summary.total).toBe(1);
			// scan_domain returns 2 content blocks (text + structured)
			expect(body.results[0].result.content.length).toBeGreaterThanOrEqual(1);
		});

		it('reports invalid domains as errors in results', async () => {
			const { mockTxtRecords } = await import('./helpers/dns-mock');
			mockTxtRecords(['v=spf1 -all']);

			const request = new Request<unknown, IncomingRequestCfProperties>('http://example.com/internal/tools/batch', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({
					domains: ['example.com', 'not a domain!', '127.0.0.1'],
					tool: 'check_spf',
				}),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, testEnv, ctx);
			await waitOnExecutionContext(ctx);

			expect(response.status).toBe(200);
			const body = (await response.json()) as {
				results: { domain: string; result: unknown; isError: boolean }[];
				summary: { total: number; succeeded: number; failed: number };
			};
			expect(body.summary.total).toBe(3);
			expect(body.summary.failed).toBeGreaterThanOrEqual(2); // invalid domain + IP
			// Valid domain should succeed
			const validResult = body.results.find((r) => r.domain === 'example.com');
			expect(validResult?.isError).toBe(false);
		});

		it('supports format=structured on batch endpoint', async () => {
			const { mockTxtRecords } = await import('./helpers/dns-mock');
			mockTxtRecords(['v=spf1 -all']);

			const request = new Request<unknown, IncomingRequestCfProperties>(
				'http://example.com/internal/tools/batch?format=structured',
				{
					method: 'POST',
					headers: { 'Content-Type': 'application/json' },
					body: JSON.stringify({
						domains: ['example.com'],
						tool: 'check_spf',
					}),
				},
			);
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, testEnv, ctx);
			await waitOnExecutionContext(ctx);

			expect(response.status).toBe(200);
			const body = (await response.json()) as {
				results: { domain: string; result: { category: string; score: number }; isError: boolean }[];
			};
			expect(body.results[0].isError).toBe(false);
			expect(body.results[0].result.category).toBe('spf');
			expect(typeof body.results[0].result.score).toBe('number');
		});

		it('returns the payload (not the MCP frame) for custom-shape tools with format=structured', async () => {
			// Regression: `result` fell through to the MCP-framed tool result for tools
			// that produce no CheckResult, so a batched custom-shape tool returned
			// `{ content, structuredContent }` while a batched check tool returned a
			// bare payload — one `payload.result` read could not serve both.
			const { httpResponse, createDohResponse } = await import('./helpers/dns-mock');
			globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
				const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
				if (url.startsWith('https://example.com') || url.startsWith('http://example.com')) {
					return Promise.resolve(httpResponse('', 200));
				}
				// NS and A must resolve: the package's derived non-resolving floor
				// reads all-empty DNS as an unresolvable domain and abstains, which
				// would null the numeric score this test asserts on.
				if (/[?&]type=NS(&|$)/.test(url)) {
					return Promise.resolve(
						createDohResponse(
							[{ name: 'example.com', type: 2 }],
							[{ name: 'example.com', type: 2, TTL: 300, data: 'ns1.example-dns.com.' }],
						),
					);
				}
				if (/[?&]type=A(&|$)/.test(url)) {
					return Promise.resolve(
						createDohResponse([{ name: 'example.com', type: 1 }], [{ name: 'example.com', type: 1, TTL: 300, data: '192.0.2.10' }]),
					);
				}
				return Promise.resolve(createDohResponse([{ name: 'example.com', type: 1 }], []));
			});

			const request = new Request<unknown, IncomingRequestCfProperties>(
				'http://example.com/internal/tools/batch?format=structured',
				{
					method: 'POST',
					headers: { 'Content-Type': 'application/json' },
					body: JSON.stringify({ domains: ['example.com'], tool: 'scan_domain' }),
				},
			);
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, testEnv, ctx);
			await waitOnExecutionContext(ctx);

			expect(response.status).toBe(200);
			const body = (await response.json()) as {
				results: { domain: string; result: Record<string, unknown>; isError: boolean }[];
			};
			const entry = body.results[0];
			expect(entry.isError).toBe(false);
			// The payload itself — the same StructuredScanResult the single-call door
			// surfaces under `result`.
			expect(entry.result.domain).toBe('example.com');
			expect(typeof entry.result.score).toBe('number');
			expect(typeof entry.result.grade).toBe('string');
			// NOT the MCP frame.
			expect(entry.result.content).toBeUndefined();
			expect(entry.result.structuredContent).toBeUndefined();
		});

		it('batch and single-call doors agree on the structured payload shape for the same tool', async () => {
			// The two doors are one contract: `payload.result` must mean the same
			// thing whether bv-web calls /tools/call or /tools/batch.
			const { httpResponse, createDohResponse } = await import('./helpers/dns-mock');
			const mockDns = () => {
				globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
					const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
					if (url.startsWith('https://example.com') || url.startsWith('http://example.com')) {
						return Promise.resolve(httpResponse('', 200));
					}
					return Promise.resolve(createDohResponse([{ name: 'example.com', type: 1 }], []));
				});
			};

			mockDns();
			const singleCtx = createExecutionContext();
			const singleRes = await worker.fetch(
				new Request<unknown, IncomingRequestCfProperties>('http://example.com/internal/tools/call?format=structured', {
					method: 'POST',
					headers: { 'Content-Type': 'application/json' },
					body: JSON.stringify({ name: 'scan_domain', arguments: { domain: 'example.com' } }),
				}),
				testEnv,
				singleCtx,
			);
			await waitOnExecutionContext(singleCtx);
			const singleBody = (await singleRes.json()) as { result: Record<string, unknown> };

			mockDns();
			const batchCtx = createExecutionContext();
			const batchRes = await worker.fetch(
				new Request<unknown, IncomingRequestCfProperties>('http://example.com/internal/tools/batch?format=structured', {
					method: 'POST',
					headers: { 'Content-Type': 'application/json' },
					body: JSON.stringify({ domains: ['example.com'], tool: 'scan_domain' }),
				}),
				testEnv,
				batchCtx,
			);
			await waitOnExecutionContext(batchCtx);
			const batchBody = (await batchRes.json()) as { results: { result: Record<string, unknown> }[] };

			// Same key set — values differ only by per-run fields (timestamp, cached).
			expect(Object.keys(batchBody.results[0].result).sort()).toEqual(Object.keys(singleBody.result).sort());
		});

		it('returns 413 when body exceeds 256 KB', async () => {
			// Generate a body larger than 262,144 bytes (each domain ~540 chars × 500 = ~270KB)
			const largeDomains = Array.from({ length: 500 }, (_, i) => `${'a'.repeat(510)}${i}.example.com`);
			const largeBody = JSON.stringify({ domains: largeDomains, tool: 'check_spf' });
			expect(largeBody.length).toBeGreaterThan(262_144);

			const request = new Request<unknown, IncomingRequestCfProperties>('http://example.com/internal/tools/batch', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: largeBody,
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, testEnv, ctx);
			await waitOnExecutionContext(ctx);

			expect(response.status).toBe(413);
			const body = (await response.json()) as { error: string };
			expect(body.error).toContain('262144');
		});

		it('is blocked by guard middleware for public requests', async () => {
			const request = new Request<unknown, IncomingRequestCfProperties>('http://example.com/internal/tools/batch', {
				method: 'POST',
				headers: {
					'Content-Type': 'application/json',
					'cf-connecting-ip': '192.0.2.1',
				},
				body: JSON.stringify({ domains: ['example.com'] }),
			});
			const ctx = createExecutionContext();
			const response = await worker.fetch(request, testEnv, ctx);
			await waitOnExecutionContext(ctx);

			expect(response.status).toBe(404);
		});
	});
});
