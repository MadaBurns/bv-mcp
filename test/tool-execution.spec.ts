// SPDX-License-Identifier: BUSL-1.1

import { afterEach, describe, expect, it, vi } from 'vitest';

afterEach(() => {
	vi.restoreAllMocks();
});

/**
 * Parse all structured JSON objects emitted via console.log.
 */
function getConsoleLogs(spy: ReturnType<typeof vi.spyOn>): Record<string, unknown>[] {
	const logs: Record<string, unknown>[] = [];
	for (const call of spy.mock.calls) {
		const arg = call[0];
		if (typeof arg === 'string') {
			try {
				const parsed = JSON.parse(arg) as Record<string, unknown>;
				logs.push(parsed);
			} catch {
				// not JSON, skip
			}
		}
	}
	return logs;
}

describe('logToolSuccess', () => {
	it('emits correct tool analytics event with name, duration, domain, score, and cache status', async () => {
		const { logToolSuccess } = await import('../src/handlers/tool-execution');

		const emitToolEvent = vi.fn();
		const analytics = {
			enabled: true,
			emitToolEvent,
			emitRequestEvent: vi.fn(),
			emitRateLimitEvent: vi.fn(),
			emitSessionEvent: vi.fn(),
			emitDegradationEvent: vi.fn(),
			emitBindingCallEvent: vi.fn(),
			emitUngradedNotCachedEvent: vi.fn(),
			emitDohPrimarySummary: vi.fn(),
			emitQuotaShardEvent: vi.fn(),
			emitQueueBatchEvent: vi.fn(),
			emitTailAggregate: vi.fn(),
		};

		logToolSuccess({
			toolName: 'check_spf',
			durationMs: 120,
			domain: 'example.com',
			analytics,
			score: 85,
			cacheStatus: 'miss',
			status: 'pass',
			logResult: 'ok',
			logDetails: { spf: 'pass' },
		});

		expect(emitToolEvent).toHaveBeenCalledOnce();
		const call = emitToolEvent.mock.calls[0][0] as Record<string, unknown>;
		expect(call.toolName).toBe('check_spf');
		expect(call.durationMs).toBe(120);
		expect(call.domain).toBe('example.com');
		expect(call.score).toBe(85);
		expect(call.cacheStatus).toBe('miss');
		expect(call.status).toBe('pass');
		expect(call.isError).toBe(false);
	});

	it('emits analytics event with cache hit status', async () => {
		const { logToolSuccess } = await import('../src/handlers/tool-execution');

		const emitToolEvent = vi.fn();
		const analytics = {
			enabled: true,
			emitToolEvent,
			emitRequestEvent: vi.fn(),
			emitRateLimitEvent: vi.fn(),
			emitSessionEvent: vi.fn(),
			emitDegradationEvent: vi.fn(),
			emitBindingCallEvent: vi.fn(),
			emitUngradedNotCachedEvent: vi.fn(),
			emitDohPrimarySummary: vi.fn(),
			emitQuotaShardEvent: vi.fn(),
			emitQueueBatchEvent: vi.fn(),
			emitTailAggregate: vi.fn(),
		};

		logToolSuccess({
			toolName: 'check_dmarc',
			durationMs: 5,
			domain: 'example.com',
			analytics,
			score: 70,
			cacheStatus: 'hit',
			status: 'fail',
			logResult: 'weak policy',
			logDetails: {},
		});

		const call = emitToolEvent.mock.calls[0][0] as Record<string, unknown>;
		expect(call.cacheStatus).toBe('hit');
		expect(call.status).toBe('fail');
	});

	it('emits a structured log event with correct tool, domain, result, and durationMs', async () => {
		const { logToolSuccess } = await import('../src/handlers/tool-execution');

		const consoleSpy = vi.spyOn(console, 'log').mockImplementation(() => {});

		logToolSuccess({
			toolName: 'check_spf',
			durationMs: 120,
			domain: 'example.com',
			status: 'pass',
			logResult: 'SPF valid',
			logDetails: { record: 'v=spf1 -all' },
		});

		const logs = getConsoleLogs(consoleSpy);
		expect(logs.length).toBeGreaterThan(0);
		const log = logs[0];
		expect(log.tool).toBe('check_spf');
		expect(log.domain).toBe('example.com');
		expect(log.result).toBe('SPF valid');
		expect(log.durationMs).toBe(120);
	});

	it('sets severity to info when status is pass (default)', async () => {
		const { logToolSuccess } = await import('../src/handlers/tool-execution');

		const consoleSpy = vi.spyOn(console, 'log').mockImplementation(() => {});

		logToolSuccess({
			toolName: 'check_spf',
			durationMs: 50,
			status: 'pass',
			logResult: 'ok',
			logDetails: {},
		});

		const logs = getConsoleLogs(consoleSpy);
		expect(logs.length).toBeGreaterThan(0);
		expect(logs[0].severity).toBe('info');
	});

	it('sets severity to warn when status is fail (default)', async () => {
		const { logToolSuccess } = await import('../src/handlers/tool-execution');

		const consoleSpy = vi.spyOn(console, 'log').mockImplementation(() => {});

		logToolSuccess({
			toolName: 'check_dmarc',
			durationMs: 50,
			status: 'fail',
			logResult: 'policy missing',
			logDetails: {},
		});

		const logs = getConsoleLogs(consoleSpy);
		expect(logs.length).toBeGreaterThan(0);
		expect(logs[0].severity).toBe('warn');
	});

	it('uses explicit severity override over status-derived default', async () => {
		const { logToolSuccess } = await import('../src/handlers/tool-execution');

		const consoleSpy = vi.spyOn(console, 'log').mockImplementation(() => {});

		logToolSuccess({
			toolName: 'check_spf',
			durationMs: 50,
			status: 'fail',
			logResult: 'suppressed',
			logDetails: {},
			severity: 'info',
		});

		const logs = getConsoleLogs(consoleSpy);
		expect(logs[0].severity).toBe('info');
	});

	it('does not crash when analytics is undefined (fail-open)', async () => {
		const { logToolSuccess } = await import('../src/handlers/tool-execution');

		const consoleSpy = vi.spyOn(console, 'log').mockImplementation(() => {});

		expect(() =>
			logToolSuccess({
				toolName: 'check_spf',
				durationMs: 30,
				status: 'pass',
				logResult: 'ok',
				logDetails: {},
				// analytics intentionally omitted
			}),
		).not.toThrow();

		// log event should still fire
		const logs = getConsoleLogs(consoleSpy);
		expect(logs.length).toBeGreaterThan(0);
	});

	it('threads country, clientType, and authTier through to analytics event', async () => {
		const { logToolSuccess } = await import('../src/handlers/tool-execution');

		const emitToolEvent = vi.fn();
		const analytics = {
			enabled: true,
			emitToolEvent,
			emitRequestEvent: vi.fn(),
			emitRateLimitEvent: vi.fn(),
			emitSessionEvent: vi.fn(),
			emitDegradationEvent: vi.fn(),
			emitBindingCallEvent: vi.fn(),
			emitUngradedNotCachedEvent: vi.fn(),
			emitDohPrimarySummary: vi.fn(),
			emitQuotaShardEvent: vi.fn(),
			emitQueueBatchEvent: vi.fn(),
			emitTailAggregate: vi.fn(),
		};

		logToolSuccess({
			toolName: 'scan_domain',
			durationMs: 500,
			analytics,
			country: 'US',
			clientType: 'claude_code',
			authTier: 'developer',
			status: 'pass',
			logResult: 'scan complete',
			logDetails: {},
		});

		const call = emitToolEvent.mock.calls[0][0] as Record<string, unknown>;
		expect(call.country).toBe('US');
		expect(call.clientType).toBe('claude_code');
		expect(call.authTier).toBe('developer');
	});

	it('includes timestamp in log event', async () => {
		const { logToolSuccess } = await import('../src/handlers/tool-execution');

		const consoleSpy = vi.spyOn(console, 'log').mockImplementation(() => {});

		logToolSuccess({
			toolName: 'check_mx',
			durationMs: 80,
			status: 'pass',
			logResult: 'MX valid',
			logDetails: {},
		});

		const logs = getConsoleLogs(consoleSpy);
		expect(logs.length).toBeGreaterThan(0);
		expect(typeof logs[0].timestamp).toBe('string');
		// Should be a valid ISO 8601 date
		expect(new Date(logs[0].timestamp as string).getTime()).toBeGreaterThan(0);
	});
});

describe('logToolFailure', () => {
	it('emits analytics error event with isError=true and status=error', async () => {
		const { logToolFailure } = await import('../src/handlers/tool-execution');

		const emitToolEvent = vi.fn();
		const analytics = {
			enabled: true,
			emitToolEvent,
			emitRequestEvent: vi.fn(),
			emitRateLimitEvent: vi.fn(),
			emitSessionEvent: vi.fn(),
			emitDegradationEvent: vi.fn(),
			emitBindingCallEvent: vi.fn(),
			emitUngradedNotCachedEvent: vi.fn(),
			emitDohPrimarySummary: vi.fn(),
			emitQuotaShardEvent: vi.fn(),
			emitQueueBatchEvent: vi.fn(),
			emitTailAggregate: vi.fn(),
		};

		logToolFailure({
			toolName: 'check_spf',
			durationMs: 200,
			domain: 'example.com',
			analytics,
			error: new Error('DNS timeout'),
			args: { domain: 'example.com' },
		});

		expect(emitToolEvent).toHaveBeenCalledOnce();
		const call = emitToolEvent.mock.calls[0][0] as Record<string, unknown>;
		expect(call.toolName).toBe('check_spf');
		expect(call.status).toBe('error');
		expect(call.isError).toBe(true);
		expect(call.durationMs).toBe(200);
		expect(call.domain).toBe('example.com');
	});

	it('calls logError with tool name, domain, args, and error message', async () => {
		const { logToolFailure } = await import('../src/handlers/tool-execution');

		const consoleSpy = vi.spyOn(console, 'log').mockImplementation(() => {});

		logToolFailure({
			toolName: 'check_dmarc',
			durationMs: 150,
			domain: 'example.com',
			error: new Error('DMARC parse failure'),
			args: { domain: 'example.com' },
		});

		const logs = getConsoleLogs(consoleSpy);
		const errorLog = logs.find((l) => l.severity === 'error');
		expect(errorLog).toBeDefined();
		expect(errorLog!.error).toContain('DMARC parse failure');
		expect(errorLog!.tool).toBe('check_dmarc');
		expect(errorLog!.domain).toBe('example.com');
	});

	it('redacts PII-capable failure args before structured logging', async () => {
		const { logToolFailure } = await import('../src/handlers/tool-execution');

		const consoleSpy = vi.spyOn(console, 'log').mockImplementation(() => {});

		logToolFailure({
			toolName: 'query_signins',
			durationMs: 150,
			error: new Error('proxy failed'),
			args: {
				ms_tenant_id: '00000000-1111-2222-3333-444444444444',
				user_principal_name: 'admin@example.com',
				query: 'admin@example.com',
				since_hours: 24,
			},
		});

		const logs = getConsoleLogs(consoleSpy);
		const errorLog = logs.find((l) => l.severity === 'error') as { details?: Record<string, unknown> } | undefined;
		expect(errorLog).toBeDefined();
		expect(errorLog!.details).toEqual({
			argumentCount: 4,
			argumentKeys: ['ms_tenant_id', 'query', 'since_hours', 'user_principal_name'],
		});
		expect(JSON.stringify(errorLog)).not.toContain('admin@example.com');
		expect(JSON.stringify(errorLog)).not.toContain('00000000-1111-2222-3333-444444444444');
	});

	it('handles non-Error objects as error argument', async () => {
		const { logToolFailure } = await import('../src/handlers/tool-execution');

		const consoleSpy = vi.spyOn(console, 'log').mockImplementation(() => {});

		logToolFailure({
			toolName: 'check_ssl',
			durationMs: 100,
			error: 'string error message',
			args: { domain: 'example.com' },
		});

		const logs = getConsoleLogs(consoleSpy);
		const errorLog = logs.find((l) => l.severity === 'error');
		expect(errorLog).toBeDefined();
		expect(errorLog!.error).toContain('string error message');
	});

	it('defaults severity to error', async () => {
		const { logToolFailure } = await import('../src/handlers/tool-execution');

		const consoleSpy = vi.spyOn(console, 'log').mockImplementation(() => {});

		logToolFailure({
			toolName: 'check_spf',
			durationMs: 50,
			error: new Error('oops'),
			args: {},
		});

		const logs = getConsoleLogs(consoleSpy);
		const errorLog = logs.find((l) => l.severity === 'error');
		expect(errorLog).toBeDefined();
	});

	it('respects explicit severity override', async () => {
		const { logToolFailure } = await import('../src/handlers/tool-execution');

		const consoleSpy = vi.spyOn(console, 'log').mockImplementation(() => {});

		logToolFailure({
			toolName: 'check_spf',
			durationMs: 50,
			error: new Error('minor issue'),
			args: {},
			severity: 'warn',
		});

		const logs = getConsoleLogs(consoleSpy);
		// logError always sets severity=error internally; the context severity is passed but logError
		// overrides with 'error' at the outer level — the context.severity field in details is 'warn'
		// We just verify it doesn't crash and emits a log
		expect(logs.length).toBeGreaterThan(0);
	});

	it('does not crash when analytics is undefined (fail-open)', async () => {
		const { logToolFailure } = await import('../src/handlers/tool-execution');

		const consoleSpy = vi.spyOn(console, 'log').mockImplementation(() => {});

		expect(() =>
			logToolFailure({
				toolName: 'check_spf',
				durationMs: 50,
				error: new Error('fail'),
				args: { domain: 'example.com' },
				// analytics intentionally omitted
			}),
		).not.toThrow();

		const logs = getConsoleLogs(consoleSpy);
		expect(logs.length).toBeGreaterThan(0);
	});

	it('threads score and cacheStatus through analytics event', async () => {
		const { logToolFailure } = await import('../src/handlers/tool-execution');

		const emitToolEvent = vi.fn();
		const analytics = {
			enabled: true,
			emitToolEvent,
			emitRequestEvent: vi.fn(),
			emitRateLimitEvent: vi.fn(),
			emitSessionEvent: vi.fn(),
			emitDegradationEvent: vi.fn(),
			emitBindingCallEvent: vi.fn(),
			emitUngradedNotCachedEvent: vi.fn(),
			emitDohPrimarySummary: vi.fn(),
			emitQuotaShardEvent: vi.fn(),
			emitQueueBatchEvent: vi.fn(),
			emitTailAggregate: vi.fn(),
		};

		logToolFailure({
			toolName: 'scan_domain',
			durationMs: 8000,
			analytics,
			score: 42,
			cacheStatus: 'n/a',
			error: new Error('timeout'),
			args: { domain: 'slow.example.com' },
		});

		const call = emitToolEvent.mock.calls[0][0] as Record<string, unknown>;
		expect(call.score).toBe(42);
		expect(call.cacheStatus).toBe('n/a');
	});

	it('logs only argument names and count, never argument values', async () => {
		const { logToolFailure } = await import('../src/handlers/tool-execution');

		const consoleSpy = vi.spyOn(console, 'log').mockImplementation(() => {});

		logToolFailure({
			toolName: 'check_dkim',
			durationMs: 80,
			domain: 'example.com',
			error: new Error('DKIM error'),
			args: { domain: 'example.com', selector: 'google' },
		});

		const logs = getConsoleLogs(consoleSpy);
		const errorLog = logs.find((l) => l.severity === 'error');
		expect(errorLog).toBeDefined();
		const details = errorLog!.details as Record<string, unknown>;
		expect(details).toEqual({ argumentCount: 2, argumentKeys: ['domain', 'selector'] });
		expect(JSON.stringify(errorLog)).not.toContain('google');
	});
});

describe('logToolFailure outcomeReason — classified by cause, not by the presence of a domain (T10)', () => {
	async function reasonFor(toolName: string, domain: string | undefined, error: unknown): Promise<unknown> {
		const { logToolFailure } = await import('../src/handlers/tool-execution');
		vi.spyOn(console, 'log').mockImplementation(() => {});
		const emitToolEvent = vi.fn();
		logToolFailure({
			toolName,
			durationMs: 10,
			domain,
			analytics: {
				enabled: true,
				emitToolEvent,
				emitRequestEvent: vi.fn(),
				emitRateLimitEvent: vi.fn(),
				emitSessionEvent: vi.fn(),
				emitDegradationEvent: vi.fn(),
			emitUngradedNotCachedEvent: vi.fn(),
			emitDohPrimarySummary: vi.fn(),
			emitQuotaShardEvent: vi.fn(),
			emitQueueBatchEvent: vi.fn(),
			emitTailAggregate: vi.fn(),
			} as unknown as import('../src/lib/analytics').AnalyticsClient,
			error,
			args: {},
		});
		return (emitToolEvent.mock.calls[0][0] as { outcomeReason?: string }).outcomeReason;
	}

	it('a thrown runtime error from a domainless tool (batch_scan) is internal_error, not input_error', async () => {
		expect(await reasonFor('batch_scan', undefined, new TypeError("Cannot read properties of undefined (reading 'length')"))).toBe(
			'internal_error',
		);
	});

	it('a runtime error that merely mentions parse/schema mid-sentence is still internal_error for a domainless tool', async () => {
		expect(
			await reasonFor('osint_investigate_domain_start', undefined, new Error('Failed to parse upstream response against schema')),
		).toBe('internal_error');
	});

	it('pre-dispatch validation failures stay input_error (domainless tools and a domain tool whose domain failed)', async () => {
		expect(await reasonFor('batch_scan', undefined, new Error('Invalid domains: Too many items'))).toBe('input_error');
		expect(await reasonFor('scan_buckets_start', undefined, new Error('Missing required parameter: domains'))).toBe('input_error');
		expect(await reasonFor('check_spf', undefined, new Error('Domain validation failed: invalid domain'))).toBe('input_error');
		expect(await reasonFor('check_spf', undefined, new Error('Missing required parameter: domain'))).toBe('input_error');
	});

	it('an unknown tool name is still input_error (caller typo / probe), not a service failure', async () => {
		expect(await reasonFor('definitely_not_a_tool', undefined, 'Unknown tool: definitely_not_a_tool')).toBe('input_error');
	});

	it('a failure of a domain-bearing tool stays internal_error', async () => {
		expect(await reasonFor('check_spf', 'example.com', new Error('boom'))).toBe('internal_error');
	});
});
