// SPDX-License-Identifier: BUSL-1.1

import { describe, it, expect, vi } from 'vitest';
import { createAnalyticsClient } from '../src/lib/analytics';
import type { AnalyticsContext } from '../src/lib/analytics';

function mockDataset() {
	return { writeDataPoint: vi.fn() };
}

const ctx: AnalyticsContext = {
	country: 'NZ',
	clientType: 'claude_code',
	authTier: 'agent',
	sessionHash: 's_abcd1234',
};

describe('createAnalyticsClient', () => {
	it('returns disabled client when no dataset provided', () => {
		const client = createAnalyticsClient();
		expect(client.enabled).toBe(false);
	});

	it('emitRequestEvent includes enriched blobs', () => {
		const ds = mockDataset();
		const client = createAnalyticsClient(ds);
		client.emitRequestEvent({
			method: 'tools/call',
			status: 'ok',
			durationMs: 100,
			isAuthenticated: true,
			hasJsonRpcError: false,
			transport: 'json',
			...ctx,
		});
		expect(ds.writeDataPoint).toHaveBeenCalledOnce();
		const point = ds.writeDataPoint.mock.calls[0][0];
		expect(point.indexes).toEqual(['mcp_request']);
		// blob13 is the per-message outcome. External emitters may omit it.
		expect(point.blobs[12]).toBe('unknown');
		expect(point.blobs).toHaveLength(13);
		expect(point.blobs[5]).toBe('NZ');
		expect(point.blobs[6]).toBe('claude_code');
		expect(point.blobs[7]).toBe('agent');
		expect(point.blobs[8]).toBe('s_abcd1234');
		expect(point.blobs[9]).toBe('none');
		// colo absent in ctx → defaults to 'unknown' (fail-open).
		expect(point.blobs[11]).toBe('unknown');
	});

	it('emitRequestEvent keeps colo at blob12 without shifting existing positions', () => {
		const ds = mockDataset();
		const client = createAnalyticsClient(ds);
		client.emitRequestEvent({
			method: 'tools/call',
			status: 'ok',
			durationMs: 100,
			isAuthenticated: true,
			hasJsonRpcError: false,
			transport: 'json',
			ipHash: 'i_deadbeef',
			...ctx,
			colo: 'AKL',
		});
		const point = ds.writeDataPoint.mock.calls[0][0];
		expect(point.blobs).toHaveLength(13);
		// Existing position-indexed fields stay put.
		expect(point.blobs[0]).toBe('tools/call');
		expect(point.blobs[5]).toBe('NZ');
		expect(point.blobs[10]).toBe('i_deadbeef'); // blob11 ipHash unmoved
		// New trailing dimension.
		expect(point.blobs[11]).toBe('AKL');
	});

	it('emitRequestEvent records the JSON-RPC error code as abs(code) in double2', () => {
		const ds = mockDataset();
		const client = createAnalyticsClient(ds);
		client.emitRequestEvent({
			method: 'tools/call',
			status: 'error',
			durationMs: 42,
			isAuthenticated: true,
			hasJsonRpcError: true,
			jsonRpcErrorCode: -32602,
			transport: 'sse',
			...ctx,
		});
		const point = ds.writeDataPoint.mock.calls[0][0];
		// Codes are negative per JSON-RPC; sanitizeNumber clamps <0 to 0, so we store abs().
		expect(point.doubles).toEqual([42, 32602]);
	});

	it('emitRequestEvent defaults double2 to 0 when no error code is present', () => {
		const ds = mockDataset();
		const client = createAnalyticsClient(ds);
		client.emitRequestEvent({
			method: 'ping',
			status: 'ok',
			durationMs: 7,
			isAuthenticated: false,
			hasJsonRpcError: false,
			transport: 'json',
			...ctx,
		});
		const point = ds.writeDataPoint.mock.calls[0][0];
		expect(point.doubles).toEqual([7, 0]);
	});

	it('emitToolEvent includes enriched blobs and score double', () => {
		const ds = mockDataset();
		const client = createAnalyticsClient(ds);
		client.emitToolEvent({
			toolName: 'scan_domain',
			status: 'pass',
			durationMs: 3200,
			domain: 'example.com',
			isError: false,
			score: 85,
			cacheStatus: 'miss',
			...ctx,
		});
		const point = ds.writeDataPoint.mock.calls[0][0];
		expect(point.indexes).toEqual(['tool_call']);
		// blob12 (index 11) = priorTool, appended trailing (C2). Existing positions unchanged.
		expect(point.blobs).toHaveLength(16);
		expect(point.blobs[4]).toBe('NZ');
		expect(point.blobs[8]).toBe('none');
		// colo absent in ctx → defaults to 'unknown' (fail-open); still at blob11 (index 10).
		expect(point.blobs[10]).toBe('unknown');
		// priorTool absent → defaults to 'unknown'.
		expect(point.blobs[11]).toBe('unknown');
		expect(point.blobs[15]).toBe('completed');
		expect(point.doubles).toEqual([3200, 85, 0, 0]);
	});

	it('emitToolEvent appends colo as blob11 and priorTool as blob12 without shifting existing positions', () => {
		const ds = mockDataset();
		const client = createAnalyticsClient(ds);
		client.emitToolEvent({
			toolName: 'scan_domain',
			status: 'pass',
			durationMs: 3200,
			domain: 'example.com',
			isError: false,
			score: 85,
			cacheStatus: 'miss',
			ipHash: 'i_cafef00d',
			...ctx,
			colo: 'SYD',
			priorTool: 'check_spf',
		});
		const point = ds.writeDataPoint.mock.calls[0][0];
		expect(point.blobs).toHaveLength(16);
		// Existing position-indexed fields stay put.
		expect(point.blobs[0]).toBe('scan_domain');
		expect(point.blobs[4]).toBe('NZ');
		expect(point.blobs[9]).toBe('i_cafef00d'); // blob10 ipHash unmoved
		expect(point.blobs[10]).toBe('SYD'); // blob11 colo unmoved
		// New trailing dimension (C2).
		expect(point.blobs[11]).toBe('check_spf'); // blob12 priorTool
	});

	it('emitToolEvent appends a privacy-safe outcome and completion counters', () => {
		const ds = mockDataset();
		const client = createAnalyticsClient(ds);
		client.emitToolEvent({
			toolName: 'batch_scan',
			status: 'error',
			durationMs: 25_000,
			isError: true,
			outcomeReason: 'batch_budget_exceeded',
			unitsAttempted: 5,
			unitsCompleted: 3,
			...ctx,
		});
		const point = ds.writeDataPoint.mock.calls[0][0];
		expect(point.blobs[15]).toBe('batch_budget_exceeded');
		expect(point.doubles).toEqual([25_000, 0, 5, 3]);
		expect(point.blobs.join(' ')).not.toContain('example.com');
	});

	it('emitRateLimitEvent writes rate_limit index', () => {
		const ds = mockDataset();
		const client = createAnalyticsClient(ds);
		client.emitRateLimitEvent({
			limitType: 'daily_tool',
			toolName: 'scan_domain',
			limit: 5,
			remaining: 0,
			...ctx,
		});
		const point = ds.writeDataPoint.mock.calls[0][0];
		expect(point.indexes).toEqual(['rate_limit']);
		expect(point.blobs[0]).toBe('daily_tool');
		expect(point.blobs[1]).toBe('scan_domain');
		expect(point.doubles).toEqual([5, 0]);
	});

	it('emitSessionEvent writes session index', () => {
		const ds = mockDataset();
		const client = createAnalyticsClient(ds);
		client.emitSessionEvent({
			action: 'created',
			...ctx,
		});
		const point = ds.writeDataPoint.mock.calls[0][0];
		expect(point.indexes).toEqual(['session']);
		// blob7 (declaredClient, append-only) defaults to 'unspecified' when the
		// initialize handshake carried no clientInfo.name.
		expect(point.blobs).toEqual(['created', 'NZ', 'claude_code', 'agent', 'unknown', 'none', 'unspecified', 's_abcd1234']);
	});

	it('emitSessionEvent records the declared clientInfo.name as blob7', () => {
		const ds = mockDataset();
		const client = createAnalyticsClient(ds);
		client.emitSessionEvent({
			action: 'created',
			declaredClient: 'Claude.ai-Connector/1.0',
			...ctx,
		});
		const point = ds.writeDataPoint.mock.calls[0][0];
		// normalizeIndex lowercases + trims; attribution for the unknown-UA surge.
		expect(point.blobs[6]).toBe('claude.ai-connector/1.0');
	});

	it('no-ops gracefully when dataset is undefined', () => {
		const client = createAnalyticsClient();
		// Should not throw
		client.emitRequestEvent({
			method: 'ping',
			status: 'ok',
			durationMs: 1,
			isAuthenticated: false,
			hasJsonRpcError: false,
			transport: 'json',
			...ctx,
		});
		client.emitToolEvent({ toolName: 'check_spf', status: 'pass', durationMs: 50, isError: false, ...ctx });
		client.emitRateLimitEvent({ limitType: 'minute', toolName: 'n/a', limit: 50, remaining: 0, ...ctx });
		client.emitSessionEvent({ action: 'created', ...ctx });
		client.emitDegradationEvent({ degradationType: 'kv_fallback', component: 'session', ...ctx });
	});

	it('emitDegradationEvent writes degradation index', () => {
		const ds = mockDataset();
		const client = createAnalyticsClient(ds);
		client.emitDegradationEvent({
			degradationType: 'kv_fallback',
			component: 'session',
			domain: 'example.com',
			...ctx,
		});
		expect(ds.writeDataPoint).toHaveBeenCalledOnce();
		const point = ds.writeDataPoint.mock.calls[0][0];
		expect(point.indexes).toEqual(['degradation']);
		expect(point.blobs[0]).toBe('kv_fallback');
		expect(point.blobs[1]).toBe('session');
		// blobs[2] = domain fingerprint, blobs[3] = country, blobs[4] = clientType, blobs[5] = authTier
		expect(point.blobs[3]).toBe('NZ');
		expect(point.blobs[4]).toBe('claude_code');
		expect(point.blobs[5]).toBe('agent');
		// scanId/dedup/collision-probe plumbing removed — no doubles emitted.
		expect(point.doubles).toBeUndefined();
	});

	it('emitDegradationEvent writes the cost_ceiling_degraded member to blob1 (reaches the cron query, R9)', () => {
		const ds = mockDataset();
		const client = createAnalyticsClient(ds);
		client.emitDegradationEvent({
			degradationType: 'cost_ceiling_degraded',
			component: 'global_cost_ceiling',
		});
		expect(ds.writeDataPoint).toHaveBeenCalledOnce();
		const point = ds.writeDataPoint.mock.calls[0][0];
		expect(point.indexes).toEqual(['degradation']);
		// blob1 = degradationType (what queryBindingDegradation keys on) — NOT kv_fallback,
		// so the cron query counts it instead of dropping it.
		expect(point.blobs[0]).toBe('cost_ceiling_degraded');
		expect(point.blobs[1]).toBe('global_cost_ceiling');
	});

	it('emitDegradationEvent handles missing optional fields', () => {
		const ds = mockDataset();
		const client = createAnalyticsClient(ds);
		client.emitDegradationEvent({
			degradationType: 'kv_fallback',
			component: 'sessionStore',
		});
		expect(ds.writeDataPoint).toHaveBeenCalledOnce();
		const point = ds.writeDataPoint.mock.calls[0][0];
		expect(point.indexes).toEqual(['degradation']);
		expect(point.blobs[0]).toBe('kv_fallback');
		expect(point.blobs[2]).toBe('none'); // no domain
		expect(point.blobs[3]).toBe('unknown'); // country
	});

	it('does NOT dedup identical kv_fallback emits (dead dedup window removed)', () => {
		const ds = mockDataset();
		const client = createAnalyticsClient(ds);
		client.emitDegradationEvent({ degradationType: 'kv_fallback', component: 'session' });
		client.emitDegradationEvent({ degradationType: 'kv_fallback', component: 'session' });
		// Two identical emits → two writes (no module-level dedup state).
		expect(ds.writeDataPoint).toHaveBeenCalledTimes(2);
	});

	it('writes the binding-degradation members (recon binding_5xx)', () => {
		const ds = mockDataset();
		const client = createAnalyticsClient(ds);
		client.emitDegradationEvent({ degradationType: 'binding_5xx', component: 'recon', domain: 'example.com', ...ctx });
		expect(ds.writeDataPoint).toHaveBeenCalledOnce();
		const point = ds.writeDataPoint.mock.calls[0][0];
		expect(point.indexes).toEqual(['degradation']);
		expect(point.blobs[0]).toBe('binding_5xx');
		expect(point.blobs[1]).toBe('recon');
	});

	it('writes the tls_probe binding_timeout member', () => {
		const ds = mockDataset();
		const client = createAnalyticsClient(ds);
		client.emitDegradationEvent({ degradationType: 'binding_timeout', component: 'tls_probe' });
		const point = ds.writeDataPoint.mock.calls[0][0];
		expect(point.blobs[0]).toBe('binding_timeout');
		expect(point.blobs[1]).toBe('tls_probe');
	});

	it('emitBindingCallEvent writes its own index, never degradation, so a healthy call cannot raise the binding alert', () => {
		const ds = mockDataset();
		const client = createAnalyticsClient(ds);
		client.emitBindingCallEvent({ component: 'infra_probe_delegation', ...ctx });
		expect(ds.writeDataPoint).toHaveBeenCalledOnce();
		const point = ds.writeDataPoint.mock.calls[0][0];
		expect(point.indexes).toEqual(['binding_call']);
		expect(point.blobs).toEqual(['infra_probe_delegation', 'NZ', 'claude_code', 'agent']);
	});

	it('emitQueueBatchEvent writes queue_batch index with handler/outcome blobs + count doubles', () => {
		const ds = mockDataset();
		const client = createAnalyticsClient(ds);
		client.emitQueueBatchEvent({
			handler: 'brand-audit-queue',
			outcome: 'error',
			durationMs: 1234,
			messageCount: 5,
			failureCount: 5,
			...ctx,
		});
		expect(ds.writeDataPoint).toHaveBeenCalledOnce();
		const point = ds.writeDataPoint.mock.calls[0][0];
		expect(point.indexes).toEqual(['queue_batch']);
		expect(point.blobs[0]).toBe('brand-audit-queue');
		expect(point.blobs[1]).toBe('error');
		expect(point.blobs[2]).toBe('NZ'); // country
		expect(point.blobs[3]).toBe('agent'); // authTier
		// doubles: [durationMs, failureCount, messageCount]
		expect(point.doubles[0]).toBe(1234);
		expect(point.doubles[1]).toBe(5);
		expect(point.doubles[2]).toBe(5);
	});

	it('emitQueueBatchEvent clamps non-finite/negative numbers and defaults context', () => {
		const ds = mockDataset();
		const client = createAnalyticsClient(ds);
		client.emitQueueBatchEvent({
			handler: 'CRON-Periodic ',
			outcome: 'ok',
			durationMs: Number.NaN,
			messageCount: 0,
			failureCount: -1,
		});
		const point = ds.writeDataPoint.mock.calls[0][0];
		expect(point.blobs[0]).toBe('cron-periodic'); // normalizeIndex lowercases + trims
		expect(point.blobs[2]).toBe('unknown'); // country default
		expect(point.blobs[3]).toBe('anon'); // authTier default
		expect(point.doubles[0]).toBe(0); // NaN → 0
		expect(point.doubles[1]).toBe(0); // -1 clamped to 0
	});

	it('emitQueueBatchEvent is a no-op when no dataset is configured', () => {
		const client = createAnalyticsClient();
		expect(() =>
			client.emitQueueBatchEvent({ handler: 'brand-audit-queue', outcome: 'ok', durationMs: 1, messageCount: 1, failureCount: 0 }),
		).not.toThrow();
	});
});

describe('hashNetworkLocalityForAnalytics (#876)', () => {
	it('produces an n_-prefixed FNV-1a key that can never be mistaken for an IP hash', async () => {
		const { hashNetworkLocalityForAnalytics, hashIpForAnalytics } = await import('../src/lib/analytics');
		const key = hashNetworkLocalityForAnalytics({ asn: 13335, colo: 'AKL', country: 'NZ' });
		expect(key).toMatch(/^n_[0-9a-f]{1,8}$/);
		expect(key).toBe(hashNetworkLocalityForAnalytics({ asn: 13335, colo: 'akl', country: 'nz' })); // case-normalized
		expect(key).not.toBe(hashNetworkLocalityForAnalytics({ asn: 13335, colo: 'SYD', country: 'AU' }));
		// Same digest input under the i_ prefix is a different namespace.
		expect(hashIpForAnalytics('13335|akl|nz')).not.toBe(key);
	});

	it('tolerates missing fields deterministically', async () => {
		const { hashNetworkLocalityForAnalytics } = await import('../src/lib/analytics');
		expect(hashNetworkLocalityForAnalytics({ asn: undefined, colo: undefined, country: 'US' })).toBe(
			hashNetworkLocalityForAnalytics({ asn: null, colo: null, country: 'US' }),
		);
		expect(hashNetworkLocalityForAnalytics({ asn: undefined, colo: 'IAD', country: 'US' })).not.toBe(
			hashNetworkLocalityForAnalytics({ asn: undefined, colo: undefined, country: 'US' }),
		);
	});
});
