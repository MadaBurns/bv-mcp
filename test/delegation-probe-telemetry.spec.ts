// SPDX-License-Identifier: BUSL-1.1

/**
 * The alert divides the delegation route's timeouts and cut-short answers by its calls, so every caller of
 * that route must report both, and no other probe route may report either.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { BrandAuditConsumerDeps } from '../src/queue/brand-audit-consumer';
import { createAnalyticsClient } from '../src/lib/analytics';
import { IN_MEMORY_CACHE } from '../src/lib/cache';
import { delegationProbeWorker, mockCoreNsDns, NS1, NS2 } from './helpers/delegation-probe';
import { setupFetchMock } from './helpers/dns-mock';

const mocks = vi.hoisted(() => ({ handleBrandAuditQueue: vi.fn(), processAsyncBatchMessage: vi.fn() }));
vi.mock('../src/queue/brand-audit-consumer', async (importOriginal) => ({
	...(await importOriginal<typeof import('../src/queue/brand-audit-consumer')>()),
	handleBrandAuditQueue: mocks.handleBrandAuditQueue,
}));
vi.mock('../src/tools/batch-scan-async', async (importOriginal) => ({
	...(await importOriginal<typeof import('../src/tools/batch-scan-async')>()),
	processAsyncBatchMessage: mocks.processAsyncBatchMessage,
}));

type Point = { indexes: string[]; blobs: string[] };
type Binding = { fetch: typeof fetch };

const DELEGATION = 'infra_probe_delegation';
const { restore } = setupFetchMock();

function recorder() {
	const points: Point[] = [];
	const dataset = { writeDataPoint: (point: Point) => void points.push(point) };
	return {
		dataset,
		analytics: createAnalyticsClient(dataset as unknown as Parameters<typeof createAnalyticsClient>[0]),
		calls: () => points.filter((point) => point.indexes[0] === 'binding_call').map((point) => point.blobs[0]),
		degradations: () => points.filter((point) => point.indexes[0] === 'degradation').map((point) => `${point.blobs[1]}:${point.blobs[0]}`),
	};
}

/** `public` is how the MCP door wires the tool call; `internal` passes analytics without a degradation sink. */
async function callTool(
	door: 'public' | 'internal',
	name: string,
	domain: string,
	infraProbe: Binding,
	analytics: ReturnType<typeof recorder>['analytics'],
) {
	const { handleToolsCall } = await import('../src/handlers/tools');
	return handleToolsCall({ name, arguments: { domain } }, undefined, {
		infraProbe,
		analytics,
		...(door === 'public' ? { onBindingDegradation: (event) => analytics.emitDegradationEvent(event) } : {}),
	});
}

const cutShort = () => delegationProbeWorker({ [NS1]: 'healthy', [NS2]: 'hung' }, { deadlineMs: 20 });
const timesOut = (): Binding => ({
	fetch: vi.fn(async () => {
		throw new DOMException('timed out', 'TimeoutError');
	}) as unknown as typeof fetch,
});

beforeEach(() => {
	vi.spyOn(console, 'log').mockImplementation(() => {});
	mockCoreNsDns();
});
afterEach(() => {
	vi.restoreAllMocks();
	mocks.handleBrandAuditQueue.mockReset();
	mocks.processAsyncBatchMessage.mockReset();
	IN_MEMORY_CACHE.clear();
	restore();
});

describe('delegation probe telemetry', () => {
	it('records every one of 24 cut-short checks, and 24 calls', async () => {
		const seen = recorder();
		for (let i = 0; i < 24; i++) await callTool('public', 'check_ns', `zone-${i}.com`, cutShort(), seen.analytics);
		expect(seen.degradations()).toEqual(Array(24).fill(`${DELEGATION}:binding_partial`));
		expect(seen.calls()).toEqual(Array(24).fill(DELEGATION));
	});

	it('records a complete answer as a call only', async () => {
		const seen = recorder();
		await callTool('public', 'check_ns', 'healthy.com', delegationProbeWorker({ [NS1]: 'healthy', [NS2]: 'healthy' }), seen.analytics);
		expect(seen.calls()).toEqual([DELEGATION]);
		expect(seen.degradations()).toEqual([]);
	});

	it.each(['public', 'internal'] as const)('counts a scan and a check through the %s door, with their timeouts', async (door) => {
		const seen = recorder();
		await callTool(door, 'check_ns', 'direct.com', timesOut(), seen.analytics);
		await callTool(door, 'scan_domain', 'scanned.com', timesOut(), seen.analytics);
		const calls = seen.calls();
		expect(calls.length).toBeGreaterThanOrEqual(2);
		expect(new Set(calls)).toEqual(new Set([DELEGATION]));
		expect(seen.degradations().filter((event) => event === `${DELEGATION}:binding_timeout`)).toHaveLength(calls.length);
	});

	it('keeps an authoritative-dns timeout under the binding name and out of the delegation count', async () => {
		const seen = recorder();
		await callTool('public', 'check_authoritative_dns_infra', 'other-route.com', timesOut(), seen.analytics);
		expect(seen.degradations()).toEqual(['infra_probe:binding_timeout']);
		expect(seen.calls()).toEqual([]);
	});

	it('does not let a failing recorder reach the caller', async () => {
		const { withInfraProbeTelemetry } = await import('../src/lib/binding-degradation');
		const { fetchDelegationConsistencyEvidence } = await import('../src/lib/authoritative-dns-infra/probe-client');
		const broken = () => {
			throw new Error('dataset unavailable');
		};
		const probe = withInfraProbeTelemetry(cutShort(), undefined, { emitDegradationEvent: broken, emitBindingCallEvent: broken })!;
		await expect(fetchDelegationConsistencyEvidence('example.com', probe)).resolves.toMatchObject({ partial: true });
	});
});

describe('delegation probe telemetry on the queues', () => {
	async function dispatch(queue: string, dataset: unknown, infraProbe: Binding) {
		const worker = (await import('../src')).default;
		const message = { id: 'm1', body: {}, attempts: 1, ack: vi.fn(), retry: vi.fn() };
		await worker.queue!(
			{ queue, messages: [message], retryAll: vi.fn(), ackAll: vi.fn() } as unknown as MessageBatch<unknown>,
			{ MCP_ANALYTICS: dataset, BRAND_AUDIT_DB: {}, SCAN_CACHE: {}, BV_INFRA_PROBE: infraProbe } as unknown as Env,
			{ waitUntil: vi.fn(), passThroughOnException: vi.fn() } as unknown as ExecutionContext,
		);
	}

	it('counts the name server checks of a queued brand audit', async () => {
		const seen = recorder();
		await dispatch('brand-audit-queue', seen.dataset, cutShort());
		const deps = mocks.handleBrandAuditQueue.mock.calls[0]![1] as BrandAuditConsumerDeps;
		const { verifyBrandNameservers } = await import('../src/lib/brand-nameserver-verification');
		await verifyBrandNameservers(['candidate.net'], 'example.com', { infraProbe: deps.infraProbe });
		expect(seen.calls().length).toBeGreaterThan(0);
		expect(seen.degradations()).toEqual(seen.calls().map(() => `${DELEGATION}:binding_partial`));
	}, 60_000);

	it('counts the scans of a queued batch', async () => {
		const seen = recorder();
		mocks.processAsyncBatchMessage.mockResolvedValue({ action: 'ack' });
		await dispatch('async-batch-scan-queue', seen.dataset, timesOut());
		const { runtimeOptions } = mocks.processAsyncBatchMessage.mock.calls[0]![1] as { runtimeOptions: { infraProbe: Binding } };
		const { fetchDelegationConsistencyEvidence } = await import('../src/lib/authoritative-dns-infra/probe-client');
		await expect(fetchDelegationConsistencyEvidence('example.com', runtimeOptions.infraProbe)).rejects.toThrow('timed out');
		expect(seen.calls()).toEqual([DELEGATION]);
		expect(seen.degradations()).toEqual([`${DELEGATION}:binding_timeout`]);
	}, 60_000);
});
