// SPDX-License-Identifier: BUSL-1.1

/**
 * A check call must not inherit the failure of an earlier call's run that it joined.
 *
 * Shape: two calls for the same tool and domain land on one isolate; the second finds the first
 * call's run in the in-flight dedup map and joins it. When that run rejects, the second call used
 * to report the rejection as its own `internal_error` in a few milliseconds without running the
 * check. Here the first run's rejection is driven by the test.
 *
 * Not shown: that this is what produced the production `internal_error` results. Aborting the
 * first request for real (SELF.fetch with an aborted signal) leaves its run pending in local
 * workerd rather than rejecting it, and the second call then waits on it instead of failing fast.
 */

import { afterEach, describe, expect, it, vi } from 'vitest';

type Analytics = import('../src/lib/analytics').AnalyticsClient;

function capturingAnalytics(): { analytics: Analytics; events: Array<{ outcomeReason?: string; status?: string }> } {
	const events: Array<{ outcomeReason?: string; status?: string }> = [];
	const analytics = {
		enabled: true,
		emitToolEvent: (event: { outcomeReason?: string; status?: string }) => events.push(event),
		emitRequestEvent: vi.fn(),
		emitRateLimitEvent: vi.fn(),
		emitSessionEvent: vi.fn(),
		emitDegradationEvent: vi.fn(),
		emitUngradedNotCachedEvent: vi.fn(),
		emitDohPrimarySummary: vi.fn(),
		emitQuotaShardEvent: vi.fn(),
		emitQueueBatchEvent: vi.fn(),
		emitTailAggregate: vi.fn(),
	} as unknown as Analytics;
	return { analytics, events };
}

/** Let the retry walk its cache read and reach the in-flight map before the earlier run ends. */
async function settleMicrotasks(): Promise<void> {
	for (let i = 0; i < 20; i++) await new Promise((resolve) => setTimeout(resolve, 0));
}

describe('a retried check call that joins an earlier call still in flight', () => {
	afterEach(async () => {
		vi.restoreAllMocks();
		vi.unstubAllGlobals();
		const { IN_MEMORY_CACHE } = await import('../src/lib/cache');
		IN_MEMORY_CACHE.clear();
	});

	it('cymru_asn { domain } retried while the earlier call for that domain fails: the retry runs the check and completes', async () => {
		vi.stubGlobal(
			'fetch',
			vi.fn(async () => Response.json({ Status: 0, Answer: [] }, { headers: { 'Content-Type': 'application/dns-json' } })),
		);
		const { handleToolsCall } = await import('../src/handlers/tools');
		const { TOOL_REGISTRY } = await import('../src/handlers/tool-registry');

		// The earlier call's run never finishes on its own; the test ends it the way a canceled
		// request ends it. Every later run is the real check.
		let endEarlierRun!: (reason: Error) => void;
		const realExecute = TOOL_REGISTRY.cymru_asn.execute;
		const execute = vi.spyOn(TOOL_REGISTRY.cymru_asn, 'execute');
		execute.mockImplementationOnce(
			() =>
				new Promise((_resolve, reject) => {
					endEarlierRun = reject;
				}),
		);
		execute.mockImplementation(realExecute);

		const args = { domain: 'shared-run-retry.com' };
		const earlier = capturingAnalytics();
		const retry = capturingAnalytics();
		const earlierCall = handleToolsCall({ name: 'cymru_asn', arguments: args }, undefined, {
			analytics: earlier.analytics,
			authTier: 'partner',
		});
		await settleMicrotasks();
		const retryCall = handleToolsCall({ name: 'cymru_asn', arguments: args }, undefined, {
			analytics: retry.analytics,
			authTier: 'partner',
		});
		await settleMicrotasks();
		endEarlierRun(new Error('The request that started this run was canceled'));

		const [, retryResult] = await Promise.all([earlierCall, retryCall]);

		expect(retry.events).toHaveLength(1);
		expect(retry.events[0].outcomeReason).toBe('completed');
		expect(retryResult.isError ?? false).toBe(false);
		// The retry measured the domain itself instead of reporting the earlier run's failure.
		expect(execute).toHaveBeenCalledTimes(2);
	});
});
