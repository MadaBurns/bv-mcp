// SPDX-License-Identifier: BUSL-1.1

/**
 * A retried check call must not inherit the failure of the earlier call it joined.
 *
 * Production shape: a first-party caller times out a slow `cymru_asn` / `check_ns` call on its
 * side, the Worker cancels that request, and the caller retries the same tool and domain about
 * two seconds later. The retry lands on the same isolate, finds the canceled call's run still
 * registered in the in-flight dedup map, joins it, and receives that run's failure in a few
 * milliseconds without running the check itself, so the retry is recorded as `internal_error`.
 *
 * The earlier request's cancellation is modelled here as its run rejecting while the retry is
 * joined to it: the same terminal state the retry sees, without needing a second request context.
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
