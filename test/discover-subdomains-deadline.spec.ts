// SPDX-License-Identifier: BUSL-1.1
//
// Regression for the `discover_subdomains` ~28s server-cap timeout: the
// cold-cache fallback path could chain three 10-second stages (certstream
// `enumerate` → certstream `sans` → crt.sh fallback) for a total of ~30s,
// hitting TOOL_CALL_TIMEOUT_MS and discarding any partial result that the
// earlier stages may have already gathered. With deadlineMs threaded in from
// the handler, the orchestrator must short-circuit BEFORE the next stage
// when the deadline trips, return whatever data is available, and mark the
// result `partial: true` if the deadline was the reason for stopping.

import { afterEach, describe, it, expect, vi } from 'vitest';
import { discoverSubdomains } from '../src/tools/discover-subdomains';

describe('discoverSubdomains — deadline propagation', () => {
	afterEach(() => {
		vi.unstubAllGlobals();
	});

	it('returns immediately when deadlineMs is already in the past', async () => {
		const network = vi.fn<typeof fetch>().mockRejectedValue(new Error('unexpected provider lookup'));
		vi.stubGlobal('fetch', network);
		const result = await discoverSubdomains('example.com', undefined, undefined, {
			deadlineMs: Date.now() - 1,
		});
		expect(network).not.toHaveBeenCalled();
		// Marked partial so consumers know this is a budget-trip, not a true
		// "no subdomains found" answer.
		expect(result.partial).toBe(true);
		// And the result is well-formed.
		expect(result.domain).toBe('example.com');
		expect(result.subdomains).toEqual([]);
	});
});
