// SPDX-License-Identifier: BUSL-1.1

/** The username and email investigation tools need enterprise, and a refusal says so before any quota is spent. */

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { resetAllRateLimits, resetConcurrencyLimits, resetGlobalDailyLimit } from '../src/lib/rate-limiter';
import type { ExecuteMcpRequestOptions } from '../src/mcp/execute';
import type { JsonRpcRequest } from '../src/lib/json-rpc';

const PEOPLE_TOOLS = ['osint_investigate_username_start', 'osint_investigate_email_start'] as const;
/** Counters that a refused authenticated call must leave alone. */
const COUNTERS = ['checkToolDailyRateLimit', 'acquireConcurrencySlot', 'releaseConcurrencySlot'] as const;

beforeEach(() => {
	resetAllRateLimits();
	resetGlobalDailyLimit();
	resetConcurrencyLimits();
	vi.resetModules();
});

/** Spies over the real rate limiter, with dispatch stubbed so an allowed call stops there. */
function spyOnExecution() {
	const spies = Object.fromEntries(COUNTERS.map((name) => [name, vi.fn()])) as Record<(typeof COUNTERS)[number], ReturnType<typeof vi.fn>>;
	const dispatch = vi.fn().mockResolvedValue({
		kind: 'success',
		payload: { jsonrpc: '2.0', id: 1, result: {} },
		headers: {},
		logTool: 'tool',
		logCategory: 'tool',
		logResult: 'ok',
		logDetails: {},
	});
	vi.doMock('../src/lib/rate-limiter', async (importOriginal) => {
		const actual = await importOriginal<typeof import('../src/lib/rate-limiter')>();
		for (const name of COUNTERS) spies[name].mockImplementation(actual[name] as (...args: unknown[]) => unknown);
		return { ...actual, ...spies };
	});
	vi.doMock('../src/mcp/dispatch', () => ({ dispatchMcpMethod: dispatch }));
	return { spies, dispatch };
}

async function call(tool: string, tier?: string) {
	const { executeMcpRequest } = await import('../src/mcp/execute');
	const result = await executeMcpRequest({
		body: { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: tool, arguments: { query: 'subject' } } } as JsonRpcRequest,
		allowStreaming: false,
		batchMode: false,
		batchSize: 1,
		responseTransport: 'json',
		startTime: Date.now(),
		ip: '203.0.113.7',
		isAuthenticated: tier !== undefined,
		tierAuthResult: tier ? { authenticated: true, tier, keyHash: `people-${tier}` } : undefined,
		validateSession: false,
		serverVersion: '0.0.0',
	} as ExecuteMcpRequestOptions);
	if (result.kind !== 'response') throw new Error('expected response');
	const payload = result.payload as {
		error?: { code: number; message: string; data?: { upgrade?: { tier_required: string; cta: string } } };
	};
	return { ...result, error: payload.error };
}

describe.each(PEOPLE_TOOLS)('%s refusals', (tool) => {
	it.each(['developer', 'partner', 'agent', 'free', undefined])('tells a %s caller that enterprise is needed', async (tier) => {
		const { spies, dispatch } = spyOnExecution();

		const refused = await call(tool, tier);

		expect(refused.httpStatus).toBe(403);
		expect(refused.error?.message).toMatch(/^Upgrade required: .*enterprise/);
		expect(refused.error?.data?.upgrade?.tier_required).toBe('enterprise');
		expect(refused.error?.data?.upgrade?.cta).toContain('enterprise');
		expect(dispatch).not.toHaveBeenCalled();
		for (const name of COUNTERS) expect(spies[name], name).not.toHaveBeenCalled();
	});

	it.each(['enterprise', 'owner'])('lets an %s caller through', async (tier) => {
		const { spies, dispatch } = spyOnExecution();

		const allowed = await call(tool, tier);

		expect(allowed.httpStatus).toBe(200);
		expect(dispatch).toHaveBeenCalledOnce();
		// Positive control for the counter spies above (owner is exempt from the concurrency cap).
		expect(spies.checkToolDailyRateLimit).toHaveBeenCalled();
		expect(spies.releaseConcurrencySlot.mock.calls.length).toBe(spies.acquireConcurrencySlot.mock.calls.length);
	});
});

describe('other paid tools', () => {
	it.each(['free', 'agent', undefined])('still name the developer tier for a %s caller', async (tier) => {
		spyOnExecution();

		const refused = await call('osint_investigate_domain_start', tier);

		expect(refused.error?.data?.upgrade?.tier_required).toBe('developer');
		expect(refused.error?.message).toBe(
			'Upgrade required: osint_investigate_domain_start is available on a vetted plan — contact us to enable it.',
		);
	});

	it.each(['developer', 'partner'])('stay open to a %s caller', async (tier) => {
		const { dispatch } = spyOnExecution();

		expect((await call('osint_investigate_domain_start', tier)).httpStatus).toBe(200);
		expect(dispatch).toHaveBeenCalledOnce();
	});
});
