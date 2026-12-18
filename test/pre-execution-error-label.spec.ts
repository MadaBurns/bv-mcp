// SPDX-License-Identifier: BUSL-1.1
//
// A POST to /mcp that throws before any `mcp_request` row is written is answered 500 by the app error
// handler. Its failure row must carry the explicit `pre_execution_error` label, so the health request total
// counts it; a throw after the request row was written keeps the status-derived `server_error`. The client
// answer (status and body) is the same either way.

import { createExecutionContext, env, waitOnExecutionContext } from 'cloudflare:test';
import { afterEach, describe, expect, it, vi } from 'vitest';
import worker from '../src';

const mode = vi.hoisted(() => ({ value: 'off' as 'off' | 'before_row' | 'after_row' }));

vi.mock('../src/mcp/http-request', async (importOriginal) => {
	const actual = await importOriginal<typeof import('../src/mcp/http-request')>();
	return {
		...actual,
		buildHttpExecutionOptions: (...args: Parameters<typeof actual.buildHttpExecutionOptions>) => {
			if (mode.value === 'before_row') throw new Error('synthetic failure before execution');
			return actual.buildHttpExecutionOptions(...args);
		},
		executeHttpMessage: async (...args: Parameters<typeof actual.executeHttpMessage>) => {
			const result = await actual.executeHttpMessage(...args);
			if (mode.value === 'after_row') throw new Error('synthetic failure after the request row');
			return result;
		},
	};
});

afterEach(() => {
	mode.value = 'off';
});

const apiKey = 'synthetic-Connector-Key';
const issuer = 'https://example.test';
type Point = { indexes: string[]; blobs: string[]; doubles?: number[] };

async function post() {
	const points: Point[] = [];
	const bindings = {
		...env,
		BV_API_KEY: apiKey,
		MCP_ANALYTICS: { writeDataPoint: (point: Point) => points.push(point) },
	} as unknown as Env;
	const ctx = createExecutionContext();
	const res = await worker.fetch(
		new Request(issuer + '/mcp', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + apiKey },
			body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
		}),
		bindings,
		ctx,
	);
	await waitOnExecutionContext(ctx);
	return { res, text: await res.text(), rows: (index: string) => points.filter((p) => p.indexes[0] === index) };
}

describe('POST /mcp server error labels', () => {
	it('labels a throw before any request row pre_execution_error and answers 500 with the same body', async () => {
		mode.value = 'before_row';
		const { res, text, rows } = await post();
		expect(res.status).toBe(500);
		expect(JSON.parse(text)).toMatchObject({ error: { message: 'Internal server error' } });
		expect(rows('mcp_request')).toEqual([]);
		expect(rows('mcp_http_error')).toMatchObject([{ blobs: ['ping', expect.any(String), 'pre_execution_error'], doubles: [500] }]);
	});

	it('keeps server_error for a throw after the request row was written', async () => {
		mode.value = 'after_row';
		const { res, text, rows } = await post();
		expect(res.status).toBe(500);
		expect(JSON.parse(text)).toMatchObject({ error: { message: 'Internal server error' } });
		expect(rows('mcp_request')).toHaveLength(1);
		expect(rows('mcp_http_error')).toMatchObject([{ blobs: ['ping', expect.any(String), 'server_error'], doubles: [500] }]);
	});
});
