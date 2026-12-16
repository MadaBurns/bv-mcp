import { describe, expect, it } from 'vitest';
import { acceptsSSE, sseErrorResponse, sseEvent } from '../src/lib/sse';
import { jsonRpcError, JSON_RPC_ERRORS } from '../src/lib/json-rpc';

describe('MCP response negotiation', () => {
	it.each([
		['TEXT/Event-Stream; charset=utf-8', true, true],
		['text/event-stream-extra', false, false],
		['application/json; profile="x, text/event-stream"', false, false],
		['application/json, text/event-stream; q=0.4', true, false],
		['application/json; q=0, text/event-stream', true, true],
		['text/event-stream; q=0, */*', false, false],
		['text/*; q=0, */*', false, false],
		['text/event-stream; Q=0.8, text/*;q=0, application/*; q=0.5', true, true],
		['application/json, text/event-stream', true, true],
		['*/*', true, true],
	] as const)('distinguishes GET stream availability from POST preference for %s', (accept, available, preferred) => {
		expect(acceptsSSE(accept)).toBe(available);
		const response = sseErrorResponse({}, 400, accept);
		expect(response.headers.get('content-type')).toContain(preferred ? 'text/event-stream' : 'application/json');
	});
});

describe('SSE event IDs', () => {
	it.each(['line\nbreak', 'line\rbreak', 'null\0byte'])('preserves an RPC ID that cannot be an SSE ID', (id) => {
		const payload = jsonRpcError(id, JSON_RPC_ERRORS.RATE_LIMITED, 'Rate limit exceeded');
		expect(sseEvent(payload, id)).toBe(`event: message\ndata: ${JSON.stringify(payload)}\n\n`);
	});

	it('retains a single-line SSE ID', () => {
		expect(sseEvent({}, 'id-1')).toBe('id: id-1\nevent: message\ndata: {}\n\n');
	});
});

describe('sseErrorResponse', () => {
	it('returns the actual HTTP status code for SSE clients instead of 200', () => {
		const payload = jsonRpcError(1, JSON_RPC_ERRORS.INVALID_REQUEST, 'Not Found: session expired or terminated');
		const response = sseErrorResponse(payload, 404, 'text/event-stream');

		expect(response.status).toBe(404);
		expect(response.headers.get('content-type')).toBe('text/event-stream');
	});

	it('returns 429 status for rate-limited SSE clients', () => {
		const payload = jsonRpcError(1, JSON_RPC_ERRORS.RATE_LIMITED, 'Rate limit exceeded');
		const response = sseErrorResponse(payload, 429, 'text/event-stream', { 'retry-after': '5' });

		expect(response.status).toBe(429);
		expect(response.headers.get('retry-after')).toBe('5');
	});

	it('returns 400 status for missing session SSE clients', () => {
		const payload = jsonRpcError(1, JSON_RPC_ERRORS.INVALID_REQUEST, 'Bad Request: missing session');
		const response = sseErrorResponse(payload, 400, 'text/event-stream');

		expect(response.status).toBe(400);
	});

	it('still returns JSON with actual status for non-SSE clients', () => {
		const payload = jsonRpcError(1, JSON_RPC_ERRORS.INVALID_REQUEST, 'Not Found: session expired or terminated');
		const response = sseErrorResponse(payload, 404, 'application/json');

		expect(response.status).toBe(404);
	});

	it('includes SSE event body when client accepts SSE', async () => {
		const payload = jsonRpcError(1, JSON_RPC_ERRORS.INVALID_REQUEST, 'session expired');
		const response = sseErrorResponse(payload, 404, 'text/event-stream');

		const body = await response.text();
		expect(body).toContain('event: message');
		expect(body).toContain('session expired');
	});
});
