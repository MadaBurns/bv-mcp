import { env, createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { describe, it, expect, beforeEach } from 'vitest';
import worker from '../src';
import {
	negotiateProtocolVersion,
	classifyProtocolVersionHeader,
	clientSupportsStructuredContent,
	stripRedundantStructuredComment,
	STRUCTURED_COMMENT_LEGACY_CLIENTS,
	SUPPORTED_PROTOCOL_VERSIONS,
	LATEST_PROTOCOL_VERSION,
	unsupportedProtocolVersionError,
} from '../src/mcp/dispatch';
import { resetAllRateLimits, resetAllRateLimitsKv } from '../src/lib/rate-limiter';
import { resetLegacySseState } from '../src/lib/legacy-sse';
import { resetSessions } from '../src/lib/session';
import { resetQuotaCoordinatorState } from '../src/lib/quota-coordinator';

describe('negotiateProtocolVersion', () => {
	it('exposes the supported versions newest-first with the latest matching the head', () => {
		expect(SUPPORTED_PROTOCOL_VERSIONS).toEqual(['2025-11-25', '2025-06-18', '2025-03-26']);
		expect(LATEST_PROTOCOL_VERSION).toBe('2025-11-25');
		expect(SUPPORTED_PROTOCOL_VERSIONS[0]).toBe(LATEST_PROTOCOL_VERSION);
	});

	it('echoes a supported requested version', () => {
		expect(negotiateProtocolVersion('2025-11-25')).toBe('2025-11-25');
		expect(negotiateProtocolVersion('2025-06-18')).toBe('2025-06-18');
		expect(negotiateProtocolVersion('2025-03-26')).toBe('2025-03-26');
	});

	it('falls back to the latest version for an unsupported but well-formed version', () => {
		expect(negotiateProtocolVersion('2024-11-05')).toBe('2025-11-25');
	});

	it('falls back to the latest version when the field is omitted', () => {
		expect(negotiateProtocolVersion(undefined)).toBe('2025-11-25');
	});

	it('falls back to the latest version for non-string / garbage input', () => {
		expect(negotiateProtocolVersion(42 as unknown)).toBe('2025-11-25');
		expect(negotiateProtocolVersion(null)).toBe('2025-11-25');
		expect(negotiateProtocolVersion({})).toBe('2025-11-25');
		expect(negotiateProtocolVersion([])).toBe('2025-11-25');
		expect(negotiateProtocolVersion('')).toBe('2025-11-25');
	});
});

describe('classifyProtocolVersionHeader', () => {
	it('classifies a supported header value', () => {
		expect(classifyProtocolVersionHeader('2025-11-25')).toBe('supported');
		expect(classifyProtocolVersionHeader('2025-06-18')).toBe('supported');
		expect(classifyProtocolVersionHeader('2025-03-26')).toBe('supported');
	});

	it('treats a missing / empty / whitespace header as absent (most clients omit it)', () => {
		expect(classifyProtocolVersionHeader(undefined)).toBe('absent');
		expect(classifyProtocolVersionHeader(null)).toBe('absent');
		expect(classifyProtocolVersionHeader('')).toBe('absent');
		expect(classifyProtocolVersionHeader('   ')).toBe('absent');
	});

	it('classifies an unknown / lagging / future version as unsupported (observed, not rejected)', () => {
		expect(classifyProtocolVersionHeader('2024-11-05')).toBe('unsupported');
		expect(classifyProtocolVersionHeader('2099-01-01')).toBe('unsupported');
		expect(classifyProtocolVersionHeader('garbage')).toBe('unsupported');
	});

	it('tolerates surrounding whitespace on an otherwise-supported value', () => {
		expect(classifyProtocolVersionHeader(' 2025-06-18 ')).toBe('supported');
	});
});

describe('clientSupportsStructuredContent (#363 follow-up — drop redundant comment)', () => {
	it('returns true only for a known protocol version >= 2025-06-18', () => {
		// 2025-11-25 takes the modern branch: the legacy STRUCTURED_RESULT comment is dropped.
		expect(clientSupportsStructuredContent('2025-11-25')).toBe(true);
		expect(clientSupportsStructuredContent('2025-06-18')).toBe(true);
		expect(clientSupportsStructuredContent(' 2025-06-18 ')).toBe(true);
	});

	it('returns false for the older-but-supported 2025-03-26 (predates structuredContent)', () => {
		expect(clientSupportsStructuredContent('2025-03-26')).toBe(false);
	});

	it('returns false (conservative) for absent / empty / unknown / future headers', () => {
		expect(clientSupportsStructuredContent(undefined)).toBe(false);
		expect(clientSupportsStructuredContent(null)).toBe(false);
		expect(clientSupportsStructuredContent('')).toBe(false);
		expect(clientSupportsStructuredContent('2024-11-05')).toBe(false);
		expect(clientSupportsStructuredContent('2099-01-01')).toBe(false);
		expect(clientSupportsStructuredContent('garbage')).toBe(false);
	});
});

describe('stripRedundantStructuredComment (#363 follow-up — "Both (conservative)" gate)', () => {
	const COMMENT = '<!-- STRUCTURED_RESULT\n{"score":80}\nSTRUCTURED_RESULT -->';
	const make = () => ({
		content: [
			{ type: 'text', text: '## Report\nOverall Score: 80/100 (B)' },
			{ type: 'text', text: COMMENT },
		],
		structuredContent: { score: 80 },
	});

	const hasComment = (r: { content?: Array<{ text: string }> }) => (r.content ?? []).some((c) => c.text.includes('STRUCTURED_RESULT'));

	it('drops the comment for a modern-protocol, non-legacy client (structuredContent stays)', () => {
		const out = stripRedundantStructuredComment(make(), { clientType: 'unknown', protocolVersionHeader: '2025-06-18' });
		expect(hasComment(out)).toBe(false);
		expect(out.content).toHaveLength(1);
		expect(out.content[0].text).toContain('Overall Score');
		expect(out.structuredContent).toEqual({ score: 80 });
	});

	it('DROPS the comment for blackveil_dns_action on modern protocol (v1.4.0+ reads structuredContent; allowlist retired)', () => {
		const out = stripRedundantStructuredComment(make(), { clientType: 'blackveil_dns_action', protocolVersionHeader: '2025-06-18' });
		expect(hasComment(out)).toBe(false);
		expect(out.structuredContent).toEqual({ score: 80 });
		expect(STRUCTURED_COMMENT_LEGACY_CLIENTS.has('blackveil_dns_action')).toBe(false);
	});

	it('KEEPS the comment for blackveil_dns_action on the older 2025-03-26 protocol (action <= 1.3.0)', () => {
		const out = stripRedundantStructuredComment(make(), { clientType: 'blackveil_dns_action', protocolVersionHeader: '2025-03-26' });
		expect(hasComment(out)).toBe(true);
	});

	it('KEEPS the comment when the protocol header is absent (most clients omit it)', () => {
		expect(hasComment(stripRedundantStructuredComment(make(), { clientType: 'unknown', protocolVersionHeader: undefined }))).toBe(true);
	});

	it('DROPS the comment for bv_claude_dns_proxy regardless of protocol header (verified-safe positive drop)', () => {
		const out = stripRedundantStructuredComment(make(), { clientType: 'bv_claude_dns_proxy', protocolVersionHeader: undefined });
		expect(hasComment(out)).toBe(false);
		expect(out.structuredContent).toEqual({ score: 80 });
	});

	it('KEEPS the comment when the negotiated protocol predates structuredContent (2025-03-26)', () => {
		expect(hasComment(stripRedundantStructuredComment(make(), { clientType: 'unknown', protocolVersionHeader: '2025-03-26' }))).toBe(true);
	});

	it('does nothing (zero data loss) when there is no structuredContent to fall back to', () => {
		const noSc = { content: [{ type: 'text', text: COMMENT }] };
		const out = stripRedundantStructuredComment(noSc, { clientType: 'unknown', protocolVersionHeader: '2025-06-18' });
		expect(hasComment(out)).toBe(true);
		expect(out).toBe(noSc);
	});

	it('returns the same object reference when nothing is stripped (no needless clone)', () => {
		const r = make();
		expect(stripRedundantStructuredComment(r, { clientType: 'unknown', protocolVersionHeader: undefined })).toBe(r);
	});
});

describe('initialize protocolVersion negotiation (integration)', () => {
	beforeEach(async () => {
		resetAllRateLimits();
		resetSessions();
		resetLegacySseState();
		await resetQuotaCoordinatorState(env.QUOTA_COORDINATOR);
		await resetAllRateLimitsKv(env.RATE_LIMIT);
	});

	async function initialize(params: Record<string, unknown>): Promise<string> {
		const request = new Request<unknown, IncomingRequestCfProperties>('http://example.com/mcp', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params }),
		});
		const ctx = createExecutionContext();
		const response = await worker.fetch(request, env, ctx);
		await waitOnExecutionContext(ctx);
		expect(response.status).toBe(200);
		const body = (await response.json()) as { result: { protocolVersion: string } };
		return body.result.protocolVersion;
	}

	it('echoes 2025-03-26 when the client requests it', async () => {
		expect(await initialize({ protocolVersion: '2025-03-26' })).toBe('2025-03-26');
	});

	it('echoes 2025-06-18 when the client requests it', async () => {
		expect(await initialize({ protocolVersion: '2025-06-18' })).toBe('2025-06-18');
	});

	it('negotiates 2025-11-25 when the client requests it', async () => {
		expect(await initialize({ protocolVersion: '2025-11-25' })).toBe('2025-11-25');
	});

	it('returns the latest version when the client omits protocolVersion', async () => {
		expect(await initialize({})).toBe('2025-11-25');
	});

	it('returns the latest version when the client requests an unsupported version', async () => {
		expect(await initialize({ protocolVersion: '2024-11-05' })).toBe('2025-11-25');
	});
});

describe('MCP-Protocol-Version request header', () => {
	beforeEach(async () => {
		resetAllRateLimits();
		resetSessions();
		resetLegacySseState();
		await resetQuotaCoordinatorState(env.QUOTA_COORDINATOR);
		await resetAllRateLimitsKv(env.RATE_LIMIT);
	});

	async function initSession(): Promise<string> {
		const request = new Request<unknown, IncomingRequestCfProperties>('http://example.com/mcp', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18' } }),
		});
		const ctx = createExecutionContext();
		const response = await worker.fetch(request, env, ctx);
		await waitOnExecutionContext(ctx);
		const sessionId = response.headers.get('mcp-session-id');
		expect(sessionId).toBeTruthy();
		return sessionId!;
	}

	async function toolsList(sessionId: string, protocolHeader?: string): Promise<number> {
		const headers: Record<string, string> = { 'Content-Type': 'application/json', 'Mcp-Session-Id': sessionId };
		if (protocolHeader !== undefined) headers['MCP-Protocol-Version'] = protocolHeader;
		const request = new Request<unknown, IncomingRequestCfProperties>('http://example.com/mcp', {
			method: 'POST',
			headers,
			body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }),
		});
		const ctx = createExecutionContext();
		const response = await worker.fetch(request, env, ctx);
		await waitOnExecutionContext(ctx);
		return response.status;
	}

	it('accepts a post-init request with a supported version header', async () => {
		expect(await toolsList(await initSession(), '2025-06-18')).toBe(200);
	});

	it('accepts a post-init request carrying the 2025-11-25 header', async () => {
		expect(await toolsList(await initSession(), '2025-11-25')).toBe(200);
	});

	it('accepts a post-init request with NO version header (most clients omit it)', async () => {
		expect(await toolsList(await initSession(), undefined)).toBe(200);
	});

	it('rejects a post-init request with an unsupported / invalid version header', async () => {
		expect(await toolsList(await initSession(), '2099-01-01')).toBe(400);
		expect(await toolsList(await initSession(), 'garbage')).toBe(400);
	});

	async function sessionRequest(method: 'GET' | 'DELETE', sessionId: string, version?: string): Promise<Response> {
		const headers: Record<string, string> = { 'Mcp-Session-Id': sessionId };
		if (method === 'GET') headers.Accept = 'text/event-stream';
		if (version !== undefined) headers['MCP-Protocol-Version'] = version;
		const ctx = createExecutionContext();
		const request = new Request<unknown, IncomingRequestCfProperties>('https://example.test/mcp', { method, headers });
		const response = await worker.fetch(request, env, ctx);
		await waitOnExecutionContext(ctx);
		return response;
	}

	it.each(['GET', 'DELETE'] as const)('rejects an unsupported version on %s without terminating the session', async (method) => {
		const sessionId = await initSession();
		const response = await sessionRequest(method, sessionId, '2099-01-01');
		try {
			expect(response.status).toBe(400);
			expect(response.headers.has('mcp-session-id')).toBe(false);
			expect(await response.json()).toEqual(unsupportedProtocolVersionError(null, '2099-01-01'));
		} finally {
			if (!response.bodyUsed) await response.body?.cancel();
		}
		expect(await toolsList(sessionId, '2025-06-18')).toBe(200);
	});

	it.each(['2025-06-18', undefined])('preserves stream and termination semantics with version %s', async (version) => {
		const sessionId = await initSession();
		const stream = await sessionRequest('GET', sessionId, version);
		try {
			expect(stream.status).toBe(200);
			expect(stream.headers.get('content-type')).toContain('text/event-stream');
			expect(stream.headers.get('mcp-session-id')).toBe(sessionId);
		} finally {
			await stream.body?.cancel();
		}
		expect((await sessionRequest('DELETE', sessionId, version)).status).toBe(204);
		expect(await toolsList(sessionId, version)).toBe(404);
	});

	it('names the rejected value and the supported versions, echoes the request id, and keeps code -32600', async () => {
		const sessionId = await initSession();
		const request = new Request<unknown, IncomingRequestCfProperties>('http://example.com/mcp', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json', 'Mcp-Session-Id': sessionId, 'MCP-Protocol-Version': '2099-01-01' },
			body: JSON.stringify({ jsonrpc: '2.0', id: 'req-7', method: 'tools/list' }),
		});
		const ctx = createExecutionContext();
		const response = await worker.fetch(request, env, ctx);
		await waitOnExecutionContext(ctx);
		expect(response.status).toBe(400);
		const body = (await response.json()) as { id: unknown; error: { code: number; message: string; data?: unknown } };
		expect(body.id).toBe('req-7');
		// -32600 exactly: a header-negotiating client falls back to initialize on this code.
		expect(body.error.code).toBe(-32600);
		// Allowlisted client-visible prefix, and the established phrase kept.
		expect(body.error.message.startsWith('Invalid')).toBe(true);
		expect(body.error.message).toContain('Unsupported MCP-Protocol-Version header');
		expect(body.error.message).toContain('2099-01-01');
		for (const version of SUPPORTED_PROTOCOL_VERSIONS) expect(body.error.message).toContain(version);
		// No error.data: a `supported` list is the shape of a newer-revision error and would defeat the fallback.
		expect(body.error.data).toBeUndefined();
	});

	it('answers a batch with id null, since no single id applies', () => {
		const error = unsupportedProtocolVersionError(undefined, 'x');
		expect(error.id).toBeNull();
		expect(unsupportedProtocolVersionError({ bad: true }, 'x').id).toBeNull();
		expect(unsupportedProtocolVersionError(3, 'x').id).toBe(3);
	});

	it('echoes only printable ASCII from the header, capped in length', () => {
		const error = unsupportedProtocolVersionError(1, `2099\u0007-01-01${'x'.repeat(200)}`);
		const echoed = /header: "([^"]*)"/.exec(error.error.message)?.[1] ?? '';
		expect(echoed.length).toBe(64);
		expect(echoed.startsWith('2099?-01-01')).toBe(true);
	});
});

describe('redundant STRUCTURED_RESULT comment stripping (#363 follow-up, end-to-end)', () => {
	beforeEach(async () => {
		resetAllRateLimits();
		resetSessions();
		resetLegacySseState();
		await resetQuotaCoordinatorState(env.QUOTA_COORDINATOR);
		await resetAllRateLimitsKv(env.RATE_LIMIT);
	});

	async function initSession(): Promise<string> {
		const request = new Request<unknown, IncomingRequestCfProperties>('http://example.com/mcp', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18' } }),
		});
		const ctx = createExecutionContext();
		const response = await worker.fetch(request, env, ctx);
		await waitOnExecutionContext(ctx);
		return response.headers.get('mcp-session-id')!;
	}

	// explain_finding needs no network and returns structuredContent, so it emits the comment in `full` format.
	async function explainFinding(sessionId: string, opts: { protocolHeader?: string; userAgent?: string }): Promise<{ hasComment: boolean; hasStructured: boolean }> {
		const headers: Record<string, string> = { 'Content-Type': 'application/json', Accept: 'application/json', 'Mcp-Session-Id': sessionId };
		if (opts.protocolHeader !== undefined) headers['MCP-Protocol-Version'] = opts.protocolHeader;
		if (opts.userAgent !== undefined) headers['User-Agent'] = opts.userAgent;
		const request = new Request<unknown, IncomingRequestCfProperties>('http://example.com/mcp', {
			method: 'POST',
			headers,
			body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'explain_finding', arguments: { checkType: 'SPF', status: 'high' } } }),
		});
		const ctx = createExecutionContext();
		const response = await worker.fetch(request, env, ctx);
		await waitOnExecutionContext(ctx);
		expect(response.status).toBe(200);
		const body = (await response.json()) as { result: { content: Array<{ text: string }>; structuredContent?: unknown } };
		return {
			hasComment: body.result.content.some((c) => c.text.includes('STRUCTURED_RESULT')),
			hasStructured: body.result.structuredContent !== undefined,
		};
	}

	it('drops the comment for a generic client on protocol 2025-06-18, keeping structuredContent', async () => {
		const out = await explainFinding(await initSession(), { protocolHeader: '2025-06-18' });
		expect(out.hasComment).toBe(false);
		expect(out.hasStructured).toBe(true);
	});

	it('keeps the comment when no MCP-Protocol-Version header is sent', async () => {
		const out = await explainFinding(await initSession(), { protocolHeader: undefined });
		expect(out.hasComment).toBe(true);
		expect(out.hasStructured).toBe(true);
	});

	it('drops the comment for blackveil-dns-action >= 1.4.0 (protocol 2025-06-18, reads structuredContent)', async () => {
		const out = await explainFinding(await initSession(), { protocolHeader: '2025-06-18', userAgent: 'blackveil-dns-action/1.4.0' });
		expect(out.hasComment).toBe(false);
		expect(out.hasStructured).toBe(true);
	});

	it('keeps the comment for blackveil-dns-action <= 1.3.0 (protocol 2025-03-26, comment parser)', async () => {
		const out = await explainFinding(await initSession(), { protocolHeader: '2025-03-26', userAgent: 'blackveil-dns-action/1.3.0' });
		expect(out.hasComment).toBe(true);
	});

	it('drops the comment for the bv_claude_dns_proxy client even with no protocol header (verified-safe)', async () => {
		const out = await explainFinding(await initSession(), { protocolHeader: undefined, userAgent: 'bv-claude-dns-proxy/1.0' });
		expect(out.hasComment).toBe(false);
		expect(out.hasStructured).toBe(true);
	});

	it('keeps the comment for the older 2025-03-26 protocol (predates structuredContent)', async () => {
		const out = await explainFinding(await initSession(), { protocolHeader: '2025-03-26' });
		expect(out.hasComment).toBe(true);
	});
});
