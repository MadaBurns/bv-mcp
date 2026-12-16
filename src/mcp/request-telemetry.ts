// SPDX-License-Identifier: BUSL-1.1

/** Request analytics and fuzz-event telemetry, split out of execute.ts (no behaviour change). */

import { classifyError as classifyFuzzError } from '../lib/fuzzing-detector';
import { recordEvent as recordFuzzCounter } from '../lib/fuzzing-counter';
import type { McpRequestOutcome } from '../lib/analytics';
import type { DispatchMcpMethodResult } from './dispatch';
import type { ExecuteMcpRequestOptions } from './execute';

// Successful envelopes and notifications reserve double2 = 0. Every error
// envelope must supply its wire code, including rejections before dispatch.
type NoRpcError = 'rpc_ok' | 'notification' | 'tool_ok' | 'tool_error';
type RequestOutcomeArgs =
	[outcome: NoRpcError] | [outcome: Exclude<McpRequestOutcome, NoRpcError>, error: { code: number; message?: string; httpStatus?: number }];

export function emitRequestAnalytics(options: ExecuteMcpRequestOptions, method: string, ...[outcome, error]: RequestOutcomeArgs): void {
	// The existing status and JSON-RPC columns describe the envelope. A tool can
	// return isError inside a successful envelope, and notifications never ran a tool.
	const hasJsonRpcError = error !== undefined;
	const status = hasJsonRpcError ? 'error' : 'ok';
	options.analytics?.emitRequestEvent({
		outcome,
		method,
		status,
		durationMs: Date.now() - options.startTime,
		isAuthenticated: options.isAuthenticated,
		hasJsonRpcError,
		jsonRpcErrorCode: error?.code,
		transport: options.responseTransport,
		country: options.country,
		clientType: options.clientType as import('../lib/client-detection').McpClientType,
		authTier: options.authTier,
		sessionHash: options.sessionHash,
		keyHash: options.analyticsKeyHash,
		ipHash: options.ipHash,
		colo: options.colo,
	});

	// Fuzzing-detection: record an event if the error matches a known fuzz pattern.
	// Best-effort and non-blocking — see docs/plans/2026-05-07-fuzzing-detection-tdd-plan.md.
	// Code-only gate rejections are for analytics. Keep the same dispatch and
	// HTTP auth inputs to the fuzz counter as before.
	if (options.rateLimitKv && error && (error.message !== undefined || error.httpStatus !== undefined)) {
		void recordFuzzEvent(options, method, error.code, error.message, error.httpStatus);
	}
}

/** Shared by ordinary and streaming completions. Return the access-log status. */
export function emitDispatchOutcome(
	options: ExecuteMcpRequestOptions,
	method: string,
	payload: DispatchMcpMethodResult['payload'],
): 'pass' | 'error' {
	if ('error' in payload) {
		emitRequestAnalytics(options, method, 'rpc_error', payload.error);
		return 'error';
	}
	if (method !== 'tools/call') {
		emitRequestAnalytics(options, method, 'rpc_ok');
		return 'pass';
	}
	const result = payload.result;
	const failed = typeof result === 'object' && result !== null && 'isError' in result && result.isError === true;
	emitRequestAnalytics(options, method, failed ? 'tool_error' : 'tool_ok');
	if (failed) recordMcpToolErrorIfUnknownTool(options, method, payload);
	return failed ? 'error' : 'pass';
}

export async function recordFuzzEvent(
	options: ExecuteMcpRequestOptions,
	method: string,
	jsonRpcErrorCode: number | undefined,
	jsonRpcErrorDescription: string | undefined,
	httpStatus: number | undefined,
): Promise<void> {
	// Newer MCP clients open every connection with server/discover, which the revisions this server
	// speaks answer with "Method not found". That is a routine probe, not a fuzzing signal.
	if (method === 'server/discover') return;
	const dispatchPath = method === 'tools/call' ? 'tools/call' : 'dispatch';
	const kind = classifyFuzzError({
		jsonRpcCode: jsonRpcErrorCode,
		dispatchPath,
		description: jsonRpcErrorDescription,
		// auth_fail is classified from the HTTP status alone (auth fails outside JSON-RPC framing).
		httpStatus,
	});
	if (!kind) return;
	// Principal selection: keyHash for authenticated, ipHash for anonymous.
	const principalId = options.keyHash ?? options.ipHash;
	if (!principalId) return;
	const recordPromise = recordFuzzCounter(options.rateLimitKv!, principalId, kind, Math.floor(Date.now() / 1000));
	if (options.waitUntil) options.waitUntil(recordPromise);
	else await recordPromise.catch(() => undefined);
}

/**
 * MCP `tools/call` errors come back as `{ result: { isError: true, content: [...] } }`,
 * not as JSON-RPC `-32601`. We detect the unknown-tool flavour by inspecting the
 * content text and feed it into the same fuzz counter as JSON-RPC -32601s.
 */
export function recordMcpToolErrorIfUnknownTool(options: ExecuteMcpRequestOptions, method: string, payload: unknown): void {
	if (method !== 'tools/call') return;
	if (!options.rateLimitKv) return;
	const principalId = options.keyHash ?? options.ipHash;
	if (!principalId) return;
	const result = (payload as { result?: { isError?: boolean; content?: { text?: string }[] } })?.result;
	if (!result?.isError) return;
	const text = result.content?.[0]?.text ?? '';
	if (!text.includes('Unknown tool:')) return;
	const recordPromise = recordFuzzCounter(options.rateLimitKv, principalId, 'unknown_tool', Math.floor(Date.now() / 1000));
	if (options.waitUntil) options.waitUntil(recordPromise);
	else void recordPromise.catch(() => undefined);
}
