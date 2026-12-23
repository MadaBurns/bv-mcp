// SPDX-License-Identifier: BUSL-1.1

/** Gate / quota denial response builders, split out of execute.ts (no behaviour change). */

import type { ToolDailyRateLimitResult } from '../lib/rate-limiter';
import { jsonRpcError, JSON_RPC_ERRORS } from '../lib/json-rpc';
import { buildUpgradeData, type McpApiKeyTier } from '../lib/config';
import { jsonRpcSuccess } from '../lib/json-rpc';
import { mcpError } from '../handlers/tool-formatters';
import type { JsonRpcRequest } from '../lib/json-rpc';
import type { ExecuteMcpRequestOptions, ProcessedRequestResult } from './execute';
import { recordMcpAccessLog } from './access-log';
import { emitRequestAnalytics, recordMcpToolErrorIfUnknownTool } from './request-telemetry';
import { buildUnknownToolMessage } from '../lib/tool-suggestion';

/**
 * Reject an UNAUTHENTICATED tools/call for an auth-required tool (identity_secops
 * M365 reads) before dispatch. Returns HTTP 401 with the JSON-RPC UNAUTHORIZED
 * code and an allowlisted ("Invalid") message prefix so sanitizeErrorMessage
 * passes it through unchanged. Prevents an anon → bv-web-internal trust-boundary
 * breach (the proxy would otherwise carry the trusted internal bearer).
 */
export function buildAuthRequiredResponse(
	id: JsonRpcRequest['id'],
	toolName: string,
	method: string,
	options: ExecuteMcpRequestOptions,
	eventId: string | undefined,
	accessLogInput: { toolName: string; domain: string; method: string } | undefined,
): Extract<ProcessedRequestResult, { kind: 'response' }> {
	options.analytics?.emitRateLimitEvent({
		limitType: 'gated_tool',
		toolName,
		limit: 0,
		remaining: 0,
		country: options.country,
		authTier: options.authTier ?? 'anon',
	});
	const payload = jsonRpcError(
		id,
		JSON_RPC_ERRORS.UNAUTHORIZED,
		`Invalid request: ${toolName} requires authentication. Provide a valid API key (Authorization: Bearer …).`,
	);
	// 401: thread the HTTP status so the fuzz counter can classify it as `auth_fail`.
	emitRequestAnalytics(options, method, 'auth_required', { code: payload.error.code, httpStatus: 401 });
	if (accessLogInput) {
		recordMcpAccessLog(options, { ...accessLogInput, rateLimited: false, status: 'auth_required' });
	}
	return {
		kind: 'response',
		payload,
		headers: options.unauthChallenge ? { 'www-authenticate': options.unauthChallenge } : {},
		httpStatus: 401,
		useErrorEnvelope: true,
		eventId,
	};
}

/** An authenticated key's tier daily counter that denied the call. */
export interface TierQuotaDenial {
	tier: McpApiKeyTier;
	/** The tool name for the per-tool counter, or AGGREGATE_QUOTA_COUNTER for the per-key total. */
	counter: string;
	limit: number;
	result: ToolDailyRateLimitResult;
	message: string;
}

/**
 * HTTP 429 for an authenticated key that exhausted a tier daily quota (per-tool or
 * the per-key total across all tools). `headers` already carry the x-quota-*
 * values for the counter that denied.
 */
export function buildTierQuotaExceededResponse(
	id: JsonRpcRequest['id'],
	denial: TierQuotaDenial,
	method: string,
	options: ExecuteMcpRequestOptions,
	headers: Record<string, string>,
	eventId: string | undefined,
	accessLogInput: { toolName: string; domain: string; method: string } | undefined,
): Extract<ProcessedRequestResult, { kind: 'response' }> {
	const responseHeaders = { ...headers };
	if (denial.result.retryAfterMs !== undefined) {
		responseHeaders['retry-after'] = String(Math.ceil(denial.result.retryAfterMs / 1000));
	}
	options.analytics?.emitRateLimitEvent({
		limitType: 'daily_tool',
		toolName: denial.counter,
		limit: denial.limit,
		remaining: denial.result.remaining,
		country: options.country,
		authTier: denial.tier,
	});
	const payload = jsonRpcError(id, JSON_RPC_ERRORS.RATE_LIMITED, denial.message);
	return buildToolRateLimitResponse(options, method, payload, responseHeaders, eventId, accessLogInput);
}

/** All tool quota gates report the same envelope they return to the client. */
export function buildToolRateLimitResponse(
	options: ExecuteMcpRequestOptions,
	method: string,
	payload: ReturnType<typeof jsonRpcError>,
	headers: Record<string, string>,
	eventId: string | undefined,
	accessLogInput: { toolName: string; domain: string; method: string } | undefined,
): Extract<ProcessedRequestResult, { kind: 'response' }> {
	emitRequestAnalytics(options, method, 'rate_limited', { code: payload.error.code });
	if (accessLogInput) {
		recordMcpAccessLog(options, { ...accessLogInput, rateLimited: true, status: 'unknown' });
	}
	return {
		kind: 'response',
		payload,
		headers,
		httpStatus: 429,
		useErrorEnvelope: true,
		eventId,
	};
}

export function buildGatedToolResponse(
	id: JsonRpcRequest['id'],
	toolName: string,
	method: string,
	options: ExecuteMcpRequestOptions,
	eventId: string | undefined,
	accessLogInput: { toolName: string; domain: string; method: string } | undefined,
	challenge?: string,
	requirement: 'paid_only' | 'account' = 'paid_only',
): Extract<ProcessedRequestResult, { kind: 'response' }> {
	options.analytics?.emitRateLimitEvent({
		limitType: 'gated_tool',
		toolName,
		limit: 0,
		remaining: 0,
		country: options.country,
		authTier: options.authTier ?? 'anon',
	});
	// An unauthenticated caller with an OAuth challenge gets 401: thread it to analytics so the
	// fuzz counter classifies it as `auth_fail`, as buildAuthRequiredResponse does.
	const httpStatus = challenge ? 401 : 403;
	const outcome = challenge ? 'auth_required' : 'forbidden';
	// A zero allowance for this caller does not imply a specific paid tier. Other
	// credentials can carry a nonzero allowance for the same job reader.
	const accessMessage = challenge
		? `Sign in through your connector to use ${toolName} with an eligible account. Retry only after sign-in completes.`
		: `Access denied. ${toolName} requires an eligible account.`;
	const payload =
		requirement === 'account' ? jsonRpcError(id, JSON_RPC_ERRORS.UNAUTHORIZED, accessMessage) : paidToolError(id, toolName, challenge);
	emitRequestAnalytics(options, method, outcome, { code: payload.error.code, httpStatus });
	if (accessLogInput) {
		recordMcpAccessLog(options, { ...accessLogInput, rateLimited: false, status: outcome });
	}
	return {
		kind: 'response',
		payload,
		headers: challenge ? { 'www-authenticate': challenge } : {},
		httpStatus,
		useErrorEnvelope: true,
		eventId,
	};
}

function paidToolError(id: JsonRpcRequest['id'], toolName: string, challenge?: string) {
	// Price-free human message + a structured `data.upgrade` affordance carrying the
	// channel (self_serve vs vetted sales) and its URL. Enumerating recon/OSINT tools
	// route to SALES so a paid plan alone never silently unlocks the enumeration
	// surface; a small curated set (SELF_SERVE_UPGRADE_TOOLS) routes to self-serve.
	// Keeping price/URL out of the prose and in `data` lets the copy stay stable while
	// the operator owns the destination URLs (PUBLIC-SURFACE).
	const upgradeData = buildUpgradeData(toolName);
	// A challenge says nothing about the user's plan. Keep the established code and
	// upgrade fields, but lead with sign-in even for clients rendering only the CTA.
	let message: string;
	if (challenge) {
		upgradeData.upgrade.cta = `Sign in through your connector to use ${toolName} with an eligible account (${upgradeData.upgrade.tier_required} tier or higher).`;
		message = `${upgradeData.upgrade.cta} Retry only after sign-in completes.`;
	} else {
		message =
			upgradeData.upgrade.channel === 'self_serve'
				? `Upgrade required: ${toolName} requires a paid plan.`
				: `Upgrade required: ${toolName} is available on a vetted ${upgradeData.upgrade.tier_required === 'enterprise' ? 'enterprise ' : ''}plan — contact us to enable it.`;
	}
	return jsonRpcError(id, JSON_RPC_ERRORS.UPGRADE_REQUIRED, message, upgradeData);
}

/**
 * Reject a PUBLIC `/mcp` tools/call for an INTERNAL-ONLY tool (e.g. map_registrar_products).
 *
 * Returns the SAME unknown-tool result a nonexistent tool name produces via the
 * dispatch path (handlers/direct-dispatch.ts `default` case) — a JSON-RPC success wrapping a
 * countless tool-error result (no tool count that would hint a hidden tool) — so the
 * tool's existence is NOT leaked on the public surface and no 403/UPGRADE_REQUIRED is
 * emitted. executeMcpRequest is the public path only; the internal path
 * (src/internal.ts → handleToolsCall) bypasses this and remains fully callable,
 * as does the direct FUNCTION call from prioritize_portfolio_leads.
 */
export function buildInternalOnlyToolResponse(
	id: JsonRpcRequest['id'],
	toolName: string,
	method: string,
	options: ExecuteMcpRequestOptions,
	eventId: string | undefined,
	accessLogInput: { toolName: string; domain: string; method: string } | undefined,
): Extract<ProcessedRequestResult, { kind: 'response' }> {
	// Byte-identical to the genuine unknown-tool wire payload (same countless message
	// as handlers/direct-dispatch.ts), so an internal-only tool is indistinguishable from a
	// nonexistent one — and neither response reveals a tool count that would hint a
	// hidden tool exists (public tools/list = TOOLS.length − INTERNAL_ONLY_TOOLS.size).
	const payload = jsonRpcSuccess(id, {
		content: [mcpError(buildUnknownToolMessage(toolName))],
		isError: true,
	});
	// Mirror the dispatch unknown-tool bookkeeping: not a JSON-RPC error (result.isError),
	// so request analytics logs 'ok' and the fuzz counter records an unknown_tool hit.
	emitRequestAnalytics(options, method, 'tool_error');
	recordMcpToolErrorIfUnknownTool(options, method, payload);
	if (accessLogInput) {
		recordMcpAccessLog(options, { ...accessLogInput, rateLimited: false, status: 'error' });
	}
	return {
		kind: 'response',
		payload,
		headers: {},
		httpStatus: 200,
		useErrorEnvelope: false,
		eventId,
	};
}
