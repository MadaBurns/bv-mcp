// SPDX-License-Identifier: BUSL-1.1

import type { Context } from 'hono';
import type { AppEnv } from '../index';
import { createAnalyticsClient, hashForAnalytics, hashIpForAnalytics, mcpMethodLabel } from '../lib/analytics';
import { parseAnalyticsPiiLevel } from '../lib/analytics-pii';
import { BOUND_DOOR_SOURCE, isBoundDoorRequest } from '../lib/bound-door';
import { keylessDoorCaller } from '../lib/keyless-door';
import { buildBrandTierLookups } from '../lib/brand-tier-lookups';
import { detectMcpClient } from '../lib/client-detection';
import { resolveClientIpFromHeaders, resolveClientIpFromRequestHeaders } from '../lib/client-ip';
import {
	isContractFlagGateEnabled,
	m365ProxyBindings,
	parseCacheTtl,
	parseGlobalDailyLimit,
	parsePerCheckTimeout,
	parseScanTimeout,
	tlsProbeBindings,
} from '../lib/config';
import { JSON_RPC_ERRORS, jsonRpcError, type JsonRpcRequest } from '../lib/json-rpc';
import { logEvent } from '../lib/log';
import { resolveAccumulatorShardModeFromEnv } from '../lib/profile-accumulator';
import { parseScoringConfigCached } from '../lib/scoring-config';
import { SERVER_VERSION } from '../lib/server-version';
import { acceptsSSE, prefersSSE, sseErrorResponse } from '../lib/sse';
import type { TierAuthResult } from '../lib/tier-auth';
import { resolveWatchWebhookSigningSecret } from '../lib/watch-webhook-signing';
import { parseWebPostureEnabled } from '../tools/scan/web-posture';
import { ctSourceOptions, resolveQuotaShardRouting, resolveTypesafeApiKey as typesafeApiKey } from '../worker/runtime-config';
import { classifyProtocolVersionHeader, labelRejectedProtocolVersion, unsupportedProtocolVersionError } from './dispatch';
import { executeMcpRequest, type ExecuteMcpRequestOptions, type ProcessedRequestResult } from './execute';
import { isHandshakeFallbackProbe, normalizeHeaders } from './request';
import { resolveToolProfile } from './tool-profile';

/** Stream setup and session termination have no JSON-RPC method. Browser
 * navigations often accept wildcards too. This label is for counting only. */
export function sessionControlLabel(request: Request): 'GET' | 'DELETE' | undefined {
	if (request.method === 'DELETE') return 'DELETE';
	if (request.method !== 'GET' || request.headers.get('sec-fetch-mode') === 'navigate') return;
	return acceptsSSE(request.headers.get('accept') ?? undefined) ? 'GET' : undefined;
}

// Initialize negotiates the version itself. Every other Streamable HTTP request
// must reject an unsupported header before opening a stream or terminating a session.
export function rejectUnsupportedVersion(c: Context<AppEnv>, body?: JsonRpcRequest | unknown[]): Response | undefined {
	const single = Array.isArray(body) ? undefined : body;
	const version = c.req.header('mcp-protocol-version');
	if (single?.method === 'initialize' || classifyProtocolVersionHeader(version) !== 'unsupported') return;

	const protocolVersion = labelRejectedProtocolVersion(version);
	// A client may try tools/list before initialize. Offer the same recovery
	// guidance, but only a genuine discovery probe is routine negotiation.
	const handshakeFallback = protocolVersion === '2026-07-28' && isHandshakeFallbackProbe(single, c.req.raw.headers);
	const discoveryFallback = handshakeFallback && single?.method === 'server/discover';
	c.set('mcpHttpFailure', 'protocol_unsupported');
	c.set('mcpRejectedProtocolVersion', protocolVersion);
	const ip = resolveClientIpFromRequestHeaders(c.req.raw.headers);
	logEvent({
		timestamp: new Date().toISOString(),
		severity: discoveryFallback ? 'info' : 'warn',
		category: 'protocol',
		result: discoveryFallback ? 'discovery_fallback' : 'Unsupported MCP-Protocol-Version header rejected',
		details: { method: body ? mcpMethodLabel(body) : c.req.method, protocolVersion },
		ipHash: ip !== 'unknown' ? hashIpForAnalytics(ip) : undefined,
	});
	const error = unsupportedProtocolVersionError(single?.id, version, handshakeFallback);
	const accept = c.req.header('accept');
	// Clients inspect the 400 body before selecting the handshake. Prefer a
	// directly parseable error when JSON is explicitly offered alongside SSE.
	if (handshakeFallback && !prefersSSE(accept, true)) {
		return Response.json(error, { status: 400 });
	}
	return body ? sseErrorResponse(error, 400, accept) : Response.json(error, { status: 400 });
}

let hasLoggedAnalyticsBindingStatus = false;

function logAnalyticsBindingStatus(enabled: boolean): void {
	if (hasLoggedAnalyticsBindingStatus) return;
	hasLoggedAnalyticsBindingStatus = true;
	logEvent({
		timestamp: new Date().toISOString(),
		category: 'analytics',
		result: enabled ? 'enabled' : 'disabled',
		severity: enabled ? 'info' : 'warn',
		details: {
			message: enabled ? 'Analytics Engine binding detected' : 'Analytics Engine binding missing; telemetry emits are no-op',
		},
	});
}

/**
 * F2 — mint a server-generated correlation id for an inbound request. Prefers
 * Cloudflare's `cf-ray` (the edge request id) when present so the bv-mcp trace
 * stitches against CF's own logs, otherwise falls back to a fresh
 * `crypto.randomUUID()`. This is the single per-request id threaded through
 * `ExecuteMcpRequestOptions.correlationId` into every `logEvent` on the path —
 * distinct from the client-chosen JSON-RPC id.
 */
export function makeCorrelationId(headers: Headers): string {
	const cfRay = headers.get('cf-ray');
	if (cfRay && /^[a-zA-Z0-9-]{1,64}$/.test(cfRay)) return cfRay;
	return crypto.randomUUID();
}

export function resolveM365PrincipalIdentity(
	tierAuthResult: TierAuthResult,
): import('../tools/m365/proxy').M365PrincipalIdentity | undefined {
	if (!tierAuthResult.authenticated) return undefined;
	if (tierAuthResult.oauthTenantId && tierAuthResult.keyHash) {
		return {
			kind: 'oauth_tenant',
			tenantId: tierAuthResult.oauthTenantId,
			principalId: tierAuthResult.keyHash,
		};
	}
	if (tierAuthResult.credentialHash) {
		return { kind: 'api_key', credentialHash: tierAuthResult.credentialHash };
	}
	return undefined;
}

// Authentication middleware has already read and parsed the bounded body. Share
// request timing and correlation across every message, including a one-item batch.
export function startHttpRequest(c: Context<AppEnv>) {
	const startTime = Date.now();
	const correlationId = makeCorrelationId(c.req.raw.headers);
	const baseAnalytics = createAnalyticsClient(c.env.MCP_ANALYTICS);
	// Tell the HTTP failure emitter that this request already has a request row (any message of a batch).
	const analytics: typeof baseAnalytics = {
		...baseAnalytics,
		emitRequestEvent: (event) => {
			c.set('mcpRequestRowWritten', true);
			baseAnalytics.emitRequestEvent(event);
		},
	};
	logAnalyticsBindingStatus(analytics.enabled);
	const body = c.get('mcpParsedBody');
	return {
		startTime,
		correlationId,
		analytics,
		body,
		entries: Array.isArray(body) ? body : [body],
		headersLc: normalizeHeaders(c.req.raw.headers),
		isAuthenticated: c.get('isAuthenticated'),
		tierAuthResult: c.get('tierAuthResult'),
	};
}

type HttpTransport = { kind: 'streamable' } | { kind: 'legacy'; sessionId: string };
type HttpExecutionOptions = Omit<ExecuteMcpRequestOptions, 'body'>;

/** Construct shared bindings once per HTTP request, after the route's pre-dispatch checks. */
export function buildHttpExecutionOptions(
	c: Context<AppEnv>,
	request: ReturnType<typeof startHttpRequest>,
	transport: HttpTransport,
	unauthChallenge: string | undefined,
): HttpExecutionOptions {
	const { startTime, correlationId, analytics, body, entries, headersLc, isAuthenticated, tierAuthResult } = request;
	const sessionId = transport.kind === 'legacy' ? transport.sessionId : headersLc['mcp-session-id'];
	const ip = resolveClientIpFromHeaders(headersLc);
	const ipHash = ip !== 'unknown' ? hashIpForAnalytics(ip) : undefined;
	const keyHash = tierAuthResult.keyHash;
	const cfProps = c.req.raw.cf as IncomingRequestCfProperties | undefined;
	const batchMode = Array.isArray(body);
	const common = {
		batchMode,
		batchSize: entries.length,
		startTime,
		correlationId,
		ip,
		isAuthenticated,
		tierAuthResult,
		userAgent: headersLc['user-agent'],
		sessionId,
		existingSessionId: sessionId,
		serverVersion: SERVER_VERSION,
		rateLimitKv: c.env.RATE_LIMIT,
		quotaCoordinator: c.env.QUOTA_COORDINATOR,
		quotaShardRouting: resolveQuotaShardRouting(c.env),
		globalDailyLimit: parseGlobalDailyLimit(c.env.GLOBAL_DAILY_TOOL_LIMIT),
		contractFlagGateEnabled: isContractFlagGateEnabled(c.env.ENFORCE_CONTRACT_FLAG_GATE),
		sessionStore: c.env.SESSION_STORE,
		scanCache: c.env.SCAN_CACHE,
		providerSignaturesUrl: c.env.PROVIDER_SIGNATURES_URL,
		providerSignaturesAllowedHosts: c.env.PROVIDER_SIGNATURES_ALLOWED_HOSTS,
		providerSignaturesSha256: c.env.PROVIDER_SIGNATURES_SHA256,
		analytics,
		profileAccumulator: c.env.PROFILE_ACCUMULATOR,
		profileAccumulatorShardMode: resolveAccumulatorShardModeFromEnv(c.env.PROFILE_ACCUMULATOR_SHARDING),
		intelligenceDb: c.env.INTELLIGENCE_DB,
		ipEncryptionKey: c.env.MCP_ACCESS_LOG_IP_ENCRYPTION_KEY,
		ipEncryptionKeyVersion: c.env.MCP_ACCESS_LOG_IP_KEY_VERSION,
		waitUntil: (promise: Promise<unknown>) => c.executionCtx.waitUntil(promise),
		scoringConfig: parseScoringConfigCached(c.env.SCORING_CONFIG),
		cacheTtlSeconds: parseCacheTtl(c.env.CACHE_TTL_SECONDS),
		scanTimeoutMs: parseScanTimeout(c.env.SCAN_TIMEOUT_MS),
		perCheckTimeoutMs: parsePerCheckTimeout(c.env.PER_CHECK_TIMEOUT_MS),
		webPostureEnabled: parseWebPostureEnabled(c.env.WEB_POSTURE_ENABLED),
		secondaryDohEndpoint: c.env.BV_DOH_ENDPOINT,
		secondaryDohToken: c.env.BV_DOH_TOKEN,
		...ctSourceOptions(c.env),
		typesafeApiKey: typesafeApiKey(c.env),
		whoisBinding: c.env.BV_WHOIS,
		reconBinding: c.env.BV_RECON,
		reconAuthToken: c.env.BV_RECON_KEY,
		...tlsProbeBindings(c.env),
		...m365ProxyBindings(c.env),
		bvWebBenchmark: c.env.BV_WEB,
		bvWebBenchmarkAuthToken: c.env.BV_WEB_INTERNAL_KEY,
		infraProbe: c.env.BV_INFRA_PROBE,
		brandAuditDb: c.env.BRAND_AUDIT_DB,
		watchWebhookSigningSecret: resolveWatchWebhookSigningSecret(c.env),
		brandAuditQueue: c.env.BRAND_AUDIT_QUEUE,
		asyncBatchQueue: c.env.ASYNC_BATCH_QUEUE,
		asyncBatchKv: c.env.SCAN_CACHE,
		brandReportsR2: c.env.BRAND_REPORTS,
		publicOrigin: new URL(c.req.url).origin,
		unauthChallenge,
		browserRenderer: c.env.BV_BROWSER_RENDERER,
		discoveryModeDefault: c.env.BRAND_AUDIT_DISCOVERY_MODE_DEFAULT,
		...buildBrandTierLookups(c.env),
		principalId: keyHash ?? ipHash,
		// Prefer Cloudflare's edge metadata over the fallback header.
		country: cfProps?.country ?? headersLc['cf-ipcountry'] ?? 'unknown',
		clientType: detectMcpClient(headersLc['user-agent']),
		authTier: tierAuthResult.authenticated ? (tierAuthResult.tier ?? 'free') : 'anon',
		keyHash,
		analyticsKeyHash: keyHash?.slice(0, 16),
		m365Identity: resolveM365PrincipalIdentity(tierAuthResult),
		sessionHash: sessionId ? hashForAnalytics(sessionId) : 'none',
		ipHash,
		region: cfProps?.region ?? undefined,
		city: cfProps?.city ?? undefined,
		latitude: cfProps?.latitude ?? undefined,
		longitude: cfProps?.longitude ?? undefined,
		asn: typeof cfProps?.asn === 'number' ? cfProps.asn : undefined,
		asOrg: cfProps?.asOrganization ?? undefined,
		analyticsQueue: c.env.MCP_ANALYTICS_QUEUE,
		analyticsPiiLevel: parseAnalyticsPiiLevel(c.env.ANALYTICS_PII_LEVEL),
		rollupInternal: c.env.ANALYTICS_ROLLUP_INTERNAL === 'true',
	} satisfies Partial<HttpExecutionOptions>;

	if (transport.kind === 'legacy') {
		// /mcp/messages has already validated the URL session and its live SSE stream.
		return {
			...common,
			allowStreaming: false,
			responseTransport: 'sse',
			validateSession: false,
			createSessionOnInitialize: false,
		};
	}

	const accept = headersLc['accept'];
	return {
		...common,
		allowStreaming: !batchMode,
		responseTransport: prefersSSE(accept) ? 'sse' : 'json',
		accept,
		// Only the named entry point can mark a request as bound, never an HTTP header.
		source: isBoundDoorRequest(c.req.raw) ? BOUND_DOOR_SOURCE : undefined,
		callerName: keylessDoorCaller(c.req.raw),
		validateSession: true,
		createSessionOnInitialize: true,
		toolProfile: resolveToolProfile(c.req.query('tool_profile')),
		protocolVersionHeader: headersLc['mcp-protocol-version'],
		colo: cfProps?.colo ?? 'unknown',
	};
}

/** Isolate each message's execution options, including malformed entries in a mixed batch. */
export async function executeHttpMessage(options: HttpExecutionOptions, entry: unknown): Promise<ProcessedRequestResult> {
	if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
		return {
			kind: 'response',
			payload: jsonRpcError(null, JSON_RPC_ERRORS.INVALID_REQUEST, 'Invalid JSON-RPC 2.0 request'),
			headers: {},
			httpStatus: 400,
			useErrorEnvelope: true,
		};
	}

	return executeMcpRequest({ ...options, body: entry as JsonRpcRequest });
}
