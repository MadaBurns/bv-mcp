// SPDX-License-Identifier: BUSL-1.1

/**
 * Internal Service Binding Routes
 *
 * Provides a direct, low-overhead path to tool handlers for Cloudflare
 * service bindings (e.g., other Workers in the same account). Bypasses
 * all public-facing middleware: CORS, authentication, rate limiting,
 * session management, and JSON-RPC framing.
 *
 * **Security model:** Service binding requests are internal to the
 * Cloudflare network and never carry a `cf-connecting-ip` header.
 * The guard middleware rejects any request with that header, ensuring
 * this route is unreachable from the public internet.
 *
 * **Usage from a consuming Worker:**
 * ```typescript
 * // wrangler.jsonc — add service binding
 * // { "services": [{ "binding": "BV_MCP", "service": "bv-dns-security-mcp" }] }
 *
 * const response = await env.BV_MCP.fetch(
 *   new Request('https://internal/internal/tools/call', {
 *     method: 'POST',
 *     headers: { 'Content-Type': 'application/json' },
 *     body: JSON.stringify({ name: 'scan_domain', arguments: { domain: 'example.com' } }),
 *   })
 * );
 * const result = await response.json();
 * ```
 */

import { Hono } from 'hono';
import { z, ZodError } from 'zod';
import { logError, logEvent } from './lib/log';
import { tenantRoutes } from './tenants/routes';
import { ctSourceOptions, type CtSourceEnv } from './worker/runtime-config';
import { parseWebPostureEnabled } from './tools/scan/web-posture';
import { handleToolsCall, INTERNAL_BATCH_SAFE_TOOLS } from './handlers/tools';
import { isAuthorizedRequest } from './lib/auth';
import { BOUND_DOOR_SOURCE } from './lib/bound-door';
import { keylessDoorCaller } from './lib/keyless-door';
import { createAnalyticsClient } from './lib/analytics';
import { parseScoringConfigCached } from './lib/scoring-config';
import { buildBrandTierLookups } from './lib/brand-tier-lookups';
import {
	AGENT_CALLER_HEADER,
	evaluateToolPolicy,
	isAgentAllowedTool,
	isAgentCaller,
	isAllowedOAuthRedirectUri,
	isContractFlagGateEnabled,
	MAX_REQUEST_BODY_BYTES,
	OAUTH_CODE_TTL_SECONDS,
	parseCacheTtl,
	parsePerCheckTimeout,
	parseScanTimeout,
	type ToolPolicyBlock,
} from './lib/config';
import { declaredToolArgKeys, normalizeToolName } from './handlers/tool-args';
import { recordInternalAccessLog, extractAccessLogDomains } from './mcp/execute';
import { parseAnalyticsPiiLevel } from './lib/analytics-pii';
import { validateDomain, sanitizeDomain, validateOutboundUrl } from './lib/sanitize';
import { InternalToolCallSchema, BatchRequestSchema, CreateTrialKeyRequestSchema } from './schemas/internal';
import { InternalOAuthGrantRequestSchema } from './schemas/oauth';
import {
	EMA_SELF_SERVE_TENANT_ID_PATTERN,
	EMA_TENANT_ID_PATTERN,
	EmaApprovalSchema,
	EmaApproveRequestSchema,
	EmaSelfServeUpsertRequestSchema,
	EmaTenantUpsertRequestSchema,
	type EmaApproveRequest,
	type EmaSelfServeUpsertRequest,
	type EmaTenantRecord,
} from './schemas/ema';
import {
	deleteEmaTenant,
	effectiveApproval,
	getEmaTenant,
	isSharedIssuer,
	listEmaTenants,
	lowersPrivilegeOnly,
	matchesExpectedRev,
	normalizeIssuer,
	writeEmaTenant,
	type EmaRegistry,
	type EmaWriteError,
	type EmaWriteResult,
} from './oauth/ema-tenants';
import { safeFetch } from './lib/safe-fetch';
import { disposeUnreadResponseBody, readJsonResponseCapped } from './lib/response-body';
import { createTrialKey, getTrialKeyStatus, revokeTrialKey, listTrialKeys } from './lib/trial-keys';
import { parseEnvelopeKey } from './lib/kv-envelope';
import { queryAnalyticsEngine } from './lib/analytics-engine';
import { buildCodeRecordFromEntitlement } from './oauth/entitlements';
import { redirectUriMatches, resolveClient } from './oauth/cimd';
import { resolveIssuer } from './oauth/discovery';
import { resolveAccumulatorShardModeFromEnv } from './lib/profile-accumulator';
import { readBoundedText } from './lib/request-body';
import {
	createAuthorizationCode,
	putCode,
	bumpTokenVersion,
	bumpTokenVersionIdempotently,
	raiseMinimumEntitlementGeneration,
} from './oauth/storage';
import type { QuotaCoordinator } from './lib/quota-coordinator';
import { computeStrongIdempotencyKeys, STRONG_IDEMPOTENCY_TTL_SECONDS } from './lib/request-dedup';
import { deriveCanonicalTenantPrincipal } from './lib/auth-principal';
import { adoptAnonymousBrandAuditWatchInternal, reconcileLegacyBrandAuditOwner } from './lib/brand-audit-owner-reconciliation';
import {
	isStrongDistinctSecurityCapability,
	securityCapabilityCollision,
	type McpSecurityCriticalSecretKey,
} from './lib/security-capabilities';
import { resolveWatchWebhookSigningSecret } from './lib/watch-webhook-signing';
import {
	queryTierToolUsage,
	queryTierLatency,
	queryTierErrorRate,
	queryHealthCounts,
	queryHealthTopErrorReasons,
	buildHealthWindow,
	HEALTH_SERIES_START,
	HEALTH_WINDOW_DAYS,
	queryTierCachePerformance,
	queryTierRateLimits,
	queryTierSessions,
	queryTierDailyTrend,
	queryTierTopTools,
	queryKeyUsage,
	queryTierDigest,
	queryGeoRollup,
	resolveAnalyticsDataset,
} from './lib/analytics-queries';

type InternalEnv = Partial<Record<McpSecurityCriticalSecretKey, string | undefined>> & CtSourceEnv & {
	SESSION_STORE?: KVNamespace;
	SCAN_CACHE?: KVNamespace;
	RATE_LIMIT?: KVNamespace;
	QUOTA_COORDINATOR?: DurableObjectNamespace<QuotaCoordinator>;
	PROFILE_ACCUMULATOR?: DurableObjectNamespace;
	/** R10 - ProfileAccumulator write-sharding mode (default-off). See BvMcpEnv in index.ts. */
	PROFILE_ACCUMULATOR_SHARDING?: string;
	MCP_ANALYTICS?: AnalyticsEngineDataset;
	/**
	 * Optional AE DATASET-name override for the `/internal/analytics/*` read queries.
	 * Defaults in code to `bv_dns_security_mcp` (the dataset the `MCP_ANALYTICS`
	 * binding writes to) via `resolveAnalyticsDataset`. NOT the Worker binding name.
	 */
	ANALYTICS_DATASET?: string;
	PROVIDER_SIGNATURES_URL?: string;
	PROVIDER_SIGNATURES_ALLOWED_HOSTS?: string;
	PROVIDER_SIGNATURES_SHA256?: string;
	SCORING_CONFIG?: string;
	CACHE_TTL_SECONDS?: string;
	SCAN_TIMEOUT_MS?: string;
	PER_CHECK_TIMEOUT_MS?: string;
	WEB_POSTURE_ENABLED?: string;
	BV_DOH_ENDPOINT?: string;
	BV_DOH_TOKEN?: string;
	BV_WHOIS?: Fetcher;
	BV_INFRA_PROBE?: Fetcher;
	BV_RECON?: Fetcher;
	BV_RECON_KEY?: string;
	CF_ACCOUNT_ID?: string;
	CF_ANALYTICS_TOKEN?: string;
	BV_WEB_INTERNAL_KEY?: string;
	/** Web-only capability for OAuth authorization-code and trial-key issuance. */
	BV_MCP_OAUTH_MINT_KEY?: string;
	/** Revocation-only capability for entitlement/token invalidation; cannot mint. */
	BV_MCP_OAUTH_REVOKE_KEY?: string;
	/**
	 * Operator-only capability for /internal/oauth/ema-tenants* (seed, list, approve, reject). bv-web holds
	 * the mint key and reaches EMA only through /internal/oauth/ema-self-serve, so it can never approve.
	 */
	BV_MCP_EMA_ADMIN_KEY?: string;
	/** Canonical public OAuth issuer; required by the paid internal grant handoff. */
	OAUTH_ISSUER?: string;
	/** Dedicated credential for tenant orchestration; never accepted by tool or OAuth routes. */
	BV_MCP_TENANT_KEY?: string;
	/**
	 * Dedicated bv-web/ops capability for tenant-scoped tool delegation. This is
	 * the only bearer allowed to accompany X-Tenant + X-Auth-Tier on /tools/*.
	 * Never fall back to the fleet-wide BV_WEB_INTERNAL_KEY.
	 */
	BV_MCP_TOOL_DELEGATION_KEY?: string;
	/** Ops-only capability for tenant-scoped Brand Watch list/delete cleanup. */
	BV_MCP_WATCH_CLEANUP_KEY?: string;
	/** DMARC ingest capability for the SPF inventory fallback. */
	BV_MCP_DMARC_ENRICHMENT_KEY?: string;
	/** Dedicated M365 read capability; referenced here only to reject secret reuse. */
	BV_MCP_M365_KEY?: string;
	/** Outbound Brand Drift capability; comparison-only on inbound internal doors. */
	BV_MCP_BRAND_WEBHOOK_KEY?: string;
	/** OPTIONAL server secret deriving per-watch webhook signing keys; absent = unsigned. */
	WATCH_WEBHOOK_SIGNING_SECRET?: string;
	/**
	 * Independent internal-door credential for the BizFit mobile Worker (`claude-proxy`),
	 * accepted on /internal/tools/* ONLY — never /analytics/* or /tenants/*.
	 *
	 * Exists so a lower-trust consumer is not handed `BV_WEB_INTERNAL_KEY`, which is a
	 * BIDIRECTIONAL shared bearer with bv-web-prod (bv-web-prod → here, and here → bv-web-prod's
	 * validate-key / get_domain_rank benchmark / M365 proxy). A separate slot means the mobile
	 * Worker can be rotated or revoked without touching bv-web-prod, and a leak on the mobile
	 * side does not expose bv-web-prod's credential in either direction.
	 *
	 * Same rationale as the BV_INTERNAL_DEV_KEY / BV_INTERNAL_DEV_KEY_2 pair in
	 * src/lib/tier-auth.ts: add a per-consumer key without rotating the incumbent.
	 */
	BV_MOBILE_INTERNAL_KEY?: string;
	/**
	 * Opt-out flag for the defense-in-depth bearer gate on /tools/* and /analytics/*.
	 * Default: gate is ACTIVE (bearer required). Set to 'false' to disable the bearer
	 * requirement and rely solely on the cf-connecting-ip network guard.
	 */
	REQUIRE_INTERNAL_AUTH?: string;
	/**
	 * Brand-discovery cross-Worker service bindings. Operator-deploy only —
	 * declared in `.dev/wrangler.deploy.jsonc`, never in the public
	 * `wrangler.jsonc`. Mirrors the `BvMcpEnv` declarations in `src/index.ts`
	 * so internal callers (`/internal/tools/{call,batch}` — load tests, ops
	 * scripts, service-binding invocations from bv-web) get the same tiered
	 * discovery behaviour as the public `/mcp` path.
	 */
	BV_INFRA_GRAPH?: Fetcher;
	BV_INTEL_GATEWAY?: {
		getDomainEvidence: (params: { domain: string; includeHistory?: boolean }) => Promise<unknown>;
	};
	BV_ENTERPRISE?: Fetcher;
	/**
	 * D1 + Queue backing the async brand-audit subsystem (`discover_brand_domains_start`,
	 * `brand_audit_batch_start`, `register_brand_audit_watch`). Bound to the SAME worker
	 * as the public `/mcp` path (`BvMcpEnv` in `src/index.ts`) — the internal door MUST
	 * thread them into the tool runtime options or the async `*_start` tools short-circuit
	 * to `unprovisioned` with no `auditId` (the caller polls forever, nothing is stored).
	 * Absent on BSL self-hosts → the tools degrade cleanly to `unprovisioned`.
	 */
	BRAND_AUDIT_DB?: D1Database;
	BRAND_AUDIT_QUEUE?: { send(message: unknown, options?: { contentType?: 'json' }): Promise<void> };
	/** FIND-17: Base64-encoded 32-byte AES-256 key for app-layer KV envelope encryption. */
	KV_ENVELOPE_KEY?: string;
	/** OAuth route gate ('true' = on). Read by the EMA tenant upsert to require KV_ENVELOPE_KEY. */
	ENABLE_OAUTH?: string;
	/** D1 store backing mcp_access_log — precise per-customer usage/forensics. Mirrors BvMcpEnv in index.ts. */
	INTELLIGENCE_DB?: D1Database;
	/** Base64-encoded 32-byte AES-256-GCM key used to decrypt `mcp_access_log.ip_ciphertext` in the forensics endpoint. */
	MCP_ACCESS_LOG_IP_ENCRYPTION_KEY?: string;
	/** Key version tag persisted alongside `ip_ciphertext`. Mirrors BvMcpEnv in index.ts. */
	MCP_ACCESS_LOG_IP_KEY_VERSION?: string;
	/** Cloudflare Queue producer for the analytics access-log path (B1 internal-path logging). Absent → inline insert. */
	MCP_ANALYTICS_QUEUE?: { send(message: unknown, options?: { contentType?: 'json' }): Promise<void> };
	/** Operator-chosen PII capture depth for the access log. Undefined → 'coarse'. */
	ANALYTICS_PII_LEVEL?: string;
	/**
	 * Phase 1, decision #2 (default-off). Mirrored from `BvMcpEnv` so internal-door
	 * access-log rows (the only `source: 'internal'` traffic) can route to the
	 * `mcp_access_rollup` counter instead of per-event rows. `'true'` requires the
	 * table to exist first (`scripts/intelligence/sql/0004_mcp_access_rollup.sql`).
	 */
	ANALYTICS_ROLLUP_INTERNAL?: string;
	/**
	 * D2 contract-flag gate switch, mirrored from `BvMcpEnv` so the internal door
	 * evaluates the SAME per-tool policy the public `/mcp` path does. Default OFF —
	 * `isContractFlagGateEnabled(undefined)` is false, so this is inert until an
	 * operator sets it.
	 */
	ENFORCE_CONTRACT_FLAG_GATE?: string;
};

type InternalPrincipal = 'web' | 'mobile' | 'tenant' | 'tenant-tool' | 'watch-cleanup' | 'dmarc-enrichment' | 'network';
type InternalAppEnv = { Bindings: InternalEnv; Variables: { internalPrincipal: InternalPrincipal } };

/** Printable, non-whitespace HTTP token bounded before it reaches strong state. */
function parseIdempotencyKey(value: string | undefined): string | undefined | null {
	if (value === undefined) return undefined;
	if (!/^[\x21-\x7e]{8,200}$/.test(value)) return null;
	return value;
}

type ToolDoorIdentity = { principalId: string; authTier: 'free' | 'developer' | 'enterprise' | 'owner' };

const INTERNAL_OWNER_SCOPED_BRAND_TOOLS = new Set([
	'discover_brand_domains_start',
	'discover_brand_domains_status',
	'discover_brand_domains_findings',
	'brand_audit_batch_start',
	'brand_audit_status',
	'brand_audit_get_report',
	'list_brand_audit_watches',
	'register_brand_audit_watch',
	'delete_brand_audit_watch',
]);

/** Exact least-privilege surface reachable with tenant delegation. */
const TENANT_DELEGATED_TOOLS: ReadonlySet<string> = new Set([
	'register_brand_audit_watch',
	'list_brand_audit_watches',
	'delete_brand_audit_watch',
]);

const WATCH_CLEANUP_TOOLS: ReadonlySet<string> = new Set(['list_brand_audit_watches', 'delete_brand_audit_watch']);

/**
 * Per-principal authority handed to the shared per-tool policy chokepoint
 * (`evaluateToolPolicy`). A TOTAL record on purpose: adding a member to
 * {@link InternalPrincipal} without deciding its authority is a compile error,
 * so a new internal consumer cannot silently inherit bv-web's reach over the
 * paid-only / auth-required gates.
 *
 * - `capabilityAuthenticated` — a real internal capability key matched.
 *   `network` is the operator's `REQUIRE_INTERNAL_AUTH=false` opt-out: the
 *   unspoofable cf-connecting-ip guard is the only authorization and NO key was
 *   presented, so it cannot reach the auth-required M365 tools (those forward
 *   the trusted internal bearer to bv-web).
 * - `fullAuthority` — speaks for the operator across the whole internal tool
 *   surface, so the commercial paid-only gate does not apply. bv-web's fleet
 *   credential does; so does the network-guard-only opt-out, which is how ops
 *   sweeps and load tests reach `*_start` tools today. Every narrower principal
 *   is false and is additionally bounded by its own tool allowlist above.
 */
const INTERNAL_TOOL_AUTHORITY: Record<InternalPrincipal, { capabilityAuthenticated: boolean; fullAuthority: boolean }> = {
	web: { capabilityAuthenticated: true, fullAuthority: true },
	network: { capabilityAuthenticated: false, fullAuthority: true },
	mobile: { capabilityAuthenticated: true, fullAuthority: false },
	tenant: { capabilityAuthenticated: true, fullAuthority: false },
	'tenant-tool': { capabilityAuthenticated: true, fullAuthority: false },
	'watch-cleanup': { capabilityAuthenticated: true, fullAuthority: false },
	'dmarc-enrichment': { capabilityAuthenticated: true, fullAuthority: false },
};

/**
 * Run the shared per-tool policy chokepoint for an internal-door call.
 *
 * Before this existed the internal door reached `handleToolsCall` without
 * consulting ANY of the four gates the public `/mcp` path enforces — the
 * network guard and the capability bearer held the line, but the per-tool
 * policy invariant was unenforced and untested, so it could drift silently.
 * Runs AFTER the principal allowlists above, so their error codes are
 * unchanged; it only denies calls those allowlists let through.
 *
 * Returns the denial body, or null when the call is permitted.
 */
function internalToolPolicyDenial(input: {
	principal: InternalPrincipal;
	tool: string;
	tier: ToolDoorIdentity['authTier'];
	contractFlagGateEnabled: boolean;
}): { error: 'tool_policy_denied'; policy: ToolPolicyBlock } | null {
	const authority = INTERNAL_TOOL_AUTHORITY[input.principal];
	const decision = evaluateToolPolicy({
		surface: 'internal',
		tool: input.tool,
		authenticated: authority.capabilityAuthenticated,
		tier: input.tier,
		fullInternalAuthority: authority.fullAuthority,
		// The internal door carries no per-contract entitlement claim; the gate is
		// inert unless an operator turns it on, and `owner` (bv-web) bypasses it.
		hasContractFlag: false,
		contractFlagGateEnabled: input.contractFlagGateEnabled,
	});
	return decision.allowed ? null : { error: 'tool_policy_denied', policy: decision.block };
}

function dedicatedCapability(env: InternalEnv, key: McpSecurityCriticalSecretKey): string | null {
	const value = env[key];
	return typeof value === 'string' && isStrongDistinctSecurityCapability(env, key) ? value : null;
}

async function reconcileTrustedTenantBrandOwner(input: {
	db: D1Database | undefined;
	internalPrincipal: InternalPrincipal;
	tenantHeader: string | undefined;
	canonicalOwnerId: string;
	toolName: string;
	args: Record<string, unknown> | undefined;
}): Promise<BrandOwnerReconciliation> {
	if (!input.db || !isTrustedBrandOwnerCall(input)) return { ok: true };

	try {
		await reconcileLegacyBrandAuditOwner(input.db, `tenant:${input.tenantHeader}`, input.canonicalOwnerId);
		return await adoptProvenLegacyWatch(input.db, input);
	} catch (error) {
		logError(error instanceof Error ? error : 'Brand owner reconciliation failed', {
			category: 'brand_audit_owner_reconciliation',
			severity: 'error',
		});
		return { ok: false, status: 503, error: 'brand_owner_reconciliation_unavailable' };
	}
}

type BrandOwnerReconciliation = { ok: true } | { ok: false; status: 400 | 409 | 503; error: string };

/** Only a delegated tenant principal asserting a tenant, calling an owner-scoped brand tool, is reconciled. */
function isTrustedBrandOwnerCall(input: {
	internalPrincipal: InternalPrincipal;
	tenantHeader: string | undefined;
	toolName: string;
}): boolean {
	return (
		(input.internalPrincipal === 'tenant-tool' || input.internalPrincipal === 'watch-cleanup') &&
		Boolean(input.tenantHeader) &&
		INTERNAL_OWNER_SCOPED_BRAND_TOOLS.has(input.toolName)
	);
}

/** The two tools whose callers may carry a proof of an anonymous (pre-account) watch to adopt. */
const LEGACY_WATCH_PROOF_TOOLS: ReadonlySet<string> = new Set(['list_brand_audit_watches', 'delete_brand_audit_watch']);

/** Adopt an anonymous watch for the canonical owner when the call carries a well-formed proof. */
async function adoptProvenLegacyWatch(
	db: D1Database,
	input: { canonicalOwnerId: string; toolName: string; args: Record<string, unknown> | undefined },
): Promise<BrandOwnerReconciliation> {
	if (!LEGACY_WATCH_PROOF_TOOLS.has(input.toolName)) return { ok: true };
	const parsed = parseLegacyWatchProof(input.toolName, input.args);
	if (!parsed.ok) return parsed;
	if (!parsed.proof) return { ok: true };
	const adoption = await adoptAnonymousBrandAuditWatchInternal(db, { canonicalOwnerId: input.canonicalOwnerId, ...parsed.proof });
	return adoption.status === 'ambiguous' ? { ok: false, status: 409, error: 'legacy_watch_ambiguous' } : { ok: true };
}

/**
 * Door-only argument keys: the internal door consumes them itself (legacy watch
 * adoption above) and must strip them before `handleToolsCall`, whose strict tool
 * schemas reject any undeclared key. bv-web also sends `watchId` to the list tool,
 * whose handler ignores it; delete declares `watchId`, so it is forwarded there.
 */
const DOOR_ONLY_TOOL_ARGS: Readonly<Record<string, readonly string[]>> = {
	list_brand_audit_watches: ['legacyWebhookTokenFingerprint', 'watchId'],
	delete_brand_audit_watch: ['legacyWebhookTokenFingerprint'],
};

/** Copy of `args` without the door-only keys for `toolName` (canonical name). */
function stripDoorOnlyArgs(toolName: string, args: Record<string, unknown> | undefined): Record<string, unknown> | undefined {
	if (!args || !Object.hasOwn(DOOR_ONLY_TOOL_ARGS, toolName)) return args;
	const forwarded = { ...args };
	for (const key of DOOR_ONLY_TOOL_ARGS[toolName]) delete forwarded[key];
	return forwarded;
}

/** Security allowlist of caller arguments the batch door may relay (not shape validation). */
const ALLOWED_BATCH_ARGS: ReadonlySet<string> = new Set([
	'format',
	'profile',
	'force_refresh',
	'selector',
	'record_type',
	'include_providers',
	'mx_hosts',
]);

/**
 * Arguments the batch door relays to every item. The allowlist is shared across
 * tools, but every tool schema is strict, so a key is relayed only when the target
 * tool (canonical name) also declares it: a door-carried `profile` must never fail
 * a check_* item that has no such argument.
 */
function pickBatchForwardArgs(toolName: string, rawArgs: Record<string, unknown>): Record<string, unknown> {
	const declared = declaredToolArgKeys(toolName);
	return Object.fromEntries(Object.entries(rawArgs).filter(([key]) => ALLOWED_BATCH_ARGS.has(key) && declared.has(key)));
}

type LegacyWatchProof = { webhookTokenFingerprint: string; watchId?: string };

/** `proof: null` = the caller asserted no legacy proof. The proof is checked before the watch id. */
function parseLegacyWatchProof(
	toolName: string,
	args: Record<string, unknown> | undefined,
): { ok: true; proof: LegacyWatchProof | null } | { ok: false; status: 400; error: string } {
	const fingerprint = args?.legacyWebhookTokenFingerprint;
	if (fingerprint === undefined) return { ok: true, proof: null };
	if (typeof fingerprint !== 'string') return { ok: false, status: 400, error: 'invalid_legacy_watch_proof' };
	const watch = readLegacyWatchId(toolName, args);
	if (!watch.ok) return watch;
	return { ok: true, proof: { webhookTokenFingerprint: fingerprint, ...(watch.watchId === undefined ? {} : { watchId: watch.watchId }) } };
}

/** Only `delete_brand_audit_watch` may name the watch to adopt; anything but a string is refused. */
function readLegacyWatchId(
	toolName: string,
	args: Record<string, unknown> | undefined,
): { ok: true; watchId: string | undefined } | { ok: false; status: 400; error: string } {
	const watchId = toolName === 'delete_brand_audit_watch' ? args?.watchId : undefined;
	if (watchId !== undefined && typeof watchId !== 'string') {
		return { ok: false, status: 400, error: 'invalid_legacy_watch_id' };
	}
	return { ok: true, watchId };
}

/**
 * Resolve the storage/quota owner for a direct tool call. Tenant identity is a
 * trusted delegation assertion accepted only after a dedicated narrow tenant
 * capability has authenticated. bv-web derives both headers from its session
 * and subscription store; ops may use its separate list/delete-only cleanup
 * capability. Other callers receive server-owned principals rather than the
 * cross-caller `anonymous` bucket.
 */
async function resolveToolDoorIdentity(
	principal: InternalPrincipal,
	tenantHeader: string | undefined,
	tierHeader: string | undefined,
	callerHeader: string | undefined,
	oauthIssuer: string | undefined,
): Promise<ToolDoorIdentityResult> {
	if (principal === 'tenant-tool' || principal === 'watch-cleanup') {
		return resolveTenantIdentity(tenantHeader, tierHeader, oauthIssuer);
	}
	if (tenantHeader !== undefined || tierHeader !== undefined) {
		return { ok: false, status: 403, error: 'tenant_context_not_allowed' };
	}
	return { ok: true, identity: resolveSystemIdentity(principal, callerHeader) };
}

type ToolDoorIdentityResult = { ok: true; identity: ToolDoorIdentity } | { ok: false; status: 400 | 403 | 503; error: string };

/** A delegated tenant's asserted context, once it has passed every syntactic check. */
type TenantContext = { tenant: string; tier: 'developer' | 'enterprise' };

function isDelegatedTier(tier: string): tier is TenantContext['tier'] {
	return tier === 'developer' || tier === 'enterprise';
}

/** Checks run in a fixed order: presence, tenant syntax, then tier. */
function parseTenantContext(
	tenantHeader: string | undefined,
	tierHeader: string | undefined,
): { ok: true; context: TenantContext } | { ok: false; status: 400; error: string } {
	if (!tenantHeader || !tierHeader) return { ok: false, status: 400, error: 'incomplete_tenant_context' };
	if (!/^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/.test(tenantHeader)) return { ok: false, status: 400, error: 'invalid_tenant_context' };
	if (!isDelegatedTier(tierHeader)) return { ok: false, status: 400, error: 'invalid_auth_tier' };
	return { ok: true, context: { tenant: tenantHeader, tier: tierHeader } };
}

/** Canonical tenant principal for a delegated call; a missing or unusable pinned issuer fails closed (503). */
async function resolveTenantIdentity(
	tenantHeader: string | undefined,
	tierHeader: string | undefined,
	oauthIssuer: string | undefined,
): Promise<ToolDoorIdentityResult> {
	const parsed = parseTenantContext(tenantHeader, tierHeader);
	if (!parsed.ok) return parsed;
	if (!oauthIssuer) return { ok: false, status: 503, error: 'oauth_issuer_not_configured' };
	try {
		return {
			ok: true,
			identity: {
				principalId: await deriveCanonicalTenantPrincipal(oauthIssuer, parsed.context.tenant),
				authTier: parsed.context.tier,
			},
		};
	} catch {
		return { ok: false, status: 503, error: 'oauth_issuer_invalid' };
	}
}

/** Server-owned principals: bv-web's reaches owner tier (per-caller bucket); every other caller is free. */
function resolveSystemIdentity(principal: InternalPrincipal, callerHeader: string | undefined): ToolDoorIdentity {
	if (principal === 'web') {
		const caller = callerHeader && /^[a-z0-9][a-z0-9_-]{0,63}$/.test(callerHeader) ? callerHeader : 'default';
		return { principalId: `system:web:${caller}`, authTier: 'owner' };
	}
	return { principalId: `system:${principal}`, authTier: 'free' };
}

export const internalRoutes = new Hono<InternalAppEnv>();

/**
 * Pure decision used by the guard middleware. Cloudflare sets `cf-connecting-ip`
 * authoritatively on every public-internet request and never on service-binding
 * calls, so its presence is the only signal we trust. The Host header is
 * attacker-influenced and must not be used to bypass this check.
 */
export function isPublicInternetRequest(headers: { cfConnectingIp: string | null; host: string | null }): boolean {
	return Boolean(headers.cfConnectingIp);
}

/**
 * Guard: reject requests from the public internet.
 *
 * Cloudflare sets `cf-connecting-ip` on every request that arrives
 * via the public internet. Service binding calls are Worker-to-Worker
 * over Cloudflare's internal network and never carry this header.
 *
 * If the header is present, the request came from the internet —
 * return 404 to make the route invisible.
 */
internalRoutes.use('*', async (c, next) => {
	if (isPublicInternetRequest({ cfConnectingIp: c.req.header('cf-connecting-ip') ?? null, host: c.req.header('host') ?? null })) {
		return c.json({ error: 'Not found' }, 404);
	}
	return next();
});

type OptionalDedicatedCapability = 'BV_MCP_TOOL_DELEGATION_KEY' | 'BV_MCP_WATCH_CLEANUP_KEY' | 'BV_MCP_DMARC_ENRICHMENT_KEY';

/**
 * Optional dedicated capabilities of the lenient gate. A defined-but-invalid one (empty,
 * under 32 bytes, or aliasing another critical secret) disables only itself; it must never
 * 503 callers presenting a valid primary credential.
 */
const isOptionalDedicatedCapability = (name: string): name is OptionalDedicatedCapability =>
	name === 'BV_MCP_TOOL_DELEGATION_KEY' || name === 'BV_MCP_WATCH_CLEANUP_KEY' || name === 'BV_MCP_DMARC_ENRICHMENT_KEY';

const warnedOptionalCapabilities = new Set<OptionalDedicatedCapability>();

/** Log once per isolate when a defined optional capability is unusable. Names the key and reason, never the value. */
function warnOptionalCapabilityDisabledOnce(env: InternalEnv, name: OptionalDedicatedCapability): void {
	const value = env[name];
	if (value === undefined || warnedOptionalCapabilities.has(name) || dedicatedCapability(env, name) !== null) return;
	warnedOptionalCapabilities.add(name);
	const collidesWith = securityCapabilityCollision(env, name);
	logEvent({
		timestamp: new Date().toISOString(),
		severity: 'warn',
		category: 'internal_auth',
		result: 'optional_capability_disabled',
		details: {
			key: name,
			reason: collidesWith ? 'aliased' : value.length === 0 ? 'empty' : 'too_short',
			collidesWith: collidesWith ?? undefined,
		},
	});
}

/**
 * Defense-in-depth bearer gate for /tools/*, /analytics/*, and /tenants/*.
 *
 * **Secure by default (FIND-12):** the gate is ACTIVE unless explicitly opted
 * out. Callers must present `Authorization: Bearer <one of the accepted keys>`.
 * Set `REQUIRE_INTERNAL_AUTH=false` to disable and rely solely on the
 * cf-connecting-ip network guard (e.g. during a controlled migration window).
 *
 * Takes the list of env var names whose values are accepted on the routes it fronts, so a
 * per-consumer credential can be granted to one route group without granting it everywhere.
 * `/tools/*` accepts general web/mobile credentials plus the separate web
 * delegation and ops cleanup capabilities; only those two narrow principals
 * may send tenant context, and each has an exact tool allowlist.
 * `/analytics/*` accepts only `BV_WEB_INTERNAL_KEY`; `/tenants/*` accepts only
 * `BV_MCP_TENANT_KEY`.
 *
 * Fail-closed: if the gate is active but NONE of its accepted keys is configured (unset or
 * empty), the route returns 503 rather than silently passing unauthenticated requests.
 *
 * Unlike trialKeysAuthGate (which always enforces because it mints credentials),
 * this gate can be disabled at the operator's explicit request via the env flag.
 *
 * NOTE (cross-repo): callers must send the credential dedicated to their route
 * family. The general web bearer is deliberately not accepted by tenant or
 * OAuth/trial administration routes.
 *
 * Registered BEFORE the route handlers below — Hono middleware applies only to
 * routes registered after the .use() call.
 */
const internalLenientAuthGate = (
	acceptedKeys: ReadonlyArray<
		'BV_WEB_INTERNAL_KEY' | 'BV_MOBILE_INTERNAL_KEY' | 'BV_MCP_TENANT_KEY' | OptionalDedicatedCapability
	>,
): import('hono').MiddlewareHandler<InternalAppEnv> => {
	return async (c, next) => {
		const header = c.req.header('authorization');
		if (c.env.REQUIRE_INTERNAL_AUTH === 'false') {
			// An explicitly presented DMARC capability retains its scope during a network-only migration.
			const dmarcKey = dedicatedCapability(c.env, 'BV_MCP_DMARC_ENRICHMENT_KEY');
			if (dmarcKey && (await isAuthorizedRequest(header, dmarcKey))) {
				if (!acceptedKeys.includes('BV_MCP_DMARC_ENRICHMENT_KEY')) {
					return c.json({ error: 'unauthorized' }, 401, { 'Cache-Control': 'no-store' });
				}
				c.set('internalPrincipal', 'dmarc-enrichment');
				return next();
			}
			// Explicitly opted out — rely on the network guard (cf-connecting-ip) alone.
			c.set('internalPrincipal', 'network');
			return next();
		}
		// Empty strings are dropped, not treated as credentials: `wrangler secret put` will
		// store an empty value, and an empty expected token must never authorize anything nor
		// count towards "a credential is configured" below.
		const expected = acceptedKeys
			.map((name) => ({ name, key: c.env[name] }))
			.filter(
				(entry): entry is { name: (typeof acceptedKeys)[number]; key: string } => typeof entry.key === 'string' && entry.key.length > 0,
			)
			// Tenant delegation is higher trust than the fleet/mobile credentials. A weak or
			// reused optional capability is never an auth match (otherwise a holder of the
			// colliding lower-trust secret inherits tenant assertion authority), but it
			// disables only that capability: the primary credentials keep working.
			.filter((entry) => !isOptionalDedicatedCapability(entry.name) || dedicatedCapability(c.env, entry.name) !== null);
		for (const name of acceptedKeys) {
			if (isOptionalDedicatedCapability(name)) warnOptionalCapabilityDisabledOnce(c.env, name);
		}
		if (expected.length === 0) {
			// Misconfig: gate is active but no key configured for this route group — fail closed.
			return c.json({ error: 'internal_auth_not_configured' }, 503, { 'Cache-Control': 'no-store' });
		}
		// Every candidate is evaluated (no `||` short-circuit) so the number of constant-time
		// comparisons performed does not vary with WHICH key matched.
		const matches = await Promise.all(expected.map((entry) => isAuthorizedRequest(header, entry.key)));
		if (!matches.some(Boolean)) {
			return c.json({ error: 'unauthorized' }, 401, { 'Cache-Control': 'no-store' });
		}
		// Retain the authenticated principal for authorization. Dedicated tenant
		// delegation collisions have already failed closed above.
		const matchedNames = expected.filter((_entry, index) => matches[index]).map((entry) => entry.name);
		const principal: InternalPrincipal = matchedNames.includes('BV_MOBILE_INTERNAL_KEY')
			? 'mobile'
			: matchedNames.includes('BV_MCP_TENANT_KEY')
				? 'tenant'
				: matchedNames.includes('BV_MCP_TOOL_DELEGATION_KEY')
					? 'tenant-tool'
					: matchedNames.includes('BV_MCP_WATCH_CLEANUP_KEY')
						? 'watch-cleanup'
						: matchedNames.includes('BV_MCP_DMARC_ENRICHMENT_KEY')
							? 'dmarc-enrichment'
							: 'web';
		c.set('internalPrincipal', principal);
		return next();
	};
};
const webOnlyGate = internalLenientAuthGate(['BV_WEB_INTERNAL_KEY']);
const webAndTenantToolGate = internalLenientAuthGate(['BV_MCP_TOOL_DELEGATION_KEY', 'BV_MCP_WATCH_CLEANUP_KEY', 'BV_WEB_INTERNAL_KEY']);
const webMobileAndTenantToolGate = internalLenientAuthGate([
	'BV_MOBILE_INTERNAL_KEY',
	'BV_MCP_DMARC_ENRICHMENT_KEY',
	'BV_MCP_TOOL_DELEGATION_KEY',
	'BV_MCP_WATCH_CLEANUP_KEY',
	'BV_WEB_INTERNAL_KEY',
]);
/**
 * Tenant orchestration is an authorization boundary, so its dedicated bearer
 * cannot be disabled by the legacy tools/analytics migration escape hatch.
 */
const tenantOnlyGate: import('hono').MiddlewareHandler<InternalAppEnv> = async (c, next) => {
	const expected = dedicatedCapability(c.env, 'BV_MCP_TENANT_KEY');
	if (!expected) {
		return c.json({ error: 'internal_auth_not_configured' }, 503, { 'Cache-Control': 'no-store' });
	}
	if (!(await isAuthorizedRequest(c.req.header('authorization'), expected))) {
		return c.json({ error: 'unauthorized' }, 401, { 'Cache-Control': 'no-store' });
	}
	c.set('internalPrincipal', 'tenant');
	return next();
};

/**
 * The exact internal paths `BV_MOBILE_INTERNAL_KEY` may reach. Everything else under
 * /internal/* stays web-key-only.
 *
 * Deliberately `/tools/call` and NOT all of `/tools/*`: `/tools/batch` takes `domains: string[]`
 * plus a caller-set `concurrency`, so one request there fans out a scan across many domains. The
 * mobile Worker's client posts to `/tools/call` and nothing else, so a leak of its key must not
 * become a bulk-scanning capability. Full mount path — `internalRoutes` is mounted at `/internal`
 * in src/index.ts.
 */
const MOBILE_ACCESSIBLE_PATHS: ReadonlySet<string> = new Set(['/internal/tools/call']);

// One registration, not two: Hono runs EVERY matching middleware in registration order, so a
// narrow `.use('/tools/call', …)` plus a broad `.use('/tools/*', …)` would run both on
// /tools/call and the broader web-only gate would then reject a valid mobile bearer. Selecting
// the gate per-request inside a single registration is what keeps that correct.
internalRoutes.use('/tools/*', (c, next) => {
	if (!MOBILE_ACCESSIBLE_PATHS.has(new URL(c.req.url).pathname)) return webAndTenantToolGate(c, next);
	// The keyless mobile door stands in for the mobile bearer, with the same principal and rights. It is
	// decided before the gate, so REQUIRE_INTERNAL_AUTH=false cannot widen it to the `network` principal.
	if (keylessDoorCaller(c.req.raw) === 'mobile') {
		c.set('internalPrincipal', 'mobile');
		return next();
	}
	return webMobileAndTenantToolGate(c, next);
});
internalRoutes.use('/analytics/*', webOnlyGate);
internalRoutes.use('/tenants/*', tenantOnlyGate);

// Tenant orchestrator routes (per tenant-Scalable-Architecture-Design.md §4.1).
// Mounted after the mandatory dedicated-bearer gate above. Unlike the legacy
// tools/analytics gate, tenant authorization ignores REQUIRE_INTERNAL_AUTH.
internalRoutes.route('/tenants', tenantRoutes);

/**
 * POST /internal/tools/call
 *
 * Direct tool invocation without MCP protocol overhead.
 *
 * Request body: { "name": string, "arguments"?: Record<string, unknown> }
 * Response body: { "content": McpContent[], "isError"?: boolean }
 */
internalRoutes.post('/tools/call', async (c) => {
	const startTime = Date.now();
	const idempotencyKey = parseIdempotencyKey(c.req.header('idempotency-key'));
	if (idempotencyKey === null) {
		return c.json({ error: 'invalid_idempotency_key' }, 400, { 'Cache-Control': 'no-store' });
	}
	// Body-size guard before JSON parse: prevents a service-binding caller (or an
	// attacker who bypasses the network guard) from forcing the Worker to
	// materialize an arbitrarily large payload in memory before Zod rejects it.
	// Mirrors the public /mcp limit (MAX_REQUEST_BODY_BYTES = 10 KB).
	const bodyRead = await readBoundedText(c.req.raw, MAX_REQUEST_BODY_BYTES);
	if (!bodyRead.ok) {
		return c.json(
			{ content: [{ type: 'text', text: `Request body exceeds maximum of ${MAX_REQUEST_BODY_BYTES} bytes` }], isError: true },
			413,
		);
	}
	const raw = bodyRead.text;

	let body: { name: string; arguments?: Record<string, unknown> };
	try {
		body = InternalToolCallSchema.parse(JSON.parse(raw));
	} catch (err) {
		if (err instanceof ZodError) {
			return c.json(
				{ content: [{ type: 'text', text: `Invalid ${err.issues[0].path.join('.')}: ${err.issues[0].message}` }], isError: true },
				400,
			);
		}
		return c.json({ content: [{ type: 'text', text: 'Missing required field: name' }], isError: true }, 400);
	}
	const normalizedToolName = normalizeToolName(body.name);
	const principal = c.get('internalPrincipal');
	if (principal === 'dmarc-enrichment' && normalizedToolName !== 'resolve_spf_chain') {
		return c.json({ error: 'dmarc_enrichment_tool_not_allowed' }, 403, { 'Cache-Control': 'no-store' });
	}
	if (principal === 'tenant-tool' && !TENANT_DELEGATED_TOOLS.has(normalizedToolName)) {
		return c.json({ error: 'tenant_tool_not_allowed' }, 403, { 'Cache-Control': 'no-store' });
	}
	if (principal === 'watch-cleanup' && !WATCH_CLEANUP_TOOLS.has(normalizedToolName)) {
		return c.json({ error: 'watch_cleanup_tool_not_allowed' }, 403, { 'Cache-Control': 'no-store' });
	}

	const identity = await resolveToolDoorIdentity(
		principal,
		c.req.header('x-tenant'),
		c.req.header('x-auth-tier'),
		c.req.header(AGENT_CALLER_HEADER),
		c.env.OAUTH_ISSUER,
	);
	if (!identity.ok) return c.json({ error: identity.error }, identity.status, { 'Cache-Control': 'no-store' });
	const brandOwnerReconciliation = await reconcileTrustedTenantBrandOwner({
		db: c.env.BRAND_AUDIT_DB,
		internalPrincipal: principal,
		tenantHeader: c.req.header('x-tenant'),
		canonicalOwnerId: identity.identity.principalId,
		toolName: normalizedToolName,
		args: body.arguments,
	});
	if (!brandOwnerReconciliation.ok) {
		return c.json({ error: brandOwnerReconciliation.error }, brandOwnerReconciliation.status, { 'Cache-Control': 'no-store' });
	}

	// The mobile credential is a scan-only capability. Authorization is derived
	// from the matched bearer, never from the caller-controlled X-BV-Caller header.
	if (principal === 'mobile' && normalizedToolName !== 'scan_domain') {
		return c.json({ error: 'mobile_tool_not_allowed' }, 403, { 'Cache-Control': 'no-store' });
	}

	// Agent-chat caller: enforce the read-only allowlist (defense-in-depth; bv-web
	// also gates, but this is the boundary-side guard). Normalize the alias first
	// (scan → scan_domain) so a legitimate aliased call isn't wrongly rejected.
	// See docs/design/agent-chat-tool-allowlist.md.
	if (isAgentCaller(c.req.header(AGENT_CALLER_HEADER)) && !isAgentAllowedTool(normalizedToolName)) {
		return c.json({ error: 'agent_tool_not_allowed' }, 403, { 'Cache-Control': 'no-store' });
	}

	// Shared per-tool policy gates (internal-only / auth-required / paid-only /
	// contract-flag) — the same chokepoint the public /mcp path consults.
	const policyDenial = internalToolPolicyDenial({
		principal,
		tool: normalizedToolName,
		tier: identity.identity.authTier,
		contractFlagGateEnabled: isContractFlagGateEnabled(c.env.ENFORCE_CONTRACT_FLAG_GATE),
	});
	if (policyDenial) return c.json(policyDenial, 403, { 'Cache-Control': 'no-store' });

	const url = new URL(c.req.url);
	const wantStructured = url.searchParams.get('format') === 'structured';

	let capturedResult: import('@blackveil/dns-checks/scoring').CheckResult | null = null;

	const cacheTtlSeconds = parseCacheTtl(c.env.CACHE_TTL_SECONDS);

	const toolArguments = stripDoorOnlyArgs(normalizedToolName, body.arguments);
	const result = await handleToolsCall({ name: body.name, arguments: toolArguments }, c.env.SCAN_CACHE, {
		providerSignaturesUrl: c.env.PROVIDER_SIGNATURES_URL,
		providerSignaturesAllowedHosts: c.env.PROVIDER_SIGNATURES_ALLOWED_HOSTS?.split(',')
			.map((h) => h.trim())
			.filter(Boolean),
		providerSignaturesSha256: c.env.PROVIDER_SIGNATURES_SHA256,
		analytics: createAnalyticsClient(c.env.MCP_ANALYTICS),
		profileAccumulator: c.env.PROFILE_ACCUMULATOR,
		profileAccumulatorShardMode: resolveAccumulatorShardModeFromEnv(c.env.PROFILE_ACCUMULATOR_SHARDING),
		waitUntil: (promise: Promise<unknown>) => c.executionCtx.waitUntil(promise),
		scoringConfig: parseScoringConfigCached(c.env.SCORING_CONFIG),
		cacheTtlSeconds,
		scanTimeoutMs: parseScanTimeout(c.env.SCAN_TIMEOUT_MS),
		perCheckTimeoutMs: parsePerCheckTimeout(c.env.PER_CHECK_TIMEOUT_MS),
		secondaryDoh: c.env.BV_DOH_ENDPOINT ? { endpoint: c.env.BV_DOH_ENDPOINT, token: c.env.BV_DOH_TOKEN } : undefined,
		whoisBinding: c.env.BV_WHOIS,
		infraProbe: c.env.BV_INFRA_PROBE,
		...ctSourceOptions(c.env),
		webPostureEnabled: parseWebPostureEnabled(c.env.WEB_POSTURE_ENABLED),
		// Recon backend (bv2-recon) — powers scan_buckets_* / osint_investigate_*.
		// The internal door (recon-sweep caller) MUST wire these or those tools
		// always degrade to the "unprovisioned" stub even when BV_RECON is bound,
		// which silently stalled the bv2-ops recon-sweep queue (fixed 2026-06-23).
		reconBinding: c.env.BV_RECON,
		reconAuthToken: c.env.BV_RECON_KEY,
		// Async brand-audit subsystem (discover_brand_domains_start /
		// brand_audit_batch_start / register_brand_audit_watch). Same
		// failure mode as the recon binding above: without these the
		// async *_start tools short-circuit to `unprovisioned` with no
		// auditId, so the bv2-ops brand-discovery sweep polls forever and
		// stores nothing. Bound to the same worker as the public path.
		brandAuditDb: c.env.BRAND_AUDIT_DB,
		watchWebhookSigningSecret: resolveWatchWebhookSigningSecret(c.env),
		// The first-party service registers watches that deliver to BlackVeil's
		// own Brand Drift receiver; only this authenticated door may do so.
		allowBrandDriftReceiver: principal === 'web' || principal === 'tenant-tool',
		brandAuditQueue: c.env.BRAND_AUDIT_QUEUE,
		rateLimitKv: c.env.RATE_LIMIT,
		quotaCoordinator: c.env.QUOTA_COORDINATOR,
		principalId: identity.identity.principalId,
		authTier: identity.identity.authTier,
		...(idempotencyKey
			? {
					idempotencyKey,
					idempotencyPrincipal: identity.identity.principalId,
				}
			: {}),
		// Tier 0/1/2 lookup closures — internal callers (load tests, bv-web
		// service binding, ops scripts) get the same tiered discovery path as
		// public `/mcp`. Closures stay `undefined` on BSL self-hosts where
		// the bindings aren't provisioned.
		...buildBrandTierLookups(c.env),
		...(wantStructured
			? {
					resultCapture: (r: import('@blackveil/dns-checks/scoring').CheckResult) => {
						capturedResult = r;
					},
				}
			: {}),
	});

	// B1: record an internal-source access-log row for domain-bearing tools (parity
	// with the public path, which only logs domain-bearing calls). No-domain tools
	// (extractAccessLogDomains → []) write no row. ip/ipHash sentinel 'unknown',
	// key_hash null, x-bv-caller → client_type. Best-effort via waitUntil.
	const accessLogDomains = extractAccessLogDomains(body.arguments);
	if (accessLogDomains.length > 0) {
		const doorCaller = keylessDoorCaller(c.req.raw);
		recordInternalAccessLog({
			toolName: normalizeToolName(body.name),
			domain: accessLogDomains[0],
			domains: accessLogDomains,
			status: result.isError ? 'error' : 'pass',
			clientType: doorCaller ?? c.req.header(AGENT_CALLER_HEADER) ?? null,
			source: doorCaller ? BOUND_DOOR_SOURCE : undefined,
			intelligenceDb: c.env.INTELLIGENCE_DB,
			analyticsQueue: c.env.MCP_ANALYTICS_QUEUE,
			analyticsPiiLevel: parseAnalyticsPiiLevel(c.env.ANALYTICS_PII_LEVEL),
			rollupInternal: c.env.ANALYTICS_ROLLUP_INTERNAL === 'true',
			ipEncryptionKey: c.env.MCP_ACCESS_LOG_IP_ENCRYPTION_KEY,
			ipEncryptionKeyVersion: c.env.MCP_ACCESS_LOG_IP_KEY_VERSION,
			startTime,
			waitUntil: (p: Promise<unknown>) => c.executionCtx.waitUntil(p),
		});
	}

	// If structured format was requested and a CheckResult was captured (TOOL_REGISTRY
	// CheckResult tools), return the raw CheckResult instead of MCP-framed text.
	if (wantStructured && capturedResult !== null) {
		return c.json({ result: capturedResult, isError: result.isError ?? false });
	}
	// Custom-shape tools (e.g. prioritize_portfolio_leads, map_registrar_products, scan_domain) don't
	// produce a CheckResult but DO set structuredContent. Surface that report under the
	// top-level `result` field the internal door contract uses (bv-web's door reads
	// `payload.result`; without this it would only see `structuredContent`, a different
	// field, and get undefined). ADDITIVE — the MCP-framed `content`/`structuredContent`
	// are preserved, so existing `?format=structured` callers that read them are unaffected.
	if (wantStructured && result.structuredContent !== undefined) {
		return c.json({ ...result, result: result.structuredContent });
	}

	return c.json(result);
});

/**
 * Why a grant's redirect_uri is refused, or null. Unregistered first; then the redirect policy, as in
 * /oauth/authorize: a registered URI is not enough, because a legacy client or a permissive CIMD
 * document can list a callback the policy forbids, and a grant here mints a real authorization code.
 */
function grantRedirectError(
	redirectUri: string,
	registered: readonly string[],
): 'redirect_uri_not_registered' | 'invalid_redirect_uri' | null {
	if (!redirectUriMatches(redirectUri, registered)) return 'redirect_uri_not_registered';
	return isAllowedOAuthRedirectUri(redirectUri) ? null : 'invalid_redirect_uri';
}

/**
 * POST /internal/oauth/grants
 *
 * Internal bv-web handoff endpoint for paid customer OAuth consent. bv-web
 * authenticates the user and subscription, then asks bv-mcp to create the
 * one-time authorization code bound to the original client, redirect URI, and PKCE challenge.
 */
internalRoutes.post('/oauth/grants', async (c) => {
	const expected = dedicatedCapability(c.env, 'BV_MCP_OAUTH_MINT_KEY');
	if (!expected) {
		return c.json({ error: 'internal_auth_not_configured' }, 503, { 'Cache-Control': 'no-store' });
	}

	if (!(await isAuthorizedRequest(c.req.header('authorization'), expected))) {
		return c.json({ error: 'unauthorized' }, 401, { 'Cache-Control': 'no-store' });
	}

	if (!c.env.SESSION_STORE) {
		return c.json({ error: 'session_store_not_configured' }, 500, { 'Cache-Control': 'no-store' });
	}

	let body;
	try {
		const bodyRead = await readBoundedText(c.req.raw, MAX_REQUEST_BODY_BYTES);
		if (!bodyRead.ok) return c.json({ error: 'request_too_large' }, 413, { 'Cache-Control': 'no-store' });
		body = InternalOAuthGrantRequestSchema.parse(JSON.parse(bodyRead.text));
	} catch {
		return c.json({ error: 'invalid_grant_request' }, 400, { 'Cache-Control': 'no-store' });
	}

	const kvEnvelopeKey = parseEnvelopeKey(c.env.KV_ENVELOPE_KEY) ?? undefined;
	// A registered (DCR) client or a Client ID Metadata Document client, with the same redirect
	// matching /oauth/authorize applies (exact, loopback port ignored), so bv-web can complete
	// paid consent for the Claude CIMD clients too.
	const client = await resolveClient(c.env.SESSION_STORE, body.clientId, kvEnvelopeKey);
	if (!client) {
		return c.json({ error: 'unknown_client' }, 400, { 'Cache-Control': 'no-store' });
	}
	const redirectError = grantRedirectError(body.redirectUri, client.redirect_uris);
	if (redirectError) {
		return c.json({ error: redirectError }, 400, { 'Cache-Control': 'no-store' });
	}
	// Service-binding requests use a synthetic `https://internal` URL, so the
	// public issuer cannot safely be derived from the request Host. Require the
	// operator-pinned issuer before minting a code or an RFC 9207 response.
	if (!c.env.OAUTH_ISSUER) {
		return c.json({ error: 'oauth_issuer_not_configured' }, 503, { 'Cache-Control': 'no-store' });
	}
	let issuer: string;
	try {
		issuer = resolveIssuer(c.req.url, c.env.OAUTH_ISSUER);
		const parsedIssuer = new URL(issuer);
		if (parsedIssuer.protocol !== 'https:' || parsedIssuer.username || parsedIssuer.password || parsedIssuer.search || parsedIssuer.hash) {
			throw new Error('invalid issuer');
		}
	} catch {
		return c.json({ error: 'oauth_issuer_invalid' }, 503, { 'Cache-Control': 'no-store' });
	}

	const code = createAuthorizationCode();
	await putCode(
		c.env.SESSION_STORE,
		code,
		buildCodeRecordFromEntitlement({
			clientId: body.clientId,
			redirectUri: body.redirectUri,
			codeChallenge: body.codeChallenge,
			...(body.scope ? { scope: body.scope } : {}),
			entitlement: body.entitlement,
		}),
		kvEnvelopeKey,
	);

	const redirectTo = new URL(body.redirectUri);
	redirectTo.searchParams.set('code', code);
	redirectTo.searchParams.set('state', body.state);
	redirectTo.searchParams.set('iss', issuer);
	return c.json({ redirectTo: redirectTo.toString(), expiresIn: OAUTH_CODE_TTL_SECONDS }, 200, {
		'Cache-Control': 'no-store',
		Pragma: 'no-cache',
	});
});

/**
 * POST /internal/oauth/revoke-subject
 *
 * Raises the subject's minimum entitlement generation, invalidating JWTs
 * minted for an older subscription state while preserving grants minted after
 * a later re-authorization. Legacy callers without a generation retain the
 * token-version bump behaviour.
 *
 * Secured behind its own revocation-only bearer — 503 when
 * BV_MCP_OAUTH_REVOKE_KEY is unset, 401 on missing/wrong bearer. The mint key
 * is deliberately not accepted here, and this key is never accepted by grant
 * or trial-key issuance routes.
 *
 * Request body: { "sub": string, "minEntitlementGeneration"?: number }
 * Response body: { "ok": true, "minEntitlementGeneration": number }
 *             or { "ok": true, "version": number } for legacy requests
 */
internalRoutes.post('/oauth/revoke-subject', async (c) => {
	const expected = dedicatedCapability(c.env, 'BV_MCP_OAUTH_REVOKE_KEY');
	if (!expected) {
		return c.json({ error: 'internal_auth_not_configured' }, 503, { 'Cache-Control': 'no-store' });
	}
	if (!(await isAuthorizedRequest(c.req.header('authorization'), expected))) {
		return c.json({ error: 'unauthorized' }, 401, { 'Cache-Control': 'no-store' });
	}
	if (!c.env.SESSION_STORE) {
		return c.json({ error: 'session_store_not_configured' }, 500, { 'Cache-Control': 'no-store' });
	}
	const idempotencyKey = parseIdempotencyKey(c.req.header('idempotency-key'));
	if (idempotencyKey === null) {
		return c.json({ error: 'invalid_idempotency_key' }, 400, { 'Cache-Control': 'no-store' });
	}

	let body: { sub: string; minEntitlementGeneration?: number };
	try {
		const bodyRead = await readBoundedText(c.req.raw, MAX_REQUEST_BODY_BYTES);
		if (!bodyRead.ok) return c.json({ error: 'request_too_large' }, 413, { 'Cache-Control': 'no-store' });
		const raw: unknown = JSON.parse(bodyRead.text);
		if (typeof raw !== 'object' || raw === null || typeof (raw as Record<string, unknown>).sub !== 'string') {
			throw new Error('invalid');
		}
		const minEntitlementGeneration = (raw as Record<string, unknown>).minEntitlementGeneration;
		if (
			minEntitlementGeneration !== undefined &&
			(!Number.isSafeInteger(minEntitlementGeneration) || (minEntitlementGeneration as number) < 1)
		) {
			throw new Error('invalid');
		}
		body = raw as { sub: string; minEntitlementGeneration?: number };
	} catch {
		return c.json(
			{ error: 'Invalid request body: sub must be a string and minEntitlementGeneration must be a positive safe integer when provided' },
			400,
			{ 'Cache-Control': 'no-store' },
		);
	}

	const sub = (body.sub as string).trim();
	if (!sub) {
		return c.json({ error: 'Invalid request body: sub must be a non-empty string' }, 400, { 'Cache-Control': 'no-store' });
	}
	if (body.minEntitlementGeneration !== undefined) {
		try {
			const minEntitlementGeneration = await raiseMinimumEntitlementGeneration(
				c.env.SESSION_STORE,
				sub,
				body.minEntitlementGeneration,
				c.env.QUOTA_COORDINATOR,
			);
			return c.json({ ok: true, minEntitlementGeneration }, 200, { 'Cache-Control': 'no-store' });
		} catch {
			return c.json({ error: 'authorization_state_unavailable' }, 503, { 'Cache-Control': 'no-store' });
		}
	}

	let version: number;
	try {
		if (idempotencyKey) {
			if (!c.env.QUOTA_COORDINATOR) {
				return c.json({ error: 'idempotency_state_unavailable' }, 503, { 'Cache-Control': 'no-store' });
			}
			const idempotency = await computeStrongIdempotencyKeys('oauth_revoke_subject', 'internal:oauth-grant', idempotencyKey, { sub });
			const result = await bumpTokenVersionIdempotently(
				c.env.SESSION_STORE,
				sub,
				idempotency.coordinationKey,
				idempotency.requestHash,
				Date.now() + STRONG_IDEMPOTENCY_TTL_SECONDS * 1000,
				c.env.QUOTA_COORDINATOR,
			);
			if (result.state === 'conflict') {
				return c.json({ error: 'idempotency_key_conflict' }, 409, { 'Cache-Control': 'no-store' });
			}
			version = result.value;
		} else {
			version = await bumpTokenVersion(c.env.SESSION_STORE, sub, c.env.QUOTA_COORDINATOR);
		}
	} catch {
		return c.json({ error: 'authorization_state_unavailable' }, 503, { 'Cache-Control': 'no-store' });
	}
	return c.json({ ok: true, version }, 200, { 'Cache-Control': 'no-store' });
});

/** Default concurrency for batch endpoint. */
const BATCH_DEFAULT_CONCURRENCY = 10;

/** Maximum request body size for batch endpoint (256 KB). */
const BATCH_MAX_BODY_BYTES = 262_144;

/**
 * POST /internal/tools/batch
 *
 * Batch tool invocation for bulk domain scanning.
 * Executes the same tool across multiple domains with controlled concurrency.
 *
 * Request body:
 *   { "domains": string[], "tool"?: string, "arguments"?: Record<string, unknown>, "concurrency"?: number }
 *
 * - `tool` defaults to "scan_domain"
 * - `arguments` are merged with `{ domain }` for each invocation
 * - `concurrency` controls parallelism (default 10, max 50)
 *
 * Query params: `?format=structured` returns raw CheckResult per domain
 *
 * Response body:
 *   { "results": Array<{ domain: string, result: unknown, isError: boolean }>, "summary": { total, succeeded, failed } }
 */
internalRoutes.post('/tools/batch', async (c) => {
	const batchStartTime = Date.now();
	const bodyRead = await readBoundedText(c.req.raw, BATCH_MAX_BODY_BYTES);
	if (!bodyRead.ok) {
		return c.json({ error: `Request body exceeds maximum of ${BATCH_MAX_BODY_BYTES} bytes` }, 413);
	}
	const raw = bodyRead.text;

	let body: { tool: string; domains: string[]; arguments?: Record<string, unknown>; concurrency?: number };
	try {
		const parsed = JSON.parse(raw);
		body = BatchRequestSchema.parse(parsed);
	} catch (err) {
		if (err instanceof ZodError) {
			return c.json({ error: `Invalid ${err.issues[0].path.join('.')}: ${err.issues[0].message}` }, 400);
		}
		return c.json({ error: 'Invalid request body' }, 400);
	}
	if (c.get('internalPrincipal') === 'tenant-tool' || c.get('internalPrincipal') === 'watch-cleanup') {
		return c.json({ error: 'tenant_batch_not_allowed' }, 403, { 'Cache-Control': 'no-store' });
	}

	const identity = await resolveToolDoorIdentity(
		c.get('internalPrincipal'),
		c.req.header('x-tenant'),
		c.req.header('x-auth-tier'),
		c.req.header(AGENT_CALLER_HEADER),
		c.env.OAUTH_ISSUER,
	);
	if (!identity.ok) return c.json({ error: identity.error }, identity.status, { 'Cache-Control': 'no-store' });
	const brandOwnerReconciliation = await reconcileTrustedTenantBrandOwner({
		db: c.env.BRAND_AUDIT_DB,
		internalPrincipal: c.get('internalPrincipal'),
		tenantHeader: c.req.header('x-tenant'),
		canonicalOwnerId: identity.identity.principalId,
		toolName: normalizeToolName(body.tool),
		args: body.arguments,
	});
	if (!brandOwnerReconciliation.ok) {
		return c.json({ error: brandOwnerReconciliation.error }, brandOwnerReconciliation.status, { 'Cache-Control': 'no-store' });
	}

	const normalizedToolName = normalizeToolName(body.tool);
	if (!INTERNAL_BATCH_SAFE_TOOLS.has(normalizedToolName)) {
		return c.json({ error: 'batch_tool_not_allowed' }, 403, { 'Cache-Control': 'no-store' });
	}

	// Agent-chat caller: same read-only allowlist as /tools/call (normalize alias first).
	if (isAgentCaller(c.req.header(AGENT_CALLER_HEADER)) && !isAgentAllowedTool(normalizedToolName)) {
		return c.json({ error: 'agent_tool_not_allowed' }, 403, { 'Cache-Control': 'no-store' });
	}

	// Same shared per-tool policy chokepoint as /tools/call — the batch door fans one
	// request out across many domains, so it must not be the softer of the two.
	const policyDenial = internalToolPolicyDenial({
		principal: c.get('internalPrincipal'),
		tool: normalizedToolName,
		tier: identity.identity.authTier,
		contractFlagGateEnabled: isContractFlagGateEnabled(c.env.ENFORCE_CONTRACT_FLAG_GATE),
	});
	if (policyDenial) return c.json(policyDenial, 403, { 'Cache-Control': 'no-store' });

	const toolName = body.tool;
	const extraArgs = pickBatchForwardArgs(normalizedToolName, body.arguments ?? {});
	const concurrency = body.concurrency ?? BATCH_DEFAULT_CONCURRENCY;

	const url = new URL(c.req.url);
	const wantStructured = url.searchParams.get('format') === 'structured';

	const cacheTtlSeconds = parseCacheTtl(c.env.CACHE_TTL_SECONDS);

	// Validate all domains upfront
	const validatedDomains: { input: string; sanitized: string | null; error?: string }[] = body.domains.map((d) => {
		if (typeof d !== 'string') return { input: String(d), sanitized: null, error: 'Invalid domain: not a string' };
		const validation = validateDomain(d);
		if (!validation.valid) return { input: d, sanitized: null, error: validation.error ?? 'Invalid domain' };
		const sanitized = sanitizeDomain(d);
		if (!sanitized) return { input: d, sanitized: null, error: 'Invalid domain after sanitization' };
		return { input: d, sanitized };
	});

	const results: { domain: string; result: unknown; isError: boolean }[] = [];
	let succeeded = 0;
	let failed = 0;

	// Process in batches with controlled concurrency
	const validEntries = validatedDomains.filter((v) => v.sanitized !== null);
	const invalidEntries = validatedDomains.filter((v) => v.sanitized === null);

	// Add validation failures immediately
	for (const entry of invalidEntries) {
		results.push({ domain: entry.input, result: { error: entry.error }, isError: true });
		failed++;
	}

	// Process valid domains in concurrent chunks
	for (let i = 0; i < validEntries.length; i += concurrency) {
		const chunk = validEntries.slice(i, i + concurrency);
		const chunkResults = await Promise.allSettled(
			chunk.map(async (entry) => {
				let capturedResult: import('@blackveil/dns-checks/scoring').CheckResult | null = null;

				const toolResult = await handleToolsCall(
					{ name: toolName, arguments: { ...extraArgs, domain: entry.sanitized } },
					c.env.SCAN_CACHE,
					{
						providerSignaturesUrl: c.env.PROVIDER_SIGNATURES_URL,
						providerSignaturesAllowedHosts: c.env.PROVIDER_SIGNATURES_ALLOWED_HOSTS?.split(',')
							.map((h) => h.trim())
							.filter(Boolean),
						providerSignaturesSha256: c.env.PROVIDER_SIGNATURES_SHA256,
						analytics: createAnalyticsClient(c.env.MCP_ANALYTICS),
						profileAccumulator: c.env.PROFILE_ACCUMULATOR,
						profileAccumulatorShardMode: resolveAccumulatorShardModeFromEnv(c.env.PROFILE_ACCUMULATOR_SHARDING),
						waitUntil: (promise: Promise<unknown>) => c.executionCtx.waitUntil(promise),
						scoringConfig: parseScoringConfigCached(c.env.SCORING_CONFIG),
						cacheTtlSeconds,
						scanTimeoutMs: parseScanTimeout(c.env.SCAN_TIMEOUT_MS),
						perCheckTimeoutMs: parsePerCheckTimeout(c.env.PER_CHECK_TIMEOUT_MS),
						secondaryDoh: c.env.BV_DOH_ENDPOINT ? { endpoint: c.env.BV_DOH_ENDPOINT, token: c.env.BV_DOH_TOKEN } : undefined,
						whoisBinding: c.env.BV_WHOIS,
						infraProbe: c.env.BV_INFRA_PROBE,
						...ctSourceOptions(c.env),
						webPostureEnabled: parseWebPostureEnabled(c.env.WEB_POSTURE_ENABLED),
						// Async brand-audit subsystem — parity with the single-call door
						// so a batched brand tool can also reach the D1 store + queue.
						brandAuditDb: c.env.BRAND_AUDIT_DB,
						watchWebhookSigningSecret: resolveWatchWebhookSigningSecret(c.env),
						brandAuditQueue: c.env.BRAND_AUDIT_QUEUE,
						rateLimitKv: c.env.RATE_LIMIT,
						quotaCoordinator: c.env.QUOTA_COORDINATOR,
						principalId: identity.identity.principalId,
						authTier: identity.identity.authTier,
						// Tier 0/1/2 lookup closures — batch invocations of brand tools
						// from internal callers must also exercise tiered mode when the
						// bindings are provisioned.
						...buildBrandTierLookups(c.env),
						...(wantStructured
							? {
									resultCapture: (r: import('@blackveil/dns-checks/scoring').CheckResult) => {
										capturedResult = r;
									},
								}
							: {}),
					},
				);

				const isError = toolResult.isError ?? false;

				// B1: one internal-source access-log row per processed domain (decision 4).
				// entry.sanitized is the canonical scanned domain (non-null within validEntries).
				recordInternalAccessLog({
					toolName: normalizeToolName(toolName),
					domain: entry.sanitized as string,
					status: isError ? 'error' : 'pass',
					clientType: c.req.header(AGENT_CALLER_HEADER) ?? null,
					intelligenceDb: c.env.INTELLIGENCE_DB,
					analyticsQueue: c.env.MCP_ANALYTICS_QUEUE,
					analyticsPiiLevel: parseAnalyticsPiiLevel(c.env.ANALYTICS_PII_LEVEL),
					rollupInternal: c.env.ANALYTICS_ROLLUP_INTERNAL === 'true',
					ipEncryptionKey: c.env.MCP_ACCESS_LOG_IP_ENCRYPTION_KEY,
					ipEncryptionKeyVersion: c.env.MCP_ACCESS_LOG_IP_KEY_VERSION,
					startTime: batchStartTime,
					waitUntil: (p: Promise<unknown>) => c.executionCtx.waitUntil(p),
				});

				// Parity with the single-call door (`/internal/tools/call`): under
				// `?format=structured`, `result` is the tool's PAYLOAD, never the
				// MCP frame. Two kinds of tool produce that payload differently:
				//
				//   1. TOOL_REGISTRY CheckResult tools → captured via `resultCapture`.
				//   2. Custom-shape tools (scan_domain, prioritize_portfolio_leads,
				//      map_registrar_products, … — the `NON_CHECK_RESULT_TOOLS` set) produce
				//      no CheckResult but DO set `structuredContent`.
				//
				// Case 2 previously fell through to `toolResult`, so a batched
				// custom-shape tool returned the MCP frame while a batched check tool
				// returned a bare payload — the same `payload.result` read could not
				// serve both. That asymmetry is the bug this branch fixes.
				const structuredPayload = capturedResult ?? toolResult.structuredContent;
				const result = wantStructured && structuredPayload !== undefined && structuredPayload !== null ? structuredPayload : toolResult;
				return { domain: entry.input, result, isError };
			}),
		);

		for (const settled of chunkResults) {
			if (settled.status === 'fulfilled') {
				results.push(settled.value);
				if (settled.value.isError) failed++;
				else succeeded++;
			} else {
				// Should not happen since handleToolsCall catches errors, but safety net
				const domain = chunk[chunkResults.indexOf(settled)]?.input ?? 'unknown';
				results.push({ domain, result: { error: 'Internal error' }, isError: true });
				failed++;
			}
		}
	}

	return c.json({
		results,
		summary: { total: body.domains.length, succeeded, failed },
	});
});

// ---------------------------------------------------------------------------
// Trial API Key Management
// ---------------------------------------------------------------------------

/**
 * Auth gate for /trial-keys (collection) and /trial-keys/* (item) — these routes
 * mint API credentials, so the network guard is not enough on its own. Mirrors
 * the /oauth/grants pattern: 503 if BV_MCP_OAUTH_MINT_KEY is unset (mis-deploy),
 * 401 on missing/bad bearer.
 */
const trialKeysAuthGate: import('hono').MiddlewareHandler<InternalAppEnv> = async (c, next) => {
	const expected = dedicatedCapability(c.env, 'BV_MCP_OAUTH_MINT_KEY');
	if (!expected) {
		return c.json({ error: 'internal_auth_not_configured' }, 503, { 'Cache-Control': 'no-store' });
	}
	if (!(await isAuthorizedRequest(c.req.header('authorization'), expected))) {
		return c.json({ error: 'unauthorized' }, 401, { 'Cache-Control': 'no-store' });
	}
	return next();
};
internalRoutes.use('/trial-keys', trialKeysAuthGate);
internalRoutes.use('/trial-keys/*', trialKeysAuthGate);

/**
 * POST /internal/trial-keys
 *
 * Create a new trial API key. Returns the raw key (shown once) and metadata.
 *
 * Request body: { "label": string, "tier"?: Tier, "expiresInDays"?: number, "maxUses"?: number }
 * Response body: { "key": string, "hash": string, "tier": string, "expiresAt": number, "maxUses": number }
 */
internalRoutes.post('/trial-keys', async (c) => {
	if (!c.env.RATE_LIMIT) {
		return c.json({ error: 'RATE_LIMIT KV namespace not configured' }, 500);
	}

	let body: { label: string; tier?: string; expiresInDays?: number; maxUses?: number };
	try {
		const bodyRead = await readBoundedText(c.req.raw, MAX_REQUEST_BODY_BYTES);
		if (!bodyRead.ok) return c.json({ error: `Request body exceeds maximum of ${MAX_REQUEST_BODY_BYTES} bytes` }, 413);
		body = CreateTrialKeyRequestSchema.parse(JSON.parse(bodyRead.text));
	} catch (err) {
		if (err instanceof ZodError) {
			return c.json({ error: `Invalid ${err.issues[0].path.join('.')}: ${err.issues[0].message}` }, 400);
		}
		return c.json({ error: 'Invalid request body' }, 400);
	}

	const kvEnvelopeKey = parseEnvelopeKey(c.env.KV_ENVELOPE_KEY) ?? undefined;
	const result = await createTrialKey(
		c.env.RATE_LIMIT,
		{
			label: body.label,
			tier: body.tier as import('./lib/config').McpApiKeyTier | undefined,
			expiresInDays: body.expiresInDays,
			maxUses: body.maxUses,
		},
		kvEnvelopeKey,
	);

	return c.json({
		key: result.rawKey,
		hash: result.hash,
		tier: result.record.tier,
		expiresAt: result.record.expiresAt,
		maxUses: result.record.maxUses,
		label: result.record.label,
	});
});

/**
 * GET /internal/trial-keys/:hash
 *
 * Get the current status of a trial key by its hash.
 */
internalRoutes.get('/trial-keys/:hash', async (c) => {
	if (!c.env.RATE_LIMIT) {
		return c.json({ error: 'RATE_LIMIT KV namespace not configured' }, 500);
	}

	const hash = c.req.param('hash');
	if (!/^[0-9a-f]{64}$/.test(hash)) {
		return c.json({ error: 'Invalid hash format' }, 400);
	}

	const kvEnvelopeKeyForGet = parseEnvelopeKey(c.env.KV_ENVELOPE_KEY) ?? undefined;
	const record = await getTrialKeyStatus(c.env.RATE_LIMIT, hash, kvEnvelopeKeyForGet);
	if (!record) {
		return c.json({ error: 'Trial key not found' }, 404);
	}

	const now = Date.now();
	return c.json({
		...record,
		expired: now >= record.expiresAt,
		exhausted: record.currentUses >= record.maxUses,
		usesRemaining: Math.max(0, record.maxUses - record.currentUses),
		daysRemaining: Math.max(0, Math.ceil((record.expiresAt - now) / (24 * 60 * 60 * 1000))),
	});
});

/**
 * DELETE /internal/trial-keys/:hash
 *
 * Revoke (delete) a trial key.
 */
internalRoutes.delete('/trial-keys/:hash', async (c) => {
	if (!c.env.RATE_LIMIT) {
		return c.json({ error: 'RATE_LIMIT KV namespace not configured' }, 500);
	}

	const hash = c.req.param('hash');
	if (!/^[0-9a-f]{64}$/.test(hash)) {
		return c.json({ error: 'Invalid hash format' }, 400);
	}

	try {
		const deleted = await revokeTrialKey(c.env.RATE_LIMIT, hash, c.env.QUOTA_COORDINATOR);
		return c.json({ deleted });
	} catch {
		return c.json({ error: 'trial_revocation_state_unavailable' }, 503, { 'Cache-Control': 'no-store', 'Retry-After': '30' });
	}
});

/**
 * GET /internal/trial-keys
 *
 * List all trial keys with their current status.
 */
internalRoutes.get('/trial-keys', async (c) => {
	if (!c.env.RATE_LIMIT) {
		return c.json({ error: 'RATE_LIMIT KV namespace not configured' }, 500);
	}

	const url = new URL(c.req.url);
	const limitParam = url.searchParams.get('limit');
	// Positive integers only (NaN, 0, negatives, fractions, exponents → 400); above the cap is clamped, as before.
	const requested = limitParam === null ? 100 : /^[0-9]+$/.test(limitParam) ? Number(limitParam) : 0;
	if (requested < 1) return c.json({ error: 'Invalid limit: expected an integer from 1 to 1000' }, 400);
	const limit = Math.min(requested, 1000);

	const kvEnvelopeKeyForList = parseEnvelopeKey(c.env.KV_ENVELOPE_KEY) ?? undefined;
	const keys = await listTrialKeys(c.env.RATE_LIMIT, { limit }, kvEnvelopeKeyForList);
	const now = Date.now();

	return c.json({
		keys: keys.map(({ hash, record }) => ({
			hash,
			...record,
			expired: now >= record.expiresAt,
			exhausted: record.currentUses >= record.maxUses,
			usesRemaining: Math.max(0, record.maxUses - record.currentUses),
		})),
		total: keys.length,
	});
});

// ---------------------------------------------------------------------------
// Enterprise Managed Auth (EMA) tenants — per-tenant trusted-issuer allowlist
// ---------------------------------------------------------------------------
//
// Two doors onto one store:
//   /internal/oauth/ema-tenants*   operator, BV_MCP_EMA_ADMIN_KEY: seed, list, approve, reject, delete
//   /internal/oauth/ema-self-serve bv-web settings, BV_MCP_OAUTH_MINT_KEY: customer-managed tenants only
// bv-web holds the mint key, so it reaches the store only through the narrow self-serve door and can
// never approve. The store is the EMA registry (oauth/ema-tenants.ts): one dedicated QuotaCoordinator
// instance that applies every write to the fresh record inside a transaction. Only an approved tenant owns
// its issuer or mints (isTenantActive).

const EMA_DISCOVERY_TIMEOUT_MS = 5000;
const EMA_DISCOVERY_MAX_BYTES = 16 * 1024;
const EMA_NO_STORE = { 'Cache-Control': 'no-store' } as const;
const EmaDiscoveryDocumentSchema = z.object({ issuer: z.string(), jwks_uri: z.string() });

/**
 * Auth gate for the operator EMA routes. They decide which IdPs may mint access tokens, so they take a
 * dedicated operator capability bv-web never holds: 503 when BV_MCP_EMA_ADMIN_KEY is unset (or weak, or
 * aliases another capability), 401 on a missing or wrong bearer.
 */
const emaAdminAuthGate: import('hono').MiddlewareHandler<InternalAppEnv> = async (c, next) => {
	const expected = dedicatedCapability(c.env, 'BV_MCP_EMA_ADMIN_KEY');
	if (!expected) return c.json({ error: 'internal_auth_not_configured' }, 503, EMA_NO_STORE);
	if (!(await isAuthorizedRequest(c.req.header('authorization'), expected))) return c.json({ error: 'unauthorized' }, 401, EMA_NO_STORE);
	return next();
};
internalRoutes.use('/oauth/ema-tenants', emaAdminAuthGate);
internalRoutes.use('/oauth/ema-tenants/*', emaAdminAuthGate);
// The bv-web settings seam rides the capability bv-web already holds server-side. `X-BV-Caller` is an audit label only.
internalRoutes.use('/oauth/ema-self-serve', trialKeysAuthGate);
internalRoutes.use('/oauth/ema-self-serve/*', trialKeysAuthGate);

/** Fetch `{issuer}/.well-known/openid-configuration`: 200 only, no redirects, ≤ 16KB. Null on any failure. */
async function fetchEmaDiscoveryDocument(normalizedIssuer: string): Promise<unknown> {
	try {
		const response = await safeFetch(`${normalizedIssuer}/.well-known/openid-configuration`, {
			redirect: 'manual',
			signal: AbortSignal.timeout(EMA_DISCOVERY_TIMEOUT_MS),
			headers: { Accept: 'application/json' },
		});
		if (response.status !== 200) {
			await disposeUnreadResponseBody(response);
			return null;
		}
		return await readJsonResponseCapped<unknown>(response, EMA_DISCOVERY_MAX_BYTES);
	} catch {
		return null;
	}
}

/**
 * The `jwks_uri` of a discovery document, only when the document names the SAME issuer
 * (normalized comparison) and the jwks_uri passes the outbound-URL gate. Null otherwise.
 */
function jwksUriFromDiscovery(doc: unknown, normalizedIssuer: string): string | null {
	const parsed = EmaDiscoveryDocumentSchema.safeParse(doc);
	if (!parsed.success) return null;
	try {
		if (normalizeIssuer(parsed.data.issuer) !== normalizedIssuer) return null;
		return validateOutboundUrl(parsed.data.jwks_uri).valid ? parsed.data.jwks_uri : null;
	} catch {
		return null;
	}
}

/** Zod-issue-path 400 convention; unrecognized-key messages echo caller field names, so they are replaced. */
function emaValidationError(err: ZodError): string {
	const issue = err.issues[0];
	if (issue.code === 'unrecognized_keys') return 'Invalid request body: unrecognized field';
	return `Invalid ${issue.path.join('.') || 'request body'}: ${issue.message}`;
}

/** Parse a body with `schema` and normalize its issuer. Errors are static strings; caller input is never echoed. */
async function readEmaBody<T extends { issuer: string }>(
	request: Request,
	schema: { parse(input: unknown): T },
): Promise<{ body: T } | { error: string; status: 400 | 413 }> {
	try {
		const bodyRead = await readBoundedText(request, MAX_REQUEST_BODY_BYTES);
		if (!bodyRead.ok) return { error: 'request_too_large', status: 413 };
		const body = schema.parse(JSON.parse(bodyRead.text));
		return { body: { ...body, issuer: normalizeIssuer(body.issuer) } };
	} catch (err) {
		if (err instanceof ZodError) return { error: emaValidationError(err), status: 400 };
		return { error: 'Invalid request body', status: 400 };
	}
}

/**
 * Every refusal a route answers with a static code: the registry's write refusals and the self-serve
 * discovery refusals. `ema_record_changed` is retryable: the record moved under a write that skipped discovery.
 */
type EmaRouteError = EmaWriteError | 'issuer_not_allowed' | 'issuer_discovery_failed';

const EMA_ROUTE_ERROR_STATUS: Record<EmaRouteError, 400 | 404 | 409> = {
	issuer_not_allowed: 400,
	issuer_discovery_failed: 400,
	not_found: 404,
	approval_stale: 409,
	issuer_conflict: 409,
	tenant_managed_by_operator: 409,
	ema_record_changed: 409,
};

function emaRouteError(c: import('hono').Context<InternalAppEnv>, error: EmaRouteError): Response {
	return c.json({ error }, EMA_ROUTE_ERROR_STATUS[error], EMA_NO_STORE);
}

/** What the self-serve caller sees: never jwks_uri, allowed_client_ids, token_epoch, source or created_at. */
function emaSelfServeView(rec: EmaTenantRecord) {
	return {
		tenant_id: rec.tenant_id,
		name: rec.name,
		issuer: rec.issuer,
		enabled: rec.enabled,
		approval: effectiveApproval(rec),
		tier: rec.tier,
		entitlement_expires_at: rec.entitlement_expires_at,
		updated_at: rec.updated_at,
		/** The revision a caller sends back as `expected_rev` to make its next PUT a compare-and-set. */
		rev: rec.rev ?? 0,
	};
}

/** One `ema_tenant_mutation` line per self-serve write and per operator decision: ids and state only, never issuer or key material. */
function logEmaTenantMutation(tenantId: string, action: 'upsert' | 'delete' | 'approve' | 'reject', rec: EmaTenantRecord | null): void {
	logEvent({
		timestamp: new Date().toISOString(),
		severity: 'info',
		category: 'oauth',
		result: 'ema_tenant_mutation',
		details: rec
			? { tenant_id: tenantId, action, source: rec.source ?? 'operator', approval: effectiveApproval(rec) }
			: { tenant_id: tenantId, action },
	});
}

const emaEnvelopeKey = (env: InternalEnv): Uint8Array | undefined => parseEnvelopeKey(env.KV_ENVELOPE_KEY) ?? undefined;

/** The registry (the coordinator's EMA shard), with the SESSION_STORE and envelope key its legacy import reads. */
const emaRegistryOf = (env: InternalEnv, kv: KVNamespace): EmaRegistry => ({
	coordinator: env.QUOTA_COORDINATOR,
	kv,
	kvEnvelopeKey: emaEnvelopeKey(env),
});

/** A registry that cannot answer, or a stored record that cannot be read, is a retryable 503: never a 401, never absence. */
function emaStoreError(c: import('hono').Context<InternalAppEnv>): Response {
	return c.json({ error: 'ema_store_unavailable' }, 503, { ...EMA_NO_STORE, 'Retry-After': '30' });
}

const EMA_TENANT_NOT_FOUND = { error: 'not_found', status: 404 } as const;
const EMA_SELF_SERVE_BAD_ID = { error: 'Invalid tenant_id: must be web- followed by the bv-web tenant id', status: 400 } as const;

/**
 * The SESSION_STORE and a :tenant_id matching `idPattern`, or the static error the route family answers
 * with: operator item routes 404 a malformed id, self-serve routes 400 one that is not a `web-` id.
 */
function emaItemTarget(
	c: import('hono').Context<InternalAppEnv>,
	badId: { error: string; status: 400 | 404 } = EMA_TENANT_NOT_FOUND,
	idPattern: RegExp = EMA_TENANT_ID_PATTERN,
): { kv: KVNamespace; tenantId: string } | Response {
	const kv = c.env.SESSION_STORE;
	if (!kv) return c.json({ error: 'session_store_not_configured' }, 500, EMA_NO_STORE);
	const tenantId = c.req.param('tenant_id') ?? '';
	return idPattern.test(tenantId) ? { kv, tenantId } : c.json({ error: badId.error }, badId.status, EMA_NO_STORE);
}

const selfServeTarget = (c: import('hono').Context<InternalAppEnv>) =>
	emaItemTarget(c, EMA_SELF_SERVE_BAD_ID, EMA_SELF_SERVE_TENANT_ID_PATTERN);

/** A self-serve issuer's jwks_uri, or its static 400 code. A shared issuer is refused before any network call. */
async function selfServeJwksUri(
	issuer: string,
): Promise<{ jwksUri: string } | { error: 'issuer_not_allowed' | 'issuer_discovery_failed' }> {
	if (isSharedIssuer(issuer)) return { error: 'issuer_not_allowed' };
	const jwksUri = jwksUriFromDiscovery(await fetchEmaDiscoveryDocument(issuer), issuer);
	return jwksUri ? { jwksUri } : { error: 'issuer_discovery_failed' };
}

/**
 * Create-or-update a customer-managed tenant. The stored tenant is read first, so an operator-managed (409)
 * or unreadable (503) one is refused before any network call. A write that only lowers privilege
 * (lowersPrivilegeOnly) skips discovery and reuses the stored jwks_uri; every other write discovers it. The
 * registry then decides jwks_uri, approval and epoch again on the FRESH record inside its transaction: when
 * the record moved so that discovery is needed after all, it answers ema_record_changed and the write is
 * retried once with discovery (which cannot answer that again).
 */
async function upsertSelfServeEmaTenant(
	registry: EmaRegistry,
	tenantId: string,
	body: EmaSelfServeUpsertRequest,
): Promise<EmaWriteResult | { status: 'issuer_not_allowed' | 'issuer_discovery_failed' }> {
	const existing = await getEmaTenant(registry, tenantId);
	if (existing && existing.source !== 'self-serve') return { status: 'tenant_managed_by_operator' };
	// Early answer for a stale expected_rev (no discovery fetch); the registry transaction stays the authority.
	if (!matchesExpectedRev(existing, body.expected_rev)) return { status: 'ema_record_changed' };
	if (existing && lowersPrivilegeOnly(existing, body)) {
		const lowered = await writeEmaTenant(registry, tenantId, { op: 'self-serve-upsert', body });
		if (lowered.status !== 'ema_record_changed' || body.expected_rev !== undefined) return lowered;
	}
	const discovered = await selfServeJwksUri(body.issuer);
	if ('error' in discovered) return { status: discovered.error };
	return writeEmaTenant(registry, tenantId, {
		op: 'self-serve-upsert',
		body,
		discovered: { issuer: body.issuer, jwks_uri: discovered.jwksUri },
	});
}

/**
 * Apply an operator decision inside the registry. Approve carries the reviewed snapshot and refuses (409
 * approval_stale) once the record has moved on; it also claims the issuer index, so approving a second tenant
 * for an issuer another approved tenant holds is 409 issuer_conflict. Reject is sticky and releases the issuer.
 */
async function decideEmaTenant(
	c: import('hono').Context<InternalAppEnv>,
	target: { kv: KVNamespace; tenantId: string },
	write: { op: 'approve'; reviewed: EmaApproveRequest } | { op: 'reject' },
): Promise<Response> {
	const registry = emaRegistryOf(c.env, target.kv);
	try {
		const result = await writeEmaTenant(registry, target.tenantId, write);
		if (result.status !== 'ok') return emaRouteError(c, result.status);
		logEmaTenantMutation(target.tenantId, write.op, result.record);
		return c.json(result.record, 200, EMA_NO_STORE);
	} catch {
		return emaStoreError(c);
	}
}

/**
 * Refuse a write while OAuth is on without a (parseable) envelope key. Records are no longer sealed (the
 * registry holds them in plaintext); the key only matters to the one-time import of the sealed legacy KV
 * tenants, which runs before the registry serves anything. Refusing up front keeps the gate the routes had.
 * With OAuth off the grant is unreachable and nothing can strand.
 */
const requireEmaEnvelopeKey: import('hono').MiddlewareHandler<InternalAppEnv> = async (c, next) => {
	if (c.env.ENABLE_OAUTH === 'true' && !emaEnvelopeKey(c.env)) return c.json({ error: 'envelope_key_required' }, 409, EMA_NO_STORE);
	return next();
};

/**
 * PUT /internal/oauth/ema-tenants — operator upsert. `jwks_uri` is resolved from the
 * issuer's OIDC discovery document when omitted.
 */
internalRoutes.put('/oauth/ema-tenants', requireEmaEnvelopeKey, async (c) => {
	const kv = c.env.SESSION_STORE;
	if (!kv) return c.json({ error: 'session_store_not_configured' }, 500, EMA_NO_STORE);

	const parsed = await readEmaBody(c.req.raw, EmaTenantUpsertRequestSchema);
	if ('error' in parsed) return c.json({ error: parsed.error }, parsed.status, EMA_NO_STORE);

	const { body } = parsed;
	// An operator-supplied jwks_uri is gated here; a discovered one is gated inside jwksUriFromDiscovery.
	// Static error string: the rejected value (which may carry userinfo) is never echoed.
	if (body.jwks_uri && !validateOutboundUrl(body.jwks_uri).valid) {
		return c.json({ error: 'Invalid jwks_uri: must be a public https URL' }, 400, EMA_NO_STORE);
	}
	const jwksUri = body.jwks_uri ?? jwksUriFromDiscovery(await fetchEmaDiscoveryDocument(body.issuer), body.issuer);
	if (!jwksUri) return c.json({ error: 'issuer_discovery_failed' }, 400, EMA_NO_STORE);

	const registry = emaRegistryOf(c.env, kv);
	try {
		const result = await writeEmaTenant(registry, body.tenant_id, { op: 'operator-upsert', body: { ...body, jwks_uri: jwksUri } });
		return result.status === 'ok' ? c.json(result.record, 200, EMA_NO_STORE) : emaRouteError(c, result.status);
	} catch {
		return emaStoreError(c);
	}
});

/**
 * GET /internal/oauth/ema-tenants — one page (≤ 100, tenant_id order) of tenants. `?approval=pending` (or
 * approved / rejected) filters it, e.g. to the operator's review queue (see effectiveApproval for records
 * without one); `next_cursor`, when present, is the `?cursor=` of the next page.
 */
internalRoutes.get('/oauth/ema-tenants', async (c) => {
	const kv = c.env.SESSION_STORE;
	if (!kv) return c.json({ error: 'session_store_not_configured' }, 500, EMA_NO_STORE);
	const filter = EmaApprovalSchema.optional().safeParse(c.req.query('approval'));
	if (!filter.success) return c.json({ error: 'Invalid approval: must be pending, approved or rejected' }, 400, EMA_NO_STORE);
	const cursor = c.req.query('cursor');
	if (cursor !== undefined && !EMA_TENANT_ID_PATTERN.test(cursor)) return c.json({ error: 'Invalid cursor' }, 400, EMA_NO_STORE);
	try {
		const page = await listEmaTenants(emaRegistryOf(c.env, kv), filter.data, cursor);
		return c.json({ tenants: page.records, total: page.records.length, next_cursor: page.cursor }, 200, EMA_NO_STORE);
	} catch {
		return emaStoreError(c);
	}
});

/** GET /internal/oauth/ema-tenants/:tenant_id */
internalRoutes.get('/oauth/ema-tenants/:tenant_id', async (c) => {
	const target = emaItemTarget(c);
	if (target instanceof Response) return target;
	try {
		const tenant = await getEmaTenant(emaRegistryOf(c.env, target.kv), target.tenantId);
		return tenant ? c.json(tenant, 200, EMA_NO_STORE) : c.json({ error: 'not_found' }, 404, EMA_NO_STORE);
	} catch {
		return emaStoreError(c);
	}
});

/**
 * POST /internal/oauth/ema-tenants/:tenant_id/approve — the operator's one-time sign-off. Body: the
 * reviewed {issuer, jwks_uri, rev}, which must still match the record (compared inside the registry transaction). Answers the full record.
 */
internalRoutes.post('/oauth/ema-tenants/:tenant_id/approve', requireEmaEnvelopeKey, async (c) => {
	const target = emaItemTarget(c);
	if (target instanceof Response) return target;
	const parsed = await readEmaBody(c.req.raw, EmaApproveRequestSchema);
	if ('error' in parsed) return c.json({ error: parsed.error }, parsed.status, EMA_NO_STORE);
	return decideEmaTenant(c, target, { op: 'approve', reviewed: parsed.body });
});

/** POST /internal/oauth/ema-tenants/:tenant_id/reject — sticky refusal; releases the issuer. Answers the full record. */
internalRoutes.post('/oauth/ema-tenants/:tenant_id/reject', requireEmaEnvelopeKey, async (c) => {
	const target = emaItemTarget(c);
	if (target instanceof Response) return target;
	return decideEmaTenant(c, target, { op: 'reject' });
});

/**
 * DELETE /internal/oauth/ema-tenants/:tenant_id — idempotent; removes the record and its issuer index, and
 * the tokens it issued (the id's epoch floor outlives it). It also clears a rejected tenant's history entirely.
 */
internalRoutes.delete('/oauth/ema-tenants/:tenant_id', async (c) => {
	const target = emaItemTarget(c);
	if (target instanceof Response) return target;
	try {
		await deleteEmaTenant(emaRegistryOf(c.env, target.kv), target.tenantId, 'operator');
		return c.body(null, 204, EMA_NO_STORE);
	} catch {
		return emaStoreError(c);
	}
});

// ─── EMA self-serve: the bv-web settings seam for customer-managed tenants ───
// :tenant_id is `web-<bv-web tenant id>`, and bv-web supplies tier and entitlement from the
// subscription. These routes only ever touch records whose source is 'self-serve'.

/**
 * PUT /internal/oauth/ema-self-serve/:tenant_id — create or update a customer-managed tenant from
 * {name, issuer, enabled, tier, entitlement_expires_at}. Shared issuers are refused, jwks_uri is always
 * discovered (except on a write that only lowers privilege, which reuses the stored one: see
 * lowersPrivilegeOnly), and a new tenant, a moved issuer or changed keys wait for operator approval
 * (upsertSelfServeEmaTenant). An optional If-Match carries the single strong revision ETag from GET,
 * enforced as expected_rev inside the registry transaction. Answers the redacted view and its ETag.
 */
internalRoutes.put('/oauth/ema-self-serve/:tenant_id', requireEmaEnvelopeKey, async (c) => {
	const target = selfServeTarget(c);
	if (target instanceof Response) return target;
	const parsed = await readEmaBody(c.req.raw, EmaSelfServeUpsertRequestSchema);
	if ('error' in parsed) return c.json({ error: parsed.error }, parsed.status, EMA_NO_STORE);
	const ifMatch = c.req.header('If-Match');
	if (ifMatch !== undefined) {
		const rev = /^"(0|[1-9]\d*)"$/.test(ifMatch) ? Number(ifMatch.slice(1, -1)) : NaN;
		if (!Number.isSafeInteger(rev)) {
			return c.json({ error: 'Invalid If-Match: expected a single strong revision ETag' }, 400, EMA_NO_STORE);
		}
		if (parsed.body.expected_rev !== undefined && parsed.body.expected_rev !== rev) {
			return c.json({ error: 'Invalid If-Match: conflicts with expected_rev' }, 400, EMA_NO_STORE);
		}
		parsed.body.expected_rev = rev;
	}
	try {
		const result = await upsertSelfServeEmaTenant(emaRegistryOf(c.env, target.kv), target.tenantId, parsed.body);
		if (result.status !== 'ok') return emaRouteError(c, result.status);
		logEmaTenantMutation(target.tenantId, 'upsert', result.record);
		return result.record
			? c.json(emaSelfServeView(result.record), 200, { ...EMA_NO_STORE, ETag: `"${result.record.rev ?? 0}"` })
			: emaStoreError(c);
	} catch {
		return emaStoreError(c);
	}
});

/** GET /internal/oauth/ema-self-serve/:tenant_id — the redacted view; 404 when absent or operator-managed. */
internalRoutes.get('/oauth/ema-self-serve/:tenant_id', async (c) => {
	const target = selfServeTarget(c);
	if (target instanceof Response) return target;
	try {
		const tenant = await getEmaTenant(emaRegistryOf(c.env, target.kv), target.tenantId);
		if (tenant?.source !== 'self-serve') return c.json({ error: 'not_found' }, 404, EMA_NO_STORE);
		return c.json(emaSelfServeView(tenant), 200, { ...EMA_NO_STORE, ETag: `"${tenant.rev ?? 0}"` });
	} catch {
		return emaStoreError(c);
	}
});

/**
 * DELETE /internal/oauth/ema-self-serve/:tenant_id — idempotent (204); refuses an operator-managed (409) or
 * unreadable (503) tenant. A tenant the operator ever rejected stays as a disabled, lapsed tombstone that
 * keeps its rejected issuers, so delete-and-recreate cannot launder a refusal; only the operator's own DELETE
 * clears it. Either way its tokens die. It is a write, so it needs the envelope key like the PUT does.
 */
internalRoutes.delete('/oauth/ema-self-serve/:tenant_id', requireEmaEnvelopeKey, async (c) => {
	const target = selfServeTarget(c);
	if (target instanceof Response) return target;
	const registry = emaRegistryOf(c.env, target.kv);
	try {
		const existing = await getEmaTenant(registry, target.tenantId);
		const result = await deleteEmaTenant(registry, target.tenantId, 'self-serve');
		if (result.status !== 'ok') return emaRouteError(c, result.status);
		logEmaTenantMutation(target.tenantId, 'delete', existing);
		return c.body(null, 204, EMA_NO_STORE);
	} catch {
		return emaStoreError(c);
	}
});

// ─── Analytics Endpoints ───────────────────────────────────────────────

/** Validate analytics prerequisites (CF_ACCOUNT_ID + CF_ANALYTICS_TOKEN) + resolve the AE dataset name. */
function requireAnalyticsConfig(env: InternalEnv): { accountId: string; token: string; dataset: string } | null {
	if (!env.CF_ACCOUNT_ID || !env.CF_ANALYTICS_TOKEN) return null;
	return { accountId: env.CF_ACCOUNT_ID, token: env.CF_ANALYTICS_TOKEN, dataset: resolveAnalyticsDataset(env.ANALYTICS_DATASET) };
}

/** Parse and clamp the `days` query parameter (1–90, default 7). */
function parseDays(url: URL): string {
	const raw = Number(url.searchParams.get('days') ?? 7);
	const clamped = Number.isFinite(raw) ? Math.max(1, Math.min(90, Math.round(raw))) : 7;
	return String(clamped);
}

/**
 * GET /internal/analytics/tier-summary
 *
 * Aggregated metrics across all tiers (or a single tier).
 * Query params: ?days=7&tier=developer
 *
 * Returns: tool usage, latency, error rates, cache performance,
 * rate limit hits, sessions, daily trend, and top tools per tier.
 */
internalRoutes.get('/analytics/tier-summary', handleAnalyticsTierSummary);

/** Bounded diagnostic for a 502: the Error message truncated to 100 chars, else 'unknown'. */
function queryFailureDetail(err: unknown): string {
	return err instanceof Error ? err.message.slice(0, 100) : 'unknown';
}

async function handleAnalyticsTierSummary(c: import('hono').Context<InternalAppEnv>) {
	const config = requireAnalyticsConfig(c.env);
	if (!config) {
		return c.json({ error: 'Analytics not configured (CF_ACCOUNT_ID + CF_ANALYTICS_TOKEN required)' }, 500);
	}

	const url = new URL(c.req.url);
	const days = parseDays(url);
	const hours = String(Number(days) * 24);
	const tier = url.searchParams.get('tier') ?? undefined;

	try {
		const [usage, latency, errors, cache, rateLimits, sessions, trend, topTools] = await Promise.all([
			queryAnalyticsEngine(config.accountId, config.token, queryTierToolUsage(days, tier, config.dataset)),
			queryAnalyticsEngine(config.accountId, config.token, queryTierLatency(days, tier, config.dataset)),
			queryAnalyticsEngine(config.accountId, config.token, queryTierErrorRate(days, tier, config.dataset)),
			queryAnalyticsEngine(config.accountId, config.token, queryTierCachePerformance(days, tier, config.dataset)),
			queryAnalyticsEngine(config.accountId, config.token, queryTierRateLimits(days, tier, config.dataset)),
			queryAnalyticsEngine(config.accountId, config.token, queryTierSessions(days, tier, config.dataset)),
			queryAnalyticsEngine(config.accountId, config.token, queryTierDailyTrend(days, tier, config.dataset)),
			queryAnalyticsEngine(config.accountId, config.token, queryTierTopTools(hours, config.dataset)),
		]);

		return c.json({
			days,
			tier: tier ?? 'all',
			usage,
			latency,
			errors,
			cache,
			rateLimits,
			sessions,
			trend,
			topTools,
		});
	} catch (err) {
		return c.json({ error: 'Analytics query failed', detail: queryFailureDetail(err) }, 502);
	}
}

/**
 * GET /internal/analytics/health
 *
 * The two health figures the Claude connector directory publishes, for 1, 7 and 30 days:
 * request-error rate (band: 2% / 5%) and error rate including tool results marked as errors.
 *
 * Coverage (`coverage: 'public_mcp_failures_only'`): the total holds every executed request (bound door and
 * legacy messages endpoint included) plus failures refused before execution on the public `/mcp` endpoint;
 * failures on those two other paths, and bodies too malformed to label, are not recorded
 * (`queryHealthCounts`). Successful stream GETs and DELETEs are in no total. A window reaching back before
 * the failure series began is counted only from `since`, so it is never diluted by requests that could not
 * have a failure row.
 *
 * `directory` on each window is the `claude_connector` slice and is the figure to hold against the
 * directory's badge. The directory may count things this Worker cannot see (sign-in endpoints outside
 * `/mcp`, blocks at the edge), so agreement is close, not exact.
 */
internalRoutes.get('/analytics/health', async (c) => {
	const config = requireAnalyticsConfig(c.env);
	if (!config) {
		return c.json({ error: 'Analytics not configured (CF_ACCOUNT_ID + CF_ANALYTICS_TOKEN required)' }, 500);
	}
	const now = Date.now();
	try {
		const windows = await Promise.all(
			HEALTH_WINDOW_DAYS.map(async (days) => {
				const [counts, reasons] = await Promise.all([
					queryAnalyticsEngine(config.accountId, config.token, queryHealthCounts(String(days), config.dataset)),
					queryAnalyticsEngine(config.accountId, config.token, queryHealthTopErrorReasons(String(days), config.dataset)),
				]);
				return buildHealthWindow(days, counts, reasons, now);
			}),
		);
		return c.json({ seriesStart: HEALTH_SERIES_START, coverage: 'public_mcp_failures_only', windows });
	} catch (err) {
		return c.json({ error: 'Analytics query failed', detail: queryFailureDetail(err) }, 502);
	}
});

/**
 * GET /internal/analytics/key-usage
 *
 * Per-key usage breakdown.
 * Query params: ?days=7&key_hash=<prefix>
 *
 * key_hash is the 16-char prefix stored in analytics blobs.
 */
internalRoutes.get('/analytics/key-usage', handleAnalyticsKeyUsage);

async function handleAnalyticsKeyUsage(c: import('hono').Context<InternalAppEnv>) {
	const config = requireAnalyticsConfig(c.env);
	if (!config) {
		return c.json({ error: 'Analytics not configured (CF_ACCOUNT_ID + CF_ANALYTICS_TOKEN required)' }, 500);
	}

	const url = new URL(c.req.url);
	const days = parseDays(url);
	const keyHashPrefix = url.searchParams.get('key_hash') ?? undefined;

	try {
		const rows = await queryAnalyticsEngine(config.accountId, config.token, queryKeyUsage(days, keyHashPrefix, config.dataset));
		return c.json({ days, keyHash: keyHashPrefix ?? 'all', usage: rows });
	} catch (err) {
		return c.json({ error: 'Analytics query failed', detail: queryFailureDetail(err) }, 502);
	}
}

/** `?source=` values the usage endpoint filters on; anything else means "all". */
const USAGE_SOURCE_FILTERS: ReadonlySet<string> = new Set(['public', 'internal', BOUND_DOOR_SOURCE]);

/**
 * GET /internal/analytics/usage  (D1, precise — not sampled)
 * Per-customer (key_hash) call counts over a bounded window.
 * Query: ?days=7&key_hash=<16-char prefix>
 */
internalRoutes.get('/analytics/usage', async (c) => {
	const db = c.env.INTELLIGENCE_DB;
	if (!db) return c.json({ error: 'Analytics store not configured (INTELLIGENCE_DB required)' }, 500);
	const url = new URL(c.req.url);
	const days = Number(parseDays(url));
	const windowSec = days * 86400;
	const keyHash = url.searchParams.get('key_hash') ?? undefined;
	// Differentiate internal (bv-web service-binding `/internal/tools/*`) from external
	// traffic: 'public' (the `/mcp` default handler) and 'binding' (the bound public door,
	// lib/bound-door.ts). Legacy rows predate the `source` column → COALESCE to
	// 'public'. An unrecognized `?source=` value is ignored (treated as 'all'), matching
	// the endpoint's lenient posture — only the known set is ever bound into the filter.
	const sourceParam = url.searchParams.get('source');
	const sourceFilter = sourceParam && USAGE_SOURCE_FILTERS.has(sourceParam) ? sourceParam : undefined;
	try {
		const filters: string[] = [`created_at >= (strftime('%s','now') - ?)`];
		const binds: unknown[] = [windowSec];
		if (keyHash) {
			filters.push('key_hash = ?');
			binds.push(keyHash);
		}
		if (sourceFilter) {
			filters.push(`COALESCE(source, 'public') = ?`);
			binds.push(sourceFilter);
		}
		const sql = `SELECT key_hash, tool_name, COALESCE(source, 'public') AS source, COUNT(*) AS calls, MAX(created_at) AS last_seen
			   FROM mcp_access_log WHERE ${filters.join(' AND ')}
			   GROUP BY key_hash, tool_name, COALESCE(source, 'public') ORDER BY calls DESC LIMIT 500`;
		const { results } = await db
			.prepare(sql)
			.bind(...binds)
			.all();
		return c.json({ days: String(days), keyHash: keyHash ?? 'all', source: sourceFilter ?? 'all', usage: results ?? [] });
	} catch (err) {
		return c.json({ error: 'Usage query failed', detail: err instanceof Error ? err.message.slice(0, 100) : 'unknown' }, 502);
	}
});

/**
 * GET /internal/analytics/digest
 *
 * High-level tier digest (suitable for daily webhook reports).
 * Query params: ?days=1
 */
internalRoutes.get('/analytics/digest', async (c) => {
	const config = requireAnalyticsConfig(c.env);
	if (!config) {
		return c.json({ error: 'Analytics not configured (CF_ACCOUNT_ID + CF_ANALYTICS_TOKEN required)' }, 500);
	}

	const url = new URL(c.req.url);
	const days = parseDays(url);
	const hours = String(Number(days) * 24);

	try {
		const rows = await queryAnalyticsEngine(config.accountId, config.token, queryTierDigest(hours, config.dataset));
		return c.json({ days, tiers: rows });
	} catch (err) {
		return c.json({ error: 'Analytics query failed', detail: err instanceof Error ? err.message.slice(0, 100) : 'unknown' }, 502);
	}
});

/**
 * GET /internal/analytics/geo (AE, sampled) — geographic rollup for dashboards.
 *
 * Counts per country/region/city/asn from `tool_call`. Query params: ?days=7
 */
internalRoutes.get('/analytics/geo', async (c) => {
	const config = requireAnalyticsConfig(c.env);
	if (!config) {
		return c.json({ error: 'Analytics not configured (CF_ACCOUNT_ID + CF_ANALYTICS_TOKEN required)' }, 500);
	}
	const days = parseDays(new URL(c.req.url));
	try {
		const rows = await queryAnalyticsEngine(config.accountId, config.token, queryGeoRollup(days, config.dataset));
		return c.json({ days, geo: rows });
	} catch (err) {
		return c.json({ error: 'Geo query failed', detail: err instanceof Error ? err.message.slice(0, 100) : 'unknown' }, 502);
	}
});

/**
 * Strict bearer gate for the forensics re-identification surface.
 *
 * Unlike `internalLenientAuthGate`, this gate IGNORES `REQUIRE_INTERNAL_AUTH=false`
 * and ALWAYS enforces — the endpoint decrypts raw client IPs, so the network
 * guard alone is insufficient. Fail-closed: 503 if `BV_WEB_INTERNAL_KEY` is unset
 * (mis-deploy), 401 on missing/wrong bearer. Registered BEFORE the route below.
 */
const internalStrictAuthGate: import('hono').MiddlewareHandler<{ Bindings: InternalEnv }> = async (c, next) => {
	const expected = c.env.BV_WEB_INTERNAL_KEY;
	if (!expected) return c.json({ error: 'internal_auth_not_configured' }, 503, { 'Cache-Control': 'no-store' });
	if (!(await isAuthorizedRequest(c.req.header('authorization'), expected))) {
		return c.json({ error: 'unauthorized' }, 401, { 'Cache-Control': 'no-store' });
	}
	return next();
};
internalRoutes.use('/analytics/forensics', internalStrictAuthGate);

/**
 * Stored shapes of the `mcp_access_log` hash columns, so a value that cannot match any
 * row is rejected before SQL (erase must never DELETE for an arbitrary string).
 * ip_hash: `i_`/`n_` + FNV-1a hex (hashIpForAnalytics / hashNetworkLocalityForAnalytics,
 * src/lib/analytics.ts) or the internal door's `'unknown'` sentinel (recordInternalAccessLog).
 * key_hash: first 16 hex chars of the SHA-256 key digest (`analyticsKeyHash`, src/index.ts).
 */
const ACCESS_LOG_IP_HASH_PATTERN = /^(?:[in]_[0-9a-f]{1,8}|unknown)$/;
const ACCESS_LOG_KEY_HASH_PATTERN = /^[0-9a-f]{16}$/;

/** Returns an `Invalid …` message for the first malformed hash filter, else null. Absent/empty filters are not checked. */
function invalidAccessLogHashFilter(ipHash: string | null, keyHash: string | null): string | null {
	if (ipHash && !ACCESS_LOG_IP_HASH_PATTERN.test(ipHash)) return 'Invalid ip_hash: expected an i_/n_ analytics hash';
	if (keyHash && !ACCESS_LOG_KEY_HASH_PATTERN.test(keyHash)) return 'Invalid key_hash: expected 16 lowercase hex characters';
	return null;
}

/**
 * GET /internal/analytics/forensics (D1, STRICT) — recent events with DECRYPTED IP.
 *
 * Operator-only re-identification surface; every call writes a self-audit row
 * into the `mcp_access_log_audit` table in INTELLIGENCE_DB (`action = analytics.forensics.decrypt`).
 * Query: ?days=1&key_hash=<prefix>&ip_hash=<hash>
 */
internalRoutes.get('/analytics/forensics', async (c) => {
	const db = c.env.INTELLIGENCE_DB;
	if (!db) return c.json({ error: 'Analytics store not configured (INTELLIGENCE_DB required)' }, 500);
	const { decryptIpEvidence } = await import('./mcp/execute');
	const url = new URL(c.req.url);
	const days = Number(parseDays(url));
	const windowSec = days * 86400;
	const ipHash = url.searchParams.get('ip_hash');
	const keyHash = url.searchParams.get('key_hash');
	const invalidHash = invalidAccessLogHashFilter(ipHash, keyHash);
	if (invalidHash) return c.json({ error: invalidHash }, 400);
	try {
		const filters: string[] = [`created_at >= (strftime('%s','now') - ?)`];
		const binds: unknown[] = [windowSec];
		if (ipHash) {
			filters.push('ip_hash = ?');
			binds.push(ipHash);
		}
		if (keyHash) {
			filters.push('key_hash = ?');
			binds.push(keyHash);
		}
		const { results } = await db
			.prepare(
				`SELECT created_at, ip_ciphertext, ip_key_version, ip_masked, ip_hash, key_hash, country, ptr_hostname, tool_name, domain
				FROM mcp_access_log WHERE ${filters.join(' AND ')} ORDER BY created_at DESC LIMIT 200`,
			)
			.bind(...binds)
			.all();
		const key = c.env.MCP_ACCESS_LOG_IP_ENCRYPTION_KEY;
		const events = await Promise.all(
			(results ?? []).map(async (r) => {
				const row = r as Record<string, unknown>;
				const ip = row.ip_ciphertext ? await decryptIpEvidence(String(row.ip_ciphertext), key) : null;
				return { ...row, ip: ip ?? row.ip_masked ?? null, ip_ciphertext: undefined };
			}),
		);

		// Self-audit: record WHO decrypted WHAT SCOPE into mcp_access_log_audit — a table in
		// INTELLIGENCE_DB (the same DB the forensics handler already binds), NOT the tenants
		// registry `audit_events` (a SEPARATE D1 this handler has no binding to — writing there
		// would throw "no such table" on every call). `scope` is JSON {days, filters, count} so
		// the trail captures the actual re-identification scope, not just that one occurred. A
		// failed audit write is LOGGED at warn (not silently swallowed) so monitoring can catch a
		// broken trail; the response still returns (fail-open, matching the codebase ethos).
		const auditScope = JSON.stringify({ days, ipHashFilter: ipHash ?? null, keyHashFilter: keyHash ?? null, resultCount: events.length });
		await db
			.prepare(`INSERT INTO mcp_access_log_audit (id, actor, action, ip_hash, scope, outcome) VALUES (?, ?, ?, ?, ?, ?)`)
			.bind(crypto.randomUUID(), 'internal_bearer', 'analytics.forensics.decrypt', ipHash ?? null, auditScope, 'success')
			.run()
			.catch((auditErr) =>
				logError(auditErr instanceof Error ? auditErr : String(auditErr), {
					severity: 'warn',
					category: 'audit',
					details: { event: 'analytics.forensics.decrypt', auditWriteFailed: true },
				}),
			);

		return c.json({ days: String(days), count: events.length, events });
	} catch (err) {
		return c.json({ error: 'Forensics query failed', detail: err instanceof Error ? err.message.slice(0, 100) : 'unknown' }, 502);
	}
});

internalRoutes.use('/analytics/erase', internalStrictAuthGate);

/**
 * POST /internal/analytics/erase (D1, STRICT) — data-subject erasure.
 *
 * Deletes every `mcp_access_log` row matching the given `key_hash` and/or
 * `ip_hash` (at least one required; both = AND). The `mcp_access_log_audit`
 * trail is deliberately NOT erased — the self-audit row written below is the
 * durable evidence that the erasure happened. Same strict bearer gate as
 * forensics: this endpoint destroys evidence, so the network guard alone is
 * insufficient. Query: ?key_hash=<hash>&ip_hash=<hash>
 */
internalRoutes.post('/analytics/erase', async (c) => {
	const db = c.env.INTELLIGENCE_DB;
	if (!db) return c.json({ error: 'Analytics store not configured (INTELLIGENCE_DB required)' }, 500);
	const url = new URL(c.req.url);
	const ipHash = url.searchParams.get('ip_hash');
	const keyHash = url.searchParams.get('key_hash');
	if (!ipHash && !keyHash) return c.json({ error: 'Missing required parameter: key_hash or ip_hash' }, 400);
	const invalidHash = invalidAccessLogHashFilter(ipHash, keyHash);
	if (invalidHash) return c.json({ error: invalidHash }, 400);
	try {
		const filters: string[] = [];
		const binds: unknown[] = [];
		if (ipHash) {
			filters.push('ip_hash = ?');
			binds.push(ipHash);
		}
		if (keyHash) {
			filters.push('key_hash = ?');
			binds.push(keyHash);
		}
		const result = await db
			.prepare(`DELETE FROM mcp_access_log WHERE ${filters.join(' AND ')}`)
			.bind(...binds)
			.run();
		const deleted = result.meta?.changes ?? 0;

		const auditScope = JSON.stringify({ ipHashFilter: ipHash ?? null, keyHashFilter: keyHash ?? null, deleted });
		await db
			.prepare(`INSERT INTO mcp_access_log_audit (id, actor, action, ip_hash, scope, outcome) VALUES (?, ?, ?, ?, ?, ?)`)
			.bind(crypto.randomUUID(), 'internal_bearer', 'analytics.subject.erase', ipHash ?? null, auditScope, 'success')
			.run()
			.catch((auditErr) =>
				logError(auditErr instanceof Error ? auditErr : String(auditErr), {
					severity: 'warn',
					category: 'audit',
					details: { event: 'analytics.subject.erase', auditWriteFailed: true },
				}),
			);

		return c.json({ deleted, key_hash: keyHash ?? null, ip_hash: ipHash ?? null });
	} catch (err) {
		return c.json({ error: 'Erase failed', detail: err instanceof Error ? err.message.slice(0, 100) : 'unknown' }, 502);
	}
});
