// SPDX-License-Identifier: BUSL-1.1

/**
 * Tenant orchestrator routes.
 *
 * Mounted by `src/internal.ts` under `/internal/tenants/*`. All three routes share:
 *   - the existing `/internal` network guard (public client-IP header absence)
 *   - a mandatory dedicated `BV_MCP_TENANT_KEY` bearer gate
 *   - the `X-Tenant` header → `resolveTenant()` lookup against the shared
 *     registry D1 (`TENANT_REGISTRY_DB` binding)
 *
 * The orchestrator accepts portfolio uploads, dispatches chunked batch scans,
 * and serves cycle reports. Heavy lifting (DoH, scoring) stays in
 * `handleToolsCall`.
 */

import { Hono } from 'hono';
import { drizzle } from 'drizzle-orm/d1';
import { ZodError } from 'zod';
import { handleToolsCall } from '../handlers/tools';
import { createAnalyticsClient, hashDomain, hashForAnalytics, hashIpForAnalytics } from '../lib/analytics';
import { resolveClientIpFromHeaderGetter } from '../lib/client-ip';
import { parseScoringConfigCached } from '../lib/scoring-config';
import {
	MAX_INTERNAL_BATCH_BODY_BYTES,
	MAX_TENANT_PORTFOLIO_BODY_BYTES,
	parseCacheTtl,
	parsePerCheckTimeout,
	parseScanTimeout,
} from '../lib/config';
import { validateDomain, sanitizeDomain } from '../lib/sanitize';
import { logError } from '../lib/log';
import {
	PortfolioRequestSchema,
	ScanRequestSchema,
	ReportParamsSchema,
	DiscoveryRequestSchema,
	TENANT_ID_REGEX,
	type ScanQueueMessage,
} from '../schemas/tenant-internal';
import { discoverBrandDomains, discoveryCompleteness } from '../tools/discover-brand-domains';
import { brandPublishedEvidence, type BrandEvidenceObservation } from '../lib/brand-evidence';
import { certificateIndexOptions, ctSourceOptions, type CtSourceEnv } from '../worker/runtime-config';
import { computeFingerprint, fingerprintsDiffer } from './dns-fingerprint';
import { resolveTenant, type ResolverEnv, type TenantDbHandle } from './tenant-resolver';
import { recordAuditEvent } from './audit';
import { checkAndRecord, PER_TENANT_QUOTAS, type RateLimitBucket } from './per-tenant-rate-limit';
import * as registrySchema from './db/schema/registry';
import { resolveAccumulatorShardModeFromEnv } from '../lib/profile-accumulator';
import type { AuditEvent } from '../schemas/audit';
import type { CheckResult } from '../lib/scoring';
import { cycleHoldsScan, persistScan, repairPartialScanIfNeeded } from './queue-consumer';
import { parseTenantScanSnapshot, toTenantScanSnapshot, type TenantScanSnapshot } from './scan-snapshot';
import { readBoundedText } from '../lib/request-body';
import type { QuotaCoordinator } from '../lib/quota-coordinator';

/**
 * Minimal `Queue<T>` shape — Cloudflare's runtime types pin this to the
 * declared message body type. We type it locally so the producer compiles
 * without dragging in the full ambient definitions.
 */
type ScanQueueProducer = {
	sendBatch(messages: { body: ScanQueueMessage; contentType?: 'json' }[]): Promise<unknown>;
};

type TenantEnv = ResolverEnv & CtSourceEnv & {
	SCAN_CACHE?: KVNamespace;
	/** Per-tenant rate limiter state — same KV as the public per-IP limiter. */
	RATE_LIMIT?: KVNamespace;
	/** Strong state for atomic weighted scan-dispatch reservations. */
	QUOTA_COORDINATOR?: DurableObjectNamespace<QuotaCoordinator>;
	PROFILE_ACCUMULATOR?: DurableObjectNamespace;
	/** R10 - ProfileAccumulator write-sharding mode (default-off). See BvMcpEnv in index.ts. */
	PROFILE_ACCUMULATOR_SHARDING?: string;
	MCP_ANALYTICS?: AnalyticsEngineDataset;
	/** Optional AE dataset-name override; defaults to `bv_dns_security_mcp` (see `resolveAnalyticsDataset`). NOT the binding name. */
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
	BV_SCANNER_QUEUE?: ScanQueueProducer;
	/**
	 * Optional credential-bound tenant-scope map. JSON object
	 * mapping `hex(SHA-256(bearer))` → array of sub-tenant ids that credential may
	 * target. When absent, a matching `X-Tenant-Scope` assertion is mandatory.
	 * Malformed, non-canonical, or absent bearer entries deny all tenant access.
	 */
	TENANT_KEY_SCOPE?: string;
};

export const tenantRoutes = new Hono<{ Bindings: TenantEnv }>();

const DEFAULT_SCAN_CONCURRENCY = 10;
/** Keep default sync scans small; larger sets use the existing queue producer. */
export const MAX_DEFAULT_SYNC_SCAN_DOMAINS = 50;
/**
 * The most messages one `sendBatch` call takes. A call is also limited to 256 KB; a scan
 * message is under 600 bytes (schema-bounded ids and domain), so 100 stay well under it.
 */
const SCAN_QUEUE_SEND_BATCH_SIZE = 100;
const PORTFOLIO_UPSERT_SQL =
	'INSERT INTO domains (domain, source, added_at) VALUES (?, ?, ?) ' + 'ON CONFLICT(domain) DO UPDATE SET source = excluded.source';
/** Default discovery seeds. A domain that discovery added is not a seed: one wrong match would vouch for the next. */
const DISCOVERY_SEEDS_SQL = "SELECT domain FROM domains WHERE watch = 1 AND source <> 'discovery' LIMIT 10";
const PORTFOLIO_PROBE_SQL = 'SELECT domain FROM domains WHERE domain = ? LIMIT 1';
/** `domain IN (?, …)` lookups stay ≤ 90 bound params, under D1/workerd's 100-param-per-statement cap. */
const DOMAIN_IDS_LOOKUP_CHUNK = 90;
const REPORT_SCANS_SQL = 'SELECT score, grade FROM scans WHERE cycle_id = ?';
const REPORT_FINDINGS_SQL =
	'SELECT category, severity, COUNT(*) as count FROM findings WHERE scan_id IN (SELECT id FROM scans WHERE cycle_id = ?) GROUP BY category, severity';
/** How long a scan start keeps an otherwise empty cycle known. Bounds the audit read to its (tenant, time) index. */
const KNOWN_CYCLE_WINDOW_MS = 7 * 24 * 3600 * 1000;
/**
 * Does this tenant's cycle exist although no scan of it is saved? True for a weekly
 * cycle, and for a cycle started through `/scan` whose queued scans are still running
 * or whose scans were all errored or outside the portfolio. Both reads carry the
 * tenant id: the registry is shared, so another tenant's cycle id must read as unknown.
 */
const KNOWN_CYCLE_SQL =
	'SELECT 1 AS known WHERE EXISTS (SELECT 1 FROM tenant_cycles WHERE id = ? AND sub_tenant_id = ?) ' +
	"OR EXISTS (SELECT 1 FROM audit_events WHERE sub_tenant_id = ? AND timestamp > ? AND action = 'scan.start' " +
	"AND outcome = 'success' AND resource_id = ?)";

/** Translate Zod errors to "Invalid <field>: <msg>" — matches SAFE_ERROR_PREFIXES. */
function zodToError(err: ZodError): string {
	const issue = err.issues[0];
	return `Invalid ${issue.path.join('.') || 'request'}: ${issue.message}`;
}

/** Pull X-Tenant from the Hono request and validate against the regex. */
function extractTenantHeader(c: { req: { header(name: string): string | undefined } }): string | { error: string } {
	const raw = c.req.header('x-tenant');
	if (!raw) return { error: 'Missing required header: X-Tenant' };
	if (!TENANT_ID_REGEX.test(raw)) return { error: 'Invalid tenant identifier' };
	return raw;
}

/**
 * TRUST INVARIANT (FINDING #5 / BOLA):
 *
 * `/internal/tenants/*` is authenticated with the dedicated
 * `BV_MCP_TENANT_KEY`; the `X-Tenant` header selects the tenant. The bearer is
 * then bound to an explicit tenant allowlist by `TENANT_KEY_SCOPE`.
 *
 *   1. `X-Tenant-Scope` request header — a comma/space-separated allowlist of
 *      sub-tenant ids bv-web vouches the caller may touch (forwarded per request).
 *   2. `TENANT_KEY_SCOPE` env — a JSON map of `hex(SHA-256(bearer))` → allowed
 *      sub-tenant ids, binding a specific credential to specific tenants.
 *
 * Enforcement is fail-closed: without a map, `X-Tenant-Scope` must authorize
 * the requested tenant. That mode intentionally treats the dedicated strong,
 * unique bearer as an all-tenant orchestrator authority and the per-request
 * header as its asserted narrow scope; provision that key only to the trusted
 * orchestrator. With a map, a canonical full credential hash and a matching
 * tenant entry are mandatory; the header may only narrow that scope.
 */
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

/**
 * hex(SHA-256(value)) — the SAME 64-hex-char credential-hash convention as the
 * full `keyHash` derived in `src/lib/tier-auth.ts` (`hex(SHA-256(rawToken))`).
 *
 * TODO(reuse): this duplicates the hex-SHA-256 logic in `tier-auth.ts` (line ~155,
 * `hashTokenRaw` + the hex map). It is kept local because there is NO cleanly
 * importable hex-SHA-256 helper today: `tier-auth.ts`'s `hashTokenRaw` is private
 * and returns raw bytes (not hex), `lib/analytics.ts`'s hashers are FNV-1a (not
 * SHA-256), and `lib/auth.ts`'s comparator returns a boolean. If/when an exported
 * `hex(SHA-256(...))` helper lands, import it here so the hash convention has ONE
 * source.
 */
async function sha256Hex(value: string): Promise<string> {
	const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value));
	return Array.from(new Uint8Array(digest))
		.map((b) => b.toString(16).padStart(2, '0'))
		.join('');
}

/** Parse an `X-Tenant-Scope` header into a set of allowed sub-tenant ids. */
function parseScopeHeader(raw: string | undefined): Set<string> | null {
	if (!raw) return null;
	const ids = raw
		.split(/[\s,]+/)
		.map((s) => s.trim())
		.filter(Boolean);
	return ids.length > 0 ? new Set(ids) : null;
}

/**
 * Parse the `TENANT_KEY_SCOPE` env map and return the allowed ids for this bearer
 * hash, if listed.
 *
 * REQUIRED KEY FORMAT (FINDING #6): each JSON key is the bearer's credential hash.
 * The canonical form is the FULL 64-lowercase-hex `hex(SHA-256(bearer))` — the
 * same value `keyHash` carries before analytics truncation. Only the canonical
 * full hash is accepted; prefixes are ambiguous authorization identifiers.
 *
 * Example (full, canonical):
 *   { "d98e0aceefca229728fdbdd7fa479f224a7a31cb53bde4f083c1a181015e79b2": ["tenant-1"] }
 */
function scopeForKeyHash(rawEnv: string | undefined, keyHash: string): Set<string> | null {
	if (!rawEnv) return null;
	let parsed: unknown;
	try {
		parsed = JSON.parse(rawEnv);
	} catch {
		// Authorization configuration is a security boundary: malformed means deny.
		return null;
	}
	if (typeof parsed !== 'object' || parsed === null) return null;
	const map = parsed as Record<string, unknown>;
	if (Object.keys(map).some((key) => !SHA256_HEX_RE.test(key))) return null;
	const entry = map[keyHash];
	if (!Array.isArray(entry)) return null;
	if (entry.some((value) => typeof value !== 'string' || !TENANT_ID_REGEX.test(value))) return null;
	const ids = entry as string[];
	return new Set(ids);
}

/**
 * Assert the caller is entitled to the resolved sub-tenant. Missing or invalid
 * scope configuration denies access.
 *
 * `TENANT_KEY_SCOPE` keys are `hex(SHA-256(bearer))`: the full 64-lowercase-hex
 * digest (canonical). Truncated analytics hashes are never authorization keys.
 */
async function assertTenantScope(
	c: { req: { header(name: string): string | undefined }; env: { TENANT_KEY_SCOPE?: string } },
	subTenantId: string,
): Promise<boolean> {
	const headerScope = parseScopeHeader(c.req.header('x-tenant-scope'));

	let envScope: Set<string> | null = null;
	const rawEnv = c.env.TENANT_KEY_SCOPE;
	if (!rawEnv) return headerScope?.has(subTenantId) === true;
	const bearer = (c.req.header('authorization') ?? '').replace(/^Bearer\s+/i, '').trim();
	if (!bearer) return false;
	const keyHash = await sha256Hex(bearer);
	if (!SHA256_HEX_RE.test(keyHash)) return false;
	envScope = scopeForKeyHash(rawEnv, keyHash);
	if (!envScope) return false;

	// INTERSECTION, not union: every signal that is present must independently
	// allow the tenant. The `TENANT_KEY_SCOPE` env map is bound to sha256(bearer)
	// and is the credential-anchored cap; the `X-Tenant-Scope` header is
	// caller-supplied and may only NARROW that cap, never widen it (otherwise an
	// attacker holding the shared key would send a permissive header to bypass the
	// env map). Each present scope is therefore a hard gate.
	if (envScope && !envScope.has(subTenantId)) return false;
	if (headerScope && !headerScope.has(subTenantId)) return false;
	return true;
}

/**
 * FINDING #8: single choke-point for the per-route BOLA scope gate. Runs the
 * fail-closed `assertTenantScope` check and, on denial, dispatches the standard
 * `tenant_scope_denied` audit event and returns the 403 response. Returns `null`
 * when the caller is in scope, so the caller continues normally.
 *
 * Factored out of the four routes (/portfolio, /scan, /discover, /report) so a
 * new tenant route can't silently forget the scope check — the
 * `tenant-scope-coverage` audit pins `denyIfOutOfScope` call-site count ==
 * `resolveTenant` call-site count. `auditPartial` carries the per-route
 * action/resource fields (which legitimately differ — e.g. /scan + /report
 * include `subTenantId`, /portfolio + /discover do not); this helper only injects
 * the uniform `outcome: 'denied'` + `blob.reason: 'tenant_scope_denied'`.
 */
async function denyIfOutOfScope(
	c: Parameters<typeof assertTenantScope>[0] & TenantRequestCtx & { json(body: unknown, status: number): Response },
	subTenantId: string,
	auditPartial: Omit<AuditPartial, 'outcome' | 'blob'>,
): Promise<Response | null> {
	if (await assertTenantScope(c, subTenantId)) return null;
	dispatchAudit(c, {
		...auditPartial,
		outcome: 'denied',
		blob: { reason: 'tenant_scope_denied' },
	});
	return c.json({ error: 'Resource not found' }, 403);
}

/** UUIDv4 generation via Web Crypto. Workers runtime exposes randomUUID. */
function newCycleId(): string {
	return crypto.randomUUID();
}

/** The given domains that are in the tenant's portfolio. */
async function enrolledDomains(tenantDb: TenantDbHandle, domains: readonly string[]): Promise<Set<string>> {
	// D1 caps bound parameters at 100 per statement, and the schema admits up to
	// MAX_PORTFOLIO_DOMAINS entries — chunk the lookup and union the enrolled set.
	const enrolled = new Set<string>();
	for (let i = 0; i < domains.length; i += DOMAIN_IDS_LOOKUP_CHUNK) {
		const chunk = domains.slice(i, i + DOMAIN_IDS_LOOKUP_CHUNK);
		const placeholders = chunk.map(() => '?').join(',');
		const rows = await tenantDb
			.prepare(`SELECT domain FROM domains WHERE domain IN (${placeholders})`)
			.bind(...chunk)
			.all<{ domain: string }>();
		for (const r of rows.results ?? []) enrolled.add(r.domain);
	}
	return enrolled;
}

/** True only when the lookup answered and the domain is not in the portfolio. */
async function isOutsidePortfolio(tenantDb: TenantDbHandle, domain: string): Promise<boolean> {
	try {
		return (await tenantDb.prepare(PORTFOLIO_PROBE_SQL).bind(domain).first<{ domain: string }>()) === null;
	} catch {
		return false;
	}
}

/**
 * Dispatch an audit event for a Tenant orchestrator action via ctx.waitUntil so
 * the audit insert never blocks the response. Caller supplies the event body
 * minus the actor / network metadata, which we derive from the request.
 *
 * actorTier defaults to 'partner' (the bv-web service binding identity); when
 * paid OAuth tier propagation lands, this will become claim-driven.
 *
 * Phase 6 hardening: every 4xx/5xx return path now also dispatches an audit
 * event (outcome `'denied'` or `'error'`) so security posture analytics
 * reflect rejected traffic, not only successful upserts/scans/reads.
 */
type AuditPartial = Omit<AuditEvent, 'actorPrincipal' | 'actorTier' | 'ipHash' | 'cfRay'>;

type TenantRequestCtx = {
	req: { header(name: string): string | undefined };
	env: { TENANT_REGISTRY_DB?: D1Database };
	executionCtx: { waitUntil(promise: Promise<unknown>): void };
};

function dispatchAudit(c: TenantRequestCtx, partial: AuditPartial): void {
	const registryD1 = c.env.TENANT_REGISTRY_DB;
	if (!registryD1) return;
	const bearer = (c.req.header('authorization') ?? '').replace(/^Bearer\s+/i, '').trim();
	const ip = resolveClientIpFromHeaderGetter((name) => c.req.header(name));
	const event: AuditEvent = {
		...partial,
		actorPrincipal: bearer ? hashForAnalytics(bearer) : 'anonymous',
		actorTier: 'partner',
		ipHash: ip !== 'unknown' ? hashIpForAnalytics(ip) : undefined,
		cfRay: c.req.header('cf-ray') ?? undefined,
	};
	const db = drizzle(registryD1, { schema: registrySchema });
	// Cast to a structural ExecutionContext for Drizzle's API; the only method we
	// rely on at runtime is waitUntil, which both shapes provide.
	c.executionCtx.waitUntil(recordAuditEvent(db, event, c.executionCtx as ExecutionContext));
}

/**
 * Bound the resourceId we put in the audit row. Tenant headers, cycle ids,
 * and similar fields can be attacker-controlled before validation succeeds —
 * keeping them ≤64 chars matches the AuditEventSchema cap and prevents an
 * attacker from spamming megabyte rows into `audit_events` via header abuse.
 */
function safeResourceId(raw: string | undefined): string {
	if (!raw) return '<unknown>';
	const s = String(raw).slice(0, 64);
	return s.length > 0 ? s : '<unknown>';
}

/**
 * Run the per-tenant rate limiter if `RATE_LIMIT` KV is bound. Returns
 * `allowed: true` with full quota when KV is unavailable so a misconfigured
 * deployment doesn't 429 every legitimate call.
 *
 * Tier resolution follows `ResolvedTenant.tier` (additive on the resolver) —
 * defaults to `'default'` until bv-web wires up the override path.
 */
async function maybeRateLimit(
	c: { env: { RATE_LIMIT?: KVNamespace; QUOTA_COORDINATOR?: DurableObjectNamespace<QuotaCoordinator> } },
	subTenantId: string,
	bucket: RateLimitBucket,
	tier: string,
	amount = 1,
): Promise<{ allowed: boolean; remaining: number; resetAt: number; unavailable?: boolean }> {
	const kv = c.env.RATE_LIMIT;
	if (!kv && !(bucket === 'scans:day' && c.env.QUOTA_COORDINATOR)) {
		// Limiter is opt-in via the binding — keep behavior identical to pre-Phase-6
		// when unbound (e.g. local `wrangler dev`).
		const safeTier = (tier as keyof typeof PER_TENANT_QUOTAS) in PER_TENANT_QUOTAS ? (tier as keyof typeof PER_TENANT_QUOTAS) : 'default';
		const q = PER_TENANT_QUOTAS[safeTier];
		const fakeReset = Date.now() + 60_000;
		// Pull a representative quota for the bucket so callers can still
		// surface a meaningful Retry-After if they ever hit a synthetic deny.
		const remaining = bucket === 'scans:day' ? q.scansPerDay : bucket === 'portfolio:min' ? q.portfolioPerMin : q.reportsPerMin;
		return { allowed: true, remaining, resetAt: fakeReset };
	}
	const safeTier = (tier as keyof typeof PER_TENANT_QUOTAS) in PER_TENANT_QUOTAS ? (tier as keyof typeof PER_TENANT_QUOTAS) : 'default';
	return checkAndRecord(kv, subTenantId, bucket, safeTier, amount, c.env.QUOTA_COORDINATOR);
}

/** Build the 429 response with `Retry-After` set to seconds-until-reset. */
function rateLimited(
	c: {
		json(body: unknown, status: number, headers?: Record<string, string>): Response;
	},
	resetAt: number,
): Response {
	const retryAfterSeconds = Math.max(1, Math.ceil((resetAt - Date.now()) / 1000));
	return c.json({ error: 'Rate limit exceeded', retry_after: retryAfterSeconds }, 429, { 'Retry-After': String(retryAfterSeconds) });
}

// ─── POST /internal/tenants/portfolio ──────────────────────────────────────────

tenantRoutes.post('/portfolio', async (c) => {
	try {
		const bodyRead = await readBoundedText(c.req.raw, MAX_TENANT_PORTFOLIO_BODY_BYTES);
		if (!bodyRead.ok) {
			// Tenant header has not been read yet — resourceId is `<unknown>`.
			dispatchAudit(c, {
				action: 'portfolio.upsert',
				resourceType: 'sub_tenant',
				resourceId: '<unknown>',
				outcome: 'denied',
				blob: { reason: 'body_too_large', byteLength: bodyRead.byteLength, maxBytes: MAX_TENANT_PORTFOLIO_BODY_BYTES },
			});
			return c.json({ error: `Request body exceeds maximum of ${MAX_TENANT_PORTFOLIO_BODY_BYTES} bytes` }, 413);
		}
		const raw = bodyRead.text;

		const tenantOrErr = extractTenantHeader(c);
		if (typeof tenantOrErr !== 'string') {
			const headerRaw = c.req.header('x-tenant');
			dispatchAudit(c, {
				action: 'portfolio.upsert',
				resourceType: 'sub_tenant',
				resourceId: safeResourceId(headerRaw),
				outcome: 'denied',
				blob: { reason: 'invalid_tenant_header', error: tenantOrErr.error },
			});
			return c.json({ error: tenantOrErr.error }, 400);
		}

		let body: { domains: string[] };
		try {
			body = PortfolioRequestSchema.parse(JSON.parse(raw)) as { domains: string[] };
		} catch (err) {
			const errMsg = err instanceof ZodError ? zodToError(err) : 'Invalid request body';
			dispatchAudit(c, {
				action: 'portfolio.upsert',
				resourceType: 'sub_tenant',
				resourceId: safeResourceId(tenantOrErr),
				outcome: 'denied',
				blob: { reason: 'invalid_body', error: errMsg },
			});
			return c.json({ error: errMsg }, 400);
		}

		// Domain shape validated by Zod; semantic validation (SSRF / blocklist) here.
		const sanitized: string[] = [];
		for (const d of body.domains) {
			const v = validateDomain(d);
			if (!v.valid) {
				dispatchAudit(c, {
					action: 'portfolio.upsert',
					resourceType: 'sub_tenant',
					resourceId: safeResourceId(tenantOrErr),
					outcome: 'denied',
					blob: { reason: 'invalid_domain', error: v.error ?? 'rejected' },
				});
				return c.json({ error: `Invalid domain: ${v.error ?? 'rejected'}` }, 400);
			}
			const s = sanitizeDomain(d);
			if (!s) {
				dispatchAudit(c, {
					action: 'portfolio.upsert',
					resourceType: 'sub_tenant',
					resourceId: safeResourceId(tenantOrErr),
					outcome: 'denied',
					blob: { reason: 'invalid_domain_after_sanitize' },
				});
				return c.json({ error: `Invalid domain: ${d}` }, 400);
			}
			sanitized.push(s);
		}

		let tenant;
		try {
			tenant = await resolveTenant(c.env, tenantOrErr);
		} catch (err) {
			const msg = err instanceof Error ? err.message : 'Tenant not found';
			const status = msg.startsWith('Tenant not found') ? 404 : 400;
			const errMsg = status === 404 ? msg : msg.startsWith('Invalid') ? msg : 'Invalid tenant identifier';
			dispatchAudit(c, {
				action: 'portfolio.upsert',
				resourceType: 'sub_tenant',
				resourceId: safeResourceId(tenantOrErr),
				outcome: 'denied',
				blob: { reason: status === 404 ? 'tenant_not_found' : 'tenant_lookup_failed', error: errMsg },
			});
			return c.json({ error: errMsg }, status);
		}

		// FINDING #5 (BOLA): opt-in per-credential tenant-scope assertion. No-op
		// (returns null) unless a scope signal is configured, so the live
		// single-key bv-web flow is unchanged. Factored into denyIfOutOfScope
		// (FINDING #8) so all 4 routes share one choke-point.
		const portfolioScopeDeny = await denyIfOutOfScope(c, tenant.subTenantId, {
			action: 'portfolio.upsert',
			resourceType: 'sub_tenant',
			resourceId: safeResourceId(tenantOrErr),
		});
		if (portfolioScopeDeny) return portfolioScopeDeny;

		// Phase 4: the resolver hands back a backend-agnostic handle; a missing
		// backend already threw `Tenant not found` above (→ 404), so no env probe.
		const tenantDb = tenant.db;

		// Per-tenant rate limit. Audit on rejection, then 429 with Retry-After.
		const rl = await maybeRateLimit(c, tenant.subTenantId, 'portfolio:min', tenant.tier);
		if (!rl.allowed) {
			dispatchAudit(c, {
				action: 'portfolio.upsert',
				resourceType: 'sub_tenant',
				resourceId: safeResourceId(tenantOrErr),
				outcome: 'denied',
				blob: { reason: 'rate_limit_exceeded', bucket: 'portfolio:min', tier: tenant.tier },
			});
			return rateLimited(c, rl.resetAt);
		}

		let inserted = 0;
		let updated = 0;
		let skipped = 0;
		const now = Date.now();
		for (const domain of sanitized) {
			try {
				const existing = await tenantDb.prepare(PORTFOLIO_PROBE_SQL).bind(domain).first<{ domain: string }>();
				await tenantDb.prepare(PORTFOLIO_UPSERT_SQL).bind(domain, 'api', now).run();
				if (existing) updated += 1;
				else inserted += 1;
			} catch {
				skipped += 1;
			}
		}

		dispatchAudit(c, {
			action: 'portfolio.upsert',
			resourceType: 'sub_tenant',
			resourceId: tenantOrErr,
			outcome: 'success',
			blob: { inserted, updated, skipped, total: sanitized.length },
		});

		return c.json({ inserted, updated, skipped, total: sanitized.length });
	} catch (err) {
		const message = err instanceof Error ? err.message.slice(0, 256) : 'unknown';
		dispatchAudit(c, {
			action: 'portfolio.upsert',
			resourceType: 'sub_tenant',
			resourceId: safeResourceId(c.req.header('x-tenant')),
			outcome: 'error',
			blob: { reason: 'unhandled_exception', message },
		});
		return c.json({ error: 'Internal error' }, 500);
	}
});

// ─── POST /internal/tenants/scan ───────────────────────────────────────────────

tenantRoutes.post('/scan', async (c) => {
	try {
		const bodyRead = await readBoundedText(c.req.raw, MAX_INTERNAL_BATCH_BODY_BYTES);
		if (!bodyRead.ok) {
			dispatchAudit(c, {
				action: 'scan.start',
				resourceType: 'cycle',
				resourceId: '<unknown>',
				subTenantId: safeResourceId(c.req.header('x-tenant')),
				outcome: 'denied',
				blob: { reason: 'body_too_large', byteLength: bodyRead.byteLength, maxBytes: MAX_INTERNAL_BATCH_BODY_BYTES },
			});
			return c.json({ error: `Request body exceeds maximum of ${MAX_INTERNAL_BATCH_BODY_BYTES} bytes` }, 413);
		}
		const raw = bodyRead.text;

		const tenantOrErr = extractTenantHeader(c);
		if (typeof tenantOrErr !== 'string') {
			const headerRaw = c.req.header('x-tenant');
			dispatchAudit(c, {
				action: 'scan.start',
				resourceType: 'cycle',
				resourceId: '<unknown>',
				subTenantId: safeResourceId(headerRaw),
				outcome: 'denied',
				blob: { reason: 'invalid_tenant_header', error: tenantOrErr.error },
			});
			return c.json({ error: tenantOrErr.error }, 400);
		}

		let body: {
			cycle_id?: string;
			domain_ids?: string[];
			domains?: string[];
			concurrency?: number;
			force_refresh?: boolean;
			mode?: 'sync' | 'queue';
		};
		try {
			body = ScanRequestSchema.parse(JSON.parse(raw)) as typeof body;
		} catch (err) {
			const errMsg = err instanceof ZodError ? zodToError(err) : 'Invalid request body';
			dispatchAudit(c, {
				action: 'scan.start',
				resourceType: 'cycle',
				resourceId: '<unknown>',
				subTenantId: safeResourceId(tenantOrErr),
				outcome: 'denied',
				blob: { reason: 'invalid_body', error: errMsg },
			});
			return c.json({ error: errMsg }, 400);
		}

		let tenant;
		try {
			tenant = await resolveTenant(c.env, tenantOrErr);
		} catch (err) {
			const msg = err instanceof Error ? err.message : 'Tenant not found';
			const status = msg.startsWith('Tenant not found') ? 404 : 400;
			const errMsg = status === 404 ? msg : msg.startsWith('Invalid') ? msg : 'Invalid tenant identifier';
			dispatchAudit(c, {
				action: 'scan.start',
				resourceType: 'cycle',
				resourceId: '<unknown>',
				subTenantId: safeResourceId(tenantOrErr),
				outcome: 'denied',
				blob: { reason: status === 404 ? 'tenant_not_found' : 'tenant_lookup_failed', error: errMsg },
			});
			return c.json({ error: errMsg }, status);
		}

		// FINDING #5 (BOLA): opt-in per-credential tenant-scope assertion (FINDING #8 helper).
		const scanScopeDeny = await denyIfOutOfScope(c, tenant.subTenantId, {
			action: 'scan.start',
			resourceType: 'cycle',
			resourceId: '<unknown>',
			subTenantId: safeResourceId(tenantOrErr),
		});
		if (scanScopeDeny) return scanScopeDeny;

		// Phase 4: backend-agnostic handle from the resolver (see /portfolio note).
		const tenantDb = tenant.db;

		// Resolve target domains:
		//   1. domain_ids → portfolio-enrolled IDs only (DB-verified; rejects unenrolled)
		//   2. domains    → explicit ad-hoc scan list (validateDomain still runs; does
		//                   NOT require portfolio enrollment — by design)
		//   3. neither    → full active portfolio
		let targets: string[] = [];
		if (body.domain_ids && body.domain_ids.length > 0) {
			// Enforce portfolio enrollment so a tenant can't burn quota on arbitrary
			// strings dressed as IDs. validateDomain() runs below regardless.
			const enrolledSet = await enrolledDomains(tenantDb, body.domain_ids);
			targets = body.domain_ids.filter((d) => enrolledSet.has(d));
			if (targets.length === 0) {
				const requested = body.domain_ids.length;
				dispatchAudit(c, {
					action: 'scan.start',
					resourceType: 'cycle',
					resourceId: '<unknown>',
					subTenantId: safeResourceId(tenantOrErr),
					outcome: 'denied',
					blob: { reason: 'unenrolled_domain_ids', unenrolled_count: requested },
				});
				return c.json({ error: 'Invalid domain_ids: none enrolled in tenant portfolio' }, 400);
			}
		} else if (body.domains && body.domains.length > 0) {
			targets = body.domains;
		} else {
			const rows = await tenantDb.prepare('SELECT domain FROM domains WHERE watch = 1').all<{ domain: string }>();
			targets = (rows.results ?? []).map((r) => r.domain);
		}

		// Validate / sanitize.
		const validated: string[] = [];
		for (const d of targets) {
			const v = validateDomain(d);
			if (!v.valid) continue;
			const s = sanitizeDomain(d);
			if (s) validated.push(s);
		}

		if (body.mode === 'sync' && validated.length > MAX_DEFAULT_SYNC_SCAN_DOMAINS) {
			dispatchAudit(c, {
				action: 'scan.start',
				resourceType: 'cycle',
				resourceId: safeResourceId(body.cycle_id),
				subTenantId: safeResourceId(tenantOrErr),
				outcome: 'denied',
				blob: { reason: 'sync_scan_too_large', validatedDomains: validated.length },
			});
			return c.json({ error: `Invalid mode: sync scans are limited to ${MAX_DEFAULT_SYNC_SCAN_DOMAINS} domains; use queue mode` }, 400);
		}

		const shouldQueue = body.mode === 'queue' || validated.length > MAX_DEFAULT_SYNC_SCAN_DOMAINS;
		const scannerQueue = c.env.BV_SCANNER_QUEUE;
		if (shouldQueue && !scannerQueue) {
			dispatchAudit(c, {
				action: 'scan.start',
				resourceType: 'cycle',
				resourceId: safeResourceId(body.cycle_id),
				subTenantId: safeResourceId(tenantOrErr),
				outcome: 'denied',
				blob: { reason: 'queue_binding_missing', requestedMode: body.mode ?? 'auto' },
			});
			return c.json({ error: 'Invalid mode: queue dispatch is required for this scan size but is not configured on this deployment' }, 400);
		}

		// Stored scans belong to portfolio domains, so an ad-hoc domain is scanned but
		// cannot be saved. The queue answers before anything runs, so look it up here.
		const enrolledForQueue = shouldQueue && body.domains?.length ? await enrolledDomains(tenantDb, validated) : null;

		// Charge one unit per validated domain, not one unit per HTTP request. With
		// QUOTA_COORDINATOR this is an atomic all-or-nothing reservation committed
		// before the first queue message or inline scan can start.
		if (validated.length > 0) {
			const rl = await maybeRateLimit(c, tenant.subTenantId, 'scans:day', tenant.tier, validated.length);
			if (rl.unavailable) {
				dispatchAudit(c, {
					action: 'scan.start',
					resourceType: 'cycle',
					resourceId: safeResourceId(body.cycle_id),
					subTenantId: safeResourceId(tenantOrErr),
					outcome: 'denied',
					blob: { reason: 'rate_limit_state_unavailable', bucket: 'scans:day', requested: validated.length },
				});
				return c.json({ error: 'Scan quota state is unavailable; no scans were dispatched' }, 503, { 'Retry-After': '30' });
			}
			if (!rl.allowed) {
				dispatchAudit(c, {
					action: 'scan.start',
					resourceType: 'cycle',
					resourceId: safeResourceId(body.cycle_id),
					subTenantId: safeResourceId(tenantOrErr),
					outcome: 'denied',
					blob: { reason: 'rate_limit_exceeded', bucket: 'scans:day', tier: tenant.tier, requested: validated.length },
				});
				return rateLimited(c, rl.resetAt);
			}
		}

		const cycleId = body.cycle_id ?? newCycleId();
		const concurrency = body.concurrency ?? DEFAULT_SCAN_CONCURRENCY;
		const startedAt = Date.now();

		// Phase 2 fast-path: enqueue one message per domain, in groups, and return 202.
		// Validation has already run above, so the producer never burns queue
		// space on bad input. The consumer (handleScanQueue) is responsible for
		// running the actual scan + persisting rows.
		if (shouldQueue) {
			// A domain named twice is sent once, as the immediate path scans it once: two runs
			// of one domain at once collide, and the loser's failure marker can beat a good scan.
			const queueTargets = [...new Set(validated)];
			let queued = 0;
			for (let i = 0; i < queueTargets.length; i += SCAN_QUEUE_SEND_BATCH_SIZE) {
				const group = queueTargets.slice(i, i + SCAN_QUEUE_SEND_BATCH_SIZE).map((domain) => ({
					body: { cycle_id: cycleId, sub_tenant_id: tenant.subTenantId, domain, force_refresh: body.force_refresh },
					contentType: 'json' as const,
				}));
				try {
					await scannerQueue!.sendBatch(group);
					queued += group.length;
				} catch {
					// A failed group is left out of `queued`; surface the shortfall in
					// the response so the caller can decide to retry.
				}
			}
			const notInPortfolio = enrolledForQueue ? queueTargets.filter((d) => !enrolledForQueue.has(d)) : [];
			dispatchAudit(c, {
				action: 'scan.start',
				resourceType: 'cycle',
				resourceId: cycleId,
				subTenantId: tenantOrErr,
				outcome: 'success',
				blob: { total: queueTargets.length, queued, not_in_portfolio: notInPortfolio.length },
			});
			return c.json(
				{
					cycle_id: cycleId,
					total: queueTargets.length,
					queued,
					/** Queued and scanned, but never saved, so they will not be in the cycle report. */
					not_in_portfolio: notInPortfolio,
					started_at: startedAt,
				},
				202,
			);
		}

		const cacheTtlSeconds = parseCacheTtl(c.env.CACHE_TTL_SECONDS);
		const runtimeBase = {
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
			...certificateIndexOptions(c.env),
			// The saved snapshot and this response hold no web posture section, so it does not run.
			webPostureEnabled: false,
			forceRefresh: body.force_refresh,
		};

		// `completed` means "in this cycle's report": it is counted from the saved scan,
		// never from the scan alone. The report holds one scan per domain and cycle, so a
		// domain named twice is scanned once.
		const scanTargets = [...new Set(validated)];
		let completed = 0;
		let errored = 0;
		const notInPortfolio: string[] = [];

		for (let i = 0; i < scanTargets.length; i += concurrency) {
			const chunk = scanTargets.slice(i, i + concurrency);
			const settled = await Promise.allSettled(
				chunk.map(async (domain) => {
					// Same rule as the queue consumer: a scan this cycle already holds is kept,
					// and a half-written one is removed and scanned again.
					if ((await repairPartialScanIfNeeded(tenantDb, cycleId, domain)) === 'complete') {
						return { domain, result: { isError: false }, captured: null, measuredAt: null, alreadySaved: true };
					}

					// Phase 6: Fingerprint pre-flight
					if (!body.force_refresh) {
						try {
							// Look up the last scan and fingerprint for this domain
							const lastScan = await tenantDb
								.prepare('SELECT result_json, scan_at FROM scans WHERE domain = ? ORDER BY scan_at DESC LIMIT 1')
								.bind(domain)
								.first<{ result_json: string; scan_at: number }>();

							if (lastScan && lastScan.result_json) {
								const domainRow = await tenantDb
									.prepare('SELECT fingerprint FROM domains WHERE domain = ?')
									.bind(domain)
									.first<{ fingerprint: string | null }>();

								const now = Date.now();
								const oneDayMs = 24 * 3600 * 1000;
								const isRecent = now - lastScan.scan_at < oneDayMs;

								if (isRecent) {
									const fp = await computeFingerprint(domain);
									if (fp.kind === 'ok' && !fingerprintsDiffer(fp.fingerprint, domainRow?.fingerprint ?? null)) {
										const captured = parseTenantScanSnapshot(lastScan.result_json);
										// Reuse the last scan for this cycle, under the time it was measured: a new
										// time would keep a daily caller on the same scan forever.
										if (captured) {
											return { domain, result: { isError: false }, captured, measuredAt: lastScan.scan_at, alreadySaved: false };
										}
									}
								}
							}
						} catch {
							// Fingerprint pre-flight is best-effort. Fall through to full scan on error.
						}
					}

					let captured: TenantScanSnapshot | null = null;
					let refusedLookups = 0;
					const result = await handleToolsCall({ name: 'scan_domain', arguments: { domain } }, c.env.SCAN_CACHE, {
						...runtimeBase,
						// scan_domain is an orchestrator and never invokes `resultCapture`
						// (a single-CheckResult hook). Using that hook here left `captured`
						// null on every scan, so every persisted row carried null
						// score/grade/result_json and no findings rows.
						scanResultCapture: (r) => {
							captured = toTenantScanSnapshot(r);
							refusedLookups = r.refusedLookups ?? 0;
						},
					});
					// DNS lookups the resolver refused can move the grade. The scan counts as failed and is
					// not saved; the caller can scan the domain again under the same cycle id.
					const failed = result.isError || refusedLookups > 0;
					return {
						domain,
						result: { isError: failed },
						captured: captured as TenantScanSnapshot | null,
						measuredAt: null,
						alreadySaved: false,
					};
				}),
			);

			for (const s of settled) {
				if (s.status === 'rejected') {
					errored += 1;
					continue;
				}
				const { domain, result, captured, measuredAt, alreadySaved } = s.value as {
					domain: string;
					result: { isError: boolean };
					captured: TenantScanSnapshot | null;
					measuredAt: number | null;
					alreadySaved: boolean;
				};
				if (result.isError) {
					errored += 1;
					continue;
				}
				if (alreadySaved) {
					completed += 1;
					continue;
				}

				// One failed save does not stop the cycle, but it is never a completed scan.
				try {
					await persistScan(tenantDb, { cycle_id: cycleId, sub_tenant_id: tenant.subTenantId, domain }, captured, () => measuredAt ?? Date.now());
					completed += 1;
				} catch (err) {
					// Another call with the same cycle id saved this domain first, so it is in the report.
					if (await cycleHoldsScan(tenantDb, cycleId, domain).catch(() => false)) {
						completed += 1;
						continue;
					}
					if (await isOutsidePortfolio(tenantDb, domain)) {
						notInPortfolio.push(domain);
						continue;
					}
					errored += 1;
					logError(err instanceof Error ? err : String(err), {
						severity: 'error',
						category: 'tenant.scan',
						details: { message: 'tenant_scan_persist_failed', cycleId, domainHash: hashDomain(domain) },
					});
				}
			}
		}

		dispatchAudit(c, {
			action: 'scan.start',
			resourceType: 'cycle',
			resourceId: cycleId,
			subTenantId: tenantOrErr,
			outcome: 'success',
			blob: { total: scanTargets.length, completed, errored, not_in_portfolio: notInPortfolio.length },
		});

		return c.json({
			cycle_id: cycleId,
			total: scanTargets.length,
			completed,
			errored,
			/** Scanned, but not saved and so not in the cycle report. */
			not_in_portfolio: notInPortfolio,
			started_at: startedAt,
			finished_at: Date.now(),
		});
	} catch (err) {
		const message = err instanceof Error ? err.message.slice(0, 256) : 'unknown';
		dispatchAudit(c, {
			action: 'scan.start',
			resourceType: 'cycle',
			resourceId: '<unknown>',
			subTenantId: safeResourceId(c.req.header('x-tenant')),
			outcome: 'error',
			blob: { reason: 'unhandled_exception', message },
		});
		return c.json({ error: 'Internal error' }, 500);
	}
});

// ─── POST /internal/tenants/discover ──────────────────────────────────────────

tenantRoutes.post('/discover', async (c) => {
	try {
		const bodyRead = await readBoundedText(c.req.raw, MAX_INTERNAL_BATCH_BODY_BYTES);
		if (!bodyRead.ok) {
			dispatchAudit(c, {
				action: 'discovery.start',
				resourceType: 'sub_tenant',
				resourceId: '<unknown>',
				outcome: 'denied',
				blob: { reason: 'body_too_large', byteLength: bodyRead.byteLength, maxBytes: MAX_INTERNAL_BATCH_BODY_BYTES },
			});
			return c.json({ error: `Request body exceeds maximum of ${MAX_INTERNAL_BATCH_BODY_BYTES} bytes` }, 413);
		}
		const raw = bodyRead.text;

		const tenantOrErr = extractTenantHeader(c);
		if (typeof tenantOrErr !== 'string') {
			const headerRaw = c.req.header('x-tenant');
			dispatchAudit(c, {
				action: 'discovery.start',
				resourceType: 'sub_tenant',
				resourceId: safeResourceId(headerRaw),
				outcome: 'denied',
				blob: { reason: 'invalid_tenant_header', error: tenantOrErr.error },
			});
			return c.json({ error: tenantOrErr.error }, 400);
		}

		let body: {
			seed_domains?: string[];
			signals?: Array<'san' | 'ns' | 'dmarc_rua' | 'dkim_key_reuse'>;
			min_confidence?: number;
			auto_import?: boolean;
		};
		try {
			body = DiscoveryRequestSchema.parse(JSON.parse(raw)) as typeof body;
		} catch (err) {
			const errMsg = err instanceof ZodError ? zodToError(err) : 'Invalid request body';
			dispatchAudit(c, {
				action: 'discovery.start',
				resourceType: 'sub_tenant',
				resourceId: safeResourceId(tenantOrErr),
				outcome: 'denied',
				blob: { reason: 'invalid_body', error: errMsg },
			});
			return c.json({ error: errMsg }, 400);
		}

		let tenant;
		try {
			tenant = await resolveTenant(c.env, tenantOrErr);
		} catch (err) {
			const msg = err instanceof Error ? err.message : 'Tenant not found';
			const status = msg.startsWith('Tenant not found') ? 404 : 400;
			const errMsg = status === 404 ? msg : msg.startsWith('Invalid') ? msg : 'Invalid tenant identifier';
			dispatchAudit(c, {
				action: 'discovery.start',
				resourceType: 'sub_tenant',
				resourceId: safeResourceId(tenantOrErr),
				outcome: 'denied',
				blob: { reason: status === 404 ? 'tenant_not_found' : 'tenant_lookup_failed', error: errMsg },
			});
			return c.json({ error: errMsg }, status);
		}

		// FINDING #5 (BOLA): opt-in per-credential tenant-scope assertion (FINDING #8 helper).
		const discoverScopeDeny = await denyIfOutOfScope(c, tenant.subTenantId, {
			action: 'discovery.start',
			resourceType: 'sub_tenant',
			resourceId: safeResourceId(tenantOrErr),
		});
		if (discoverScopeDeny) return discoverScopeDeny;

		// Phase 4: backend-agnostic handle from the resolver (see /portfolio note).
		const tenantDb = tenant.db;

		// Per-tenant rate limit. Discovery uses `reports:min` as it's a metadata-heavy
		// but typically less frequent operation than /scan.
		const rl = await maybeRateLimit(c, tenant.subTenantId, 'reports:min', tenant.tier);
		if (!rl.allowed) {
			dispatchAudit(c, {
				action: 'discovery.start',
				resourceType: 'sub_tenant',
				resourceId: safeResourceId(tenantOrErr),
				outcome: 'denied',
				blob: { reason: 'rate_limit_exceeded', bucket: 'reports:min', tier: tenant.tier },
			});
			return rateLimited(c, rl.resetAt);
		}

		// FINDING #8: caller-supplied seed_domains must clear the same SSRF /
		// blocklist gate as /portfolio and /scan before they drive discovery or an
		// auto_import upsert. Reject the whole request on the first invalid seed so
		// the behaviour matches /portfolio's fail-fast contract.
		let seeds: string[] = [];
		if (body.seed_domains && body.seed_domains.length > 0) {
			const sanitizedSeeds: string[] = [];
			for (const d of body.seed_domains) {
				const v = validateDomain(d);
				if (!v.valid) {
					dispatchAudit(c, {
						action: 'discovery.start',
						resourceType: 'sub_tenant',
						resourceId: safeResourceId(tenantOrErr),
						outcome: 'denied',
						blob: { reason: 'invalid_seed_domain', error: v.error ?? 'rejected' },
					});
					return c.json({ error: `Invalid domain: ${v.error ?? 'rejected'}` }, 400);
				}
				const s = sanitizeDomain(d);
				if (!s) {
					dispatchAudit(c, {
						action: 'discovery.start',
						resourceType: 'sub_tenant',
						resourceId: safeResourceId(tenantOrErr),
						outcome: 'denied',
						blob: { reason: 'invalid_seed_domain_after_sanitize' },
					});
					return c.json({ error: `Invalid domain: ${d}` }, 400);
				}
				sanitizedSeeds.push(s);
			}
			seeds = sanitizedSeeds;
		} else {
			// FINDING #4: DB-read seeds (watch=1) are NOT inherently trusted — a row
			// could pre-date a blocklist change or have been written before the
			// validation gate existed. Run each through the same validateDomain /
			// sanitizeDomain SSRF / blocklist gate as the seed_domains and candidate
			// paths, dropping (skipping) invalid rows rather than failing the request
			// (mirrors /scan's DB-read target handling). All seeds invalid → empty set
			// → the existing "No seed domains..." 400 below handles it.
			const rows = await tenantDb.prepare(DISCOVERY_SEEDS_SQL).all<{ domain: string }>();
			const dbSeeds: string[] = [];
			for (const r of rows.results ?? []) {
				const v = validateDomain(r.domain);
				if (!v.valid) continue;
				const s = sanitizeDomain(r.domain);
				if (s) dbSeeds.push(s);
			}
			seeds = dbSeeds;
		}

		if (seeds.length === 0) {
			return c.json({ error: 'No seed domains provided or enrolled in portfolio' }, 400);
		}

		const signals = body.signals;
		const minConfidence = body.min_confidence ?? 0.5;
		const results: CheckResult[] = [];
		let seedsFailed = 0;
		let seedsIncomplete = 0;

		// For now, run discovery for each seed.
		// Future: optimize brand-discovery orchestrator to take a seed set.
		for (const domain of seeds) {
			try {
				const result = await discoverBrandDomains(domain, {
					...ctSourceOptions(c.env),
					signals,
					min_confidence: minConfidence,
				});
				results.push(result);
				const completeness = discoveryCompleteness(result);
				if (completeness === 'failed') seedsFailed += 1;
				else if (completeness === 'incomplete') seedsIncomplete += 1;
			} catch {
				// One failed seed does not stop the others, but the answer says so.
				seedsFailed += 1;
			}
		}

		// Aggregate candidates across all seeds.
		const candidatesMap = new Map<string, { domain: string; confidence: number; signals: string[] }>();
		// Only a domain some seed brand itself publishes is ever added to a portfolio.
		const brandPublished = new Set<string>();
		for (const res of results) {
			for (const f of res.findings) {
				const cand = f.metadata?.candidate as string | undefined;
				if (!cand) continue;
				const existing = candidatesMap.get(cand);
				const conf = (f.metadata?.combinedConfidence as number) ?? 0;
				const sigs = (f.metadata?.signals as string[]) ?? [];
				if (brandPublishedEvidence(sigs, f.metadata?.evidenceObservations as BrandEvidenceObservation[] | undefined).length > 0) {
					brandPublished.add(cand);
				}
				candidatesMap.set(cand, {
					domain: cand,
					confidence: Math.max(conf, existing?.confidence ?? 0),
					signals: [...new Set([...(existing?.signals ?? []), ...sigs])],
				});
			}
		}

		const candidates = Array.from(candidatesMap.values()).sort((a, b) => b.confidence - a.confidence);

		let imported = 0;
		if (body.auto_import) {
			const now = Date.now();
			for (const cand of candidates) {
				if (cand.confidence >= 0.85 && brandPublished.has(cand.domain)) {
					// FINDING #8: discovery candidates are derived from external DNS / CT
					// data and are NOT trusted — run the same SSRF / blocklist gate as
					// /portfolio before persisting. An invalid candidate (IP literal,
					// reserved TLD, blocklisted host) is skipped, never upserted.
					const v = validateDomain(cand.domain);
					if (!v.valid) continue;
					const safeCandidate = sanitizeDomain(cand.domain);
					if (!safeCandidate) continue;
					try {
						const existing = await tenantDb.prepare(PORTFOLIO_PROBE_SQL).bind(safeCandidate).first<{ domain: string }>();
						if (!existing) {
							// Insert with a 'discovery' source tag so the UI can highlight them.
							await tenantDb.prepare(PORTFOLIO_UPSERT_SQL).bind(safeCandidate, 'discovery', now).run();
							imported += 1;
						}
					} catch {
						// Skip on DB error.
					}
				}
			}
		}

		dispatchAudit(c, {
			action: 'discovery.start',
			resourceType: 'sub_tenant',
			resourceId: tenantOrErr,
			// Nothing was looked up at all, so this is not a successful discovery.
			outcome: seedsFailed === seeds.length ? 'error' : 'success',
			blob: { seeds: seeds.length, seeds_failed: seedsFailed, seeds_incomplete: seedsIncomplete, candidates: candidates.length, imported },
		});

		return c.json({
			seeds: seeds.length,
			/** Seeds for which no lookup answered: an empty `candidates` says nothing about them. */
			seeds_failed: seedsFailed,
			/** Seeds for which at least one lookup failed or was cut short. */
			seeds_incomplete: seedsIncomplete,
			candidates,
			imported,
		});
	} catch (err) {
		const message = err instanceof Error ? err.message.slice(0, 256) : 'unknown';
		dispatchAudit(c, {
			action: 'discovery.start',
			resourceType: 'sub_tenant',
			resourceId: safeResourceId(c.req.header('x-tenant')),
			outcome: 'error',
			blob: { reason: 'unhandled_exception', message },
		});
		return c.json({ error: 'Internal error' }, 500);
	}
});

// ─── GET /internal/tenants/report/:cycle_id ────────────────────────────────────

tenantRoutes.get('/report/:cycle_id', async (c) => {
	try {
		const tenantOrErr = extractTenantHeader(c);
		if (typeof tenantOrErr !== 'string') {
			const headerRaw = c.req.header('x-tenant');
			dispatchAudit(c, {
				action: 'report.read',
				resourceType: 'cycle',
				resourceId: safeResourceId(c.req.param('cycle_id')),
				subTenantId: safeResourceId(headerRaw),
				outcome: 'denied',
				blob: { reason: 'invalid_tenant_header', error: tenantOrErr.error },
			});
			return c.json({ error: tenantOrErr.error }, 400);
		}

		let params: { cycle_id: string };
		try {
			params = ReportParamsSchema.parse({ cycle_id: c.req.param('cycle_id') });
		} catch (err) {
			const errMsg = err instanceof ZodError ? zodToError(err) : 'Invalid cycle_id';
			dispatchAudit(c, {
				action: 'report.read',
				resourceType: 'cycle',
				resourceId: safeResourceId(c.req.param('cycle_id')),
				subTenantId: safeResourceId(tenantOrErr),
				outcome: 'denied',
				blob: { reason: 'invalid_cycle_id', error: errMsg },
			});
			return c.json({ error: errMsg }, 400);
		}

		let tenant;
		try {
			tenant = await resolveTenant(c.env, tenantOrErr);
		} catch (err) {
			const msg = err instanceof Error ? err.message : 'Tenant not found';
			const status = msg.startsWith('Tenant not found') ? 404 : 400;
			const errMsg = status === 404 ? msg : msg.startsWith('Invalid') ? msg : 'Invalid tenant identifier';
			dispatchAudit(c, {
				action: 'report.read',
				resourceType: 'cycle',
				resourceId: params.cycle_id,
				subTenantId: safeResourceId(tenantOrErr),
				outcome: 'denied',
				blob: { reason: status === 404 ? 'tenant_not_found' : 'tenant_lookup_failed', error: errMsg },
			});
			return c.json({ error: errMsg }, status);
		}

		// FINDING #5 (BOLA): opt-in per-credential tenant-scope assertion (FINDING #8 helper).
		const reportScopeDeny = await denyIfOutOfScope(c, tenant.subTenantId, {
			action: 'report.read',
			resourceType: 'cycle',
			resourceId: params.cycle_id,
			subTenantId: safeResourceId(tenantOrErr),
		});
		if (reportScopeDeny) return reportScopeDeny;

		// Phase 4: backend-agnostic handle from the resolver (see /portfolio note).
		const tenantDb = tenant.db;

		// Per-tenant rate limit. `reports:min` is dashboard-style read traffic.
		const rl = await maybeRateLimit(c, tenant.subTenantId, 'reports:min', tenant.tier);
		if (!rl.allowed) {
			dispatchAudit(c, {
				action: 'report.read',
				resourceType: 'cycle',
				resourceId: params.cycle_id,
				subTenantId: safeResourceId(tenantOrErr),
				outcome: 'denied',
				blob: { reason: 'rate_limit_exceeded', bucket: 'reports:min', tier: tenant.tier },
			});
			return rateLimited(c, rl.resetAt);
		}

		const scans = await tenantDb.prepare(REPORT_SCANS_SQL).bind(params.cycle_id).all<{ score: number | null; grade: string | null }>();
		const findings = await tenantDb
			.prepare(REPORT_FINDINGS_SQL)
			.bind(params.cycle_id)
			.all<{ category: string; severity: string; count: number }>();

		const scanRows = scans.results ?? [];
		if (scanRows.length === 0) {
			const known = await c.env
				.TENANT_REGISTRY_DB!.prepare(KNOWN_CYCLE_SQL)
				.bind(params.cycle_id, tenant.subTenantId, tenant.subTenantId, Date.now() - KNOWN_CYCLE_WINDOW_MS, params.cycle_id)
				.first();
			if (!known) {
				dispatchAudit(c, {
					action: 'report.read',
					resourceType: 'cycle',
					resourceId: params.cycle_id,
					subTenantId: safeResourceId(tenantOrErr),
					outcome: 'denied',
					blob: { reason: 'cycle_not_found' },
				});
				return c.json({ error: 'Cycle not found' }, 404);
			}
		}
		const findingRows = findings.results ?? [];

		// Mean over MEASURED rows only. A null score means the domain was never
		// successfully scanned (a DLQ row, or a scan that errored), which is not the
		// same fact as "scored zero" — coercing it with `?? 0` silently reported an
		// unmeasured domain as a catastrophic one and pulled the cycle mean down.
		// `measured_domains` is returned alongside `domains` so a consumer can see
		// the denominator rather than having to infer it.
		const measuredRows = scanRows.filter((r): r is { score: number; grade: string | null } => typeof r.score === 'number');
		const scoreSum = measuredRows.reduce((acc, r) => acc + r.score, 0);
		// Null (not 0) when nothing was measured: a cycle where every domain failed
		// has no mean, and reporting 0 would be a fabricated score.
		const meanScore = measuredRows.length > 0 ? scoreSum / measuredRows.length : null;
		const gradeDist: Record<string, number> = {};
		for (const r of scanRows) {
			const g = r.grade ?? 'unknown';
			gradeDist[g] = (gradeDist[g] ?? 0) + 1;
		}
		const severityCounts: Record<string, number> = {};
		for (const f of findingRows) {
			severityCounts[f.severity] = (severityCounts[f.severity] ?? 0) + Number(f.count ?? 0);
		}

		dispatchAudit(c, {
			action: 'report.read',
			resourceType: 'cycle',
			resourceId: params.cycle_id,
			subTenantId: tenantOrErr,
			outcome: 'success',
			blob: { domains: scanRows.length, measured: measuredRows.length },
		});

		return c.json({
			cycle_id: params.cycle_id,
			summary: {
				domains: scanRows.length,
				/** Rows carrying a real score — the `mean_score` denominator. `domains - measured_domains` were never scanned. */
				measured_domains: measuredRows.length,
				/** Mean over measured rows only; null when nothing in the cycle was measured. */
				mean_score: meanScore,
				grade_dist: gradeDist,
				severity_counts: severityCounts,
			},
			findings_by_category: findingRows,
		});
	} catch (err) {
		const message = err instanceof Error ? err.message.slice(0, 256) : 'unknown';
		dispatchAudit(c, {
			action: 'report.read',
			resourceType: 'cycle',
			resourceId: safeResourceId(c.req.param('cycle_id')),
			subTenantId: safeResourceId(c.req.header('x-tenant')),
			outcome: 'error',
			blob: { reason: 'unhandled_exception', message },
		});
		return c.json({ error: 'Internal error' }, 500);
	}
});
