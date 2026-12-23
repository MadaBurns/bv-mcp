// SPDX-License-Identifier: BUSL-1.1

/**
 * Tier-based API key authentication.
 *
 * Resolves a bearer token to its tier via:
 * 0. Temporary roaming owner capability, OAuth JWT verification, then static credentials
 * 1. KV cache (sub-ms, 5-min TTL)
 * 2. Trial key lookup (KV `trial:` prefix, 60s cache TTL)
 * 3. bv-web service binding (cache miss fallback)
 */

import { clientRateKey } from './client-ip';
import type { McpApiKeyTier } from './config';
import { OAUTH_JWT_CLOCK_SKEW_SECONDS, OAUTH_JWT_TTL_SECONDS, parseOwnerAllowIps, TRIAL_KEY_CACHE_TTL } from './config';
import { TierCacheEntrySchema, ValidateKeyResponseSchema } from '../schemas/auth';
import { peekTrialKey, resolveTrialKey } from './trial-keys';
import { parseEnvelopeKey } from './kv-envelope';
import { ExpiredJwtError, verifyJwt, type JwtClaims } from '../oauth/jwt';
import { EMA_SUBJECT_PREFIX, emaSubjectTenantId, isEmaTokenLive } from '../oauth/ema-tenants';
import { resolveIssuerStrict } from '../oauth/discovery';
import { getMinimumEntitlementGeneration, isRevoked, getTokenVersion, StrongStateUnavailableError } from '../oauth/storage';
import { z } from 'zod';
import type { QuotaCoordinator } from './quota-coordinator';
import { checkControlPlaneRateLimit } from './rate-limiter';
import { disposeUnreadResponseBody, readJsonResponseCapped } from './response-body';
import { deriveCanonicalOAuthPrincipal } from './auth-principal';
import { logEvent } from './log';
import type { OAuthPrincipalKind } from './auth-principal';
import { isStrongDistinctSecurityCapability } from './security-capabilities';

/**
 * JWT-issuable tiers. The `/oauth/token` minting paths can only produce these
 * three values (owner via legacy consent, developer/enterprise via paid Stripe
 * entitlement). Verification is locked to this narrower set as defense-in-depth
 * against a future minting regression that quietly stores e.g. tier=partner.
 */
const JwtIssuableTierSchema = z.enum(['owner', 'developer', 'enterprise']);

export interface TierAuthResult {
	authenticated: boolean;
	ownerIpGate?: 'allowed' | 'denied' | 'not_required' | 'not_applicable';
	tier?: McpApiKeyTier;
	/** Stable 256-bit security principal used for quota, ownership, and downstream authorization. */
	keyHash?: string;
	/**
	 * Who the plan's quotas are counted against, when that is not `keyHash`. Set for Enterprise Managed Auth
	 * only: its subjects are one per employee and the customer's own identity provider names them, so counting
	 * per subject would let one organisation multiply its plan. Limits only, never ownership.
	 */
	quotaPrincipal?: string;
	/** Previous 16-hex owner id for bounded, authenticated durable-row reconciliation. */
	legacyOwnerId?: string;
	/** Current raw-token alias plus one same-principal historical JWT proof. */
	legacyOwnerIds?: readonly string[];
	/** Full raw credential digest for API-key-backed downstream identity lookup; never set for OAuth JWTs. */
	credentialHash?: string;
	/** Verified OAuth tenant subject; absent for opaque/static credentials. */
	oauthTenantId?: string;
	/** Domain-separated OAuth namespace; proves keyHash came from a verified OAuth subject. */
	oauthPrincipalKind?: OAuthPrincipalKind;
	/**
	 * A verified bearer JWT could not be checked against the strongly consistent
	 * revocation/version state (KV/DO outage). Always paired with `authenticated: false`;
	 * callers must fail closed with a retryable 503, never a 401 and never a downgrade.
	 */
	storageUnavailable?: boolean;
	/** An uncached remote entitlement lookup was denied by the pre-auth abuse gate. */
	rateLimited?: boolean;
	retryAfterMs?: number;
	/**
	 * Per-contract enumeration entitlement (D2 contract-flag gate). Set only from a
	 * JWT `contractFlag` claim; absent/false everywhere until bv-web-prod emits it.
	 * Consumed by `contractFlagBlocks()` — inert until `ENFORCE_CONTRACT_FLAG_GATE`.
	 */
	contractFlag?: boolean;
}

const TIER_KV_CACHE_TTL = 300; // 5 minutes

/** Remote entitlement validation is tiny JSON; anything larger is invalid. */
export const BV_WEB_VALIDATE_KEY_MAX_BODY_BYTES = 16 * 1024;
/** Keep an unavailable entitlement service from pinning public Worker requests. */
export const BV_WEB_VALIDATE_KEY_TIMEOUT_MS = 5_000;
/** Uses the existing 60/minute, 600/hour control-plane thresholds on a distinct key. */
export const AUTH_RESOLUTION_MINUTE_LIMIT = 60;
const AUTH_RESOLUTION_RATE_KEY_PREFIX = 'auth-resolution:';
/** Quota coordinator rejects an `ip` field over 50 chars; prefix (16) + 32 hex digest chars = 48. */
const AUTH_RESOLUTION_RATE_KEY_DIGEST_BYTES = 16;

/**
 * Fixed-length auth-resolution limiter key. A raw IPv6 client address (up to 39 chars,
 * 45 with an embedded IPv4) plus the prefix exceeds the coordinator's `ip` cap, which
 * throws and trips the shared breaker, so the principal is digested instead.
 */
async function authResolutionRateKey(clientIp: string | undefined): Promise<string> {
	const digest = (await hashTokenRaw(clientRateKey(clientIp ?? 'unknown'))).subarray(0, AUTH_RESOLUTION_RATE_KEY_DIGEST_BYTES);
	const hex = Array.from(digest)
		.map((b) => b.toString(16).padStart(2, '0'))
		.join('');
	return `${AUTH_RESOLUTION_RATE_KEY_PREFIX}${hex}`;
}

/** @internal Exported for focused timeout regression tests. */
export async function fetchBvWebValidateKey(
	fetcher: Fetcher,
	internalKey: string,
	keyHash: string,
	timeoutMs = BV_WEB_VALIDATE_KEY_TIMEOUT_MS,
): Promise<{ kind: 'ok'; data: unknown } | { kind: 'http'; status: number }> {
	const controller = new AbortController();
	const timeoutId = setTimeout(() => controller.abort(new DOMException('BV_WEB validate-key timed out', 'TimeoutError')), timeoutMs);
	try {
		const response = await fetcher.fetch(
			new Request('https://internal/api/internal/mcp/validate-key', {
				method: 'POST',
				headers: {
					'Content-Type': 'application/json',
					Authorization: `Bearer ${internalKey}`,
				},
				body: JSON.stringify({ keyHash }),
				signal: controller.signal,
			}),
		);
		if (!response.ok) {
			const status = response.status;
			await disposeUnreadResponseBody(response);
			return { kind: 'http', status };
		}
		const data = await readJsonResponseCapped<unknown>(response, BV_WEB_VALIDATE_KEY_MAX_BODY_BYTES);
		// The bounded reader intentionally converts stream failures to null. Preserve
		// timeout semantics here so a headers-then-stalled body is still denied rather
		// than being mistaken for a valid entitlement response.
		if (controller.signal.aborted) {
			throw controller.signal.reason ?? new DOMException('BV_WEB validate-key timed out', 'TimeoutError');
		}
		return { kind: 'ok', data };
	} finally {
		clearTimeout(timeoutId);
	}
}

/**
 * Non-2xx statuses that describe the backend or the internal channel rather than the customer key: our internal
 * bearer was rejected (401/403), the route is absent (404), or the backend timed out / throttled us (408/429).
 * The only definitive "no entitlement" answer is a 2xx body carrying `tier: null`.
 */
const BV_WEB_BACKEND_FAILURE_STATUSES: ReadonlySet<number> = new Set([401, 403, 404, 408, 429]);

type BvWebVerdict =
	| { kind: 'tier'; tier: McpApiKeyTier }
	/** Definitive "no entitlement" answer (2xx, null tier). */
	| { kind: 'revoked' }
	/** Any other non-2xx status: the credential is not accepted, and nothing is cached. */
	| { kind: 'denied' }
	/** No usable answer (backend failure status, 5xx, malformed body): validity is unknowable. `reason` is a fixed log-safe token. */
	| { kind: 'unavailable'; reason: string };

/** Classify a non-2xx validate-key status: the backend's own failure is unavailable, anything else is a plain denial. */
function classifyBvWebStatus(status: number): BvWebVerdict {
	if (status >= 500) return { kind: 'unavailable', reason: 'status_5xx' };
	if (BV_WEB_BACKEND_FAILURE_STATUSES.has(status)) return { kind: 'unavailable', reason: `status_${status}` };
	return { kind: 'denied' };
}

/** Classify a validate-key response. Only a well-formed answer is ever definitive. */
function classifyBvWebValidation(response: Awaited<ReturnType<typeof fetchBvWebValidateKey>>): BvWebVerdict {
	if (response.kind === 'http') return classifyBvWebStatus(response.status);
	const parsed = ValidateKeyResponseSchema.safeParse(response.data);
	if (!parsed.success) return { kind: 'unavailable', reason: 'malformed_body' };
	return parsed.data.tier === null ? { kind: 'revoked' } : { kind: 'tier', tier: parsed.data.tier };
}

/** Make an otherwise invisible entitlement outage observable. The reason is a fixed token: no key, hash, URL or body. */
function reportBvWebUnavailable(reason: string): TierAuthResult {
	logEvent({
		timestamp: new Date().toISOString(),
		severity: 'warn',
		category: 'auth',
		result: 'validate_key_unavailable',
		details: { reason },
	});
	return { authenticated: false, storageUnavailable: true };
}

/** Fixed log-safe token for a thrown validate-key call. */
function bvWebFailureReason(error: unknown): string {
	return error instanceof Error && error.name === 'TimeoutError' ? 'timeout' : 'fetch_error';
}

/**
 * Short-lived accelerator for a definitive answer only. A non-2xx denial is not cached, and an `unavailable`
 * verdict never reaches here (a transient outage must not become a lockout).
 */
async function cacheBvWebVerdict(
	kv: KVNamespace | undefined,
	keyHash: string,
	verdict: Exclude<BvWebVerdict, { kind: 'unavailable' }>,
): Promise<void> {
	if (!kv || verdict.kind === 'denied') return;
	const entry = verdict.kind === 'tier' ? { tier: verdict.tier, revokedAt: null } : { tier: 'free', revokedAt: Date.now() };
	await kv.put(`tier:${keyHash}`, JSON.stringify(entry), { expirationTtl: TIER_KV_CACHE_TTL });
}

/**
 * Entitlement lookup via the BV_WEB service binding. Fail-closed authorization boundary: never grants a
 * tier without a definitive positive answer and never serves a stale one. An unreachable or unintelligible
 * backend (throw, timeout, 5xx, 401/403/404/408/429, malformed body) is reported with the same `storageUnavailable` marker as
 * the JWT/trial outage paths so the caller answers a retryable 503 instead of a 401.
 */
async function resolveViaBvWeb(
	bvWeb: Fetcher,
	internalKey: string,
	kv: KVNamespace | undefined,
	keyHash: string,
	ownerAllowIps: string | undefined,
	clientIp: string | undefined,
): Promise<TierAuthResult> {
	let verdict: BvWebVerdict;
	try {
		verdict = classifyBvWebValidation(await fetchBvWebValidateKey(bvWeb, internalKey, keyHash));
	} catch (error) {
		return reportBvWebUnavailable(bvWebFailureReason(error));
	}
	if (verdict.kind === 'unavailable') return reportBvWebUnavailable(verdict.reason);
	try {
		await cacheBvWebVerdict(kv, keyHash, verdict);
	} catch {
		return { authenticated: false };
	}
	if (verdict.kind !== 'tier') return { authenticated: false };
	const resolvedTier = applyOwnerIpGate(verdict.tier, ownerAllowIps, clientIp);
	return { authenticated: true, tier: resolvedTier, keyHash, legacyOwnerId: keyHash.slice(0, 16), credentialHash: keyHash };
}

/**
 * The stored-credential steps of `resolveTier` (cache, trial, bv-web) for the access-context diagnostic:
 * no trial use is reserved and nothing is cached or deleted. A call to the key service counts against the same
 * limit as on the ordinary path, so the diagnostic is no extra allowance for guessing keys. A plain `authenticated: false` means the key is not accepted; `storageUnavailable` means a
 * store or the key service could not answer, so validity is unknown.
 */
async function resolveStoredCredentialReadOnly(
	env: {
		OWNER_ALLOW_IPS?: string;
		RATE_LIMIT?: KVNamespace;
		BV_WEB?: Fetcher;
		BV_WEB_INTERNAL_KEY?: string;
		QUOTA_COORDINATOR?: DurableObjectNamespace<QuotaCoordinator>;
		KV_ENVELOPE_KEY?: string;
	},
	keyHash: string,
	clientIp: string | undefined,
	ratePrincipal: string | undefined,
): Promise<TierAuthResult> {
	const accepted = (tier: McpApiKeyTier): TierAuthResult => ({
		authenticated: true,
		tier: applyOwnerIpGate(tier, env.OWNER_ALLOW_IPS, clientIp),
		keyHash,
		legacyOwnerId: keyHash.slice(0, 16),
		credentialHash: keyHash,
		ownerIpGate: ownerIpGateDisposition(tier, env.OWNER_ALLOW_IPS, clientIp),
	});
	const rejected: TierAuthResult = { authenticated: false };
	const unavailable: TierAuthResult = { authenticated: false, storageUnavailable: true };
	let storeFailed = false;

	if (env.RATE_LIMIT) {
		let cached: string | null = null;
		try {
			cached = await env.RATE_LIMIT.get(`tier:${keyHash}`);
		} catch {
			storeFailed = true;
		}
		if (cached) {
			let entry;
			try {
				entry = TierCacheEntrySchema.safeParse(JSON.parse(cached));
			} catch {
				// An unparseable entry is ignored, as on the ordinary path.
			}
			if (entry?.success) {
				const { tier, revokedAt, trialExpiresAt } = entry.data;
				if (revokedAt || (trialExpiresAt !== undefined && trialExpiresAt < Date.now())) return rejected;
				if (trialExpiresAt === undefined) return accepted(tier);
			}
		}
		try {
			const trial = await peekTrialKey(
				env.RATE_LIMIT,
				keyHash,
				parseEnvelopeKey(env.KV_ENVELOPE_KEY) ?? undefined,
				env.QUOTA_COORDINATOR,
			);
			if (trial?.authenticated) return accepted(trial.tier);
			if (trial) return trial.reason === 'unavailable' ? unavailable : rejected;
		} catch {
			storeFailed = true;
		}
	}

	if (env.BV_WEB && env.BV_WEB_INTERNAL_KEY) {
		const rate = await checkControlPlaneRateLimit(
			await authResolutionRateKey(ratePrincipal ?? clientIp),
			env.RATE_LIMIT,
			env.QUOTA_COORDINATOR,
		);
		if (!rate.allowed) return { authenticated: false, rateLimited: true, retryAfterMs: rate.retryAfterMs };
		let verdict: BvWebVerdict;
		try {
			verdict = classifyBvWebValidation(await fetchBvWebValidateKey(env.BV_WEB, env.BV_WEB_INTERNAL_KEY, keyHash));
		} catch (error) {
			return reportBvWebUnavailable(bvWebFailureReason(error));
		}
		if (verdict.kind === 'unavailable') return reportBvWebUnavailable(verdict.reason);
		if (verdict.kind === 'tier') return accepted(verdict.tier);
	}
	// A key the unreadable store might have held is unknown, not rejected.
	return storeFailed ? unavailable : rejected;
}

/** SHA-256 digest as raw bytes (for constant-time comparison and hex derivation). */
async function hashTokenRaw(token: string): Promise<Uint8Array> {
	return new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(token)));
}

/**
 * Constant-time comparison of a presented token's raw SHA-256 digest against a
 * candidate static key. Returns false for an absent candidate. Comparison is
 * constant-time XOR over the digests (never short-circuits on first mismatch)
 * so it cannot leak the secret via timing.
 */
async function matchesStaticKey(tokenRaw: Uint8Array, candidate: string | undefined): Promise<boolean> {
	if (!candidate) return false;
	const b = await hashTokenRaw(candidate);
	// Both operands are fixed-length 32-byte SHA-256 digests, so iterate the
	// full digest with no length term (matches auth.ts). Never short-circuits
	// on first mismatch → no timing leak.
	let mismatch = 0;
	for (let i = 0; i < tokenRaw.byteLength; i++) {
		mismatch |= tokenRaw[i] ^ b[i];
	}
	return mismatch === 0;
}

function applyOwnerIpGate(tier: McpApiKeyTier, ownerAllowIps: string | undefined, clientIp: string | undefined): McpApiKeyTier {
	if (tier !== 'owner') return tier;
	const allowed = parseOwnerAllowIps(ownerAllowIps);
	if (allowed.length > 0 && (!clientIp || !allowed.includes(clientIp))) {
		return 'partner';
	}
	return 'owner';
}

function ownerIpGateDisposition(
	tier: McpApiKeyTier,
	ownerAllowIps: string | undefined,
	clientIp: string | undefined,
): TierAuthResult['ownerIpGate'] {
	if (tier !== 'owner') return 'not_applicable';
	if (parseOwnerAllowIps(ownerAllowIps).length === 0) return 'not_required';
	return applyOwnerIpGate(tier, ownerAllowIps, clientIp) === 'owner' ? 'allowed' : 'denied';
}

/**
 * Token-version check (FIND-13): a token whose `ver` claim is below the current per-subject
 * counter is stale; an absent `ver` is 1 (JWTs minted before the feature). For an `ema:`
 * subject the tenant-wide revocation check (isEmaTokenLive: one read of the tenant record in the EMA
 * registry shard) runs concurrently with that read, so an EMA bearer adds one parallel call
 * and every other bearer adds no I/O. Throws StrongStateUnavailableError when a store cannot be read.
 */
async function tokenVersionAndTenantCurrent(
	kv: KVNamespace,
	claims: JwtClaims,
	coordinator: DurableObjectNamespace<QuotaCoordinator> | undefined,
	kvEnvelopeKeyBase64: string | undefined,
	readOnly = false,
): Promise<boolean> {
	const [storedVer, tenantLive] = await Promise.all([
		getTokenVersion(kv, claims.sub, coordinator, readOnly),
		claims.sub.startsWith(EMA_SUBJECT_PREFIX)
			? isEmaTokenLive(
					{ coordinator, kv, kvEnvelopeKey: parseEnvelopeKey(kvEnvelopeKeyBase64) ?? undefined },
					claims,
					Math.floor(Date.now() / 1000),
					readOnly,
				)
			: true,
	]);
	const tokenVer = typeof claims.ver === 'number' ? claims.ver : 1;
	return tokenVer >= storedVer && tenantLive;
}

/**
 * Resolve a bearer token to its API key tier.
 *
 * Resolution order:
 * 0. Temporary roaming owner capability, OAuth JWT, load-test, internal-dev, and BV_API_KEY credentials
 * 1. KV cache lookup (`tier:{hash}`)
 * 2. Trial key lookup (`trial:{hash}` in KV — time + usage limits)
 * 3. Service binding to companion app (validate-key endpoint)
 *
 * Except for the separate expiring roaming key, owner tier uses the IP allowlist
 * (OWNER_ALLOW_IPS env var, comma-separated).
 * If the key matches BV_API_KEY but the IP is not in the allowlist,
 * the request is downgraded to partner tier.
 */
export async function resolveTier(
	token: string | null,
	env: {
		BV_API_KEY?: string;
		BV_ROAMING_OWNER_KEY?: string;
		BV_ROAMING_OWNER_EXPIRES_AT?: string;
		BV_INTERNAL_DEV_KEY?: string;
		BV_INTERNAL_DEV_KEY_2?: string;
		BV_LOAD_TEST_KEY?: string;
		BV_LOAD_TEST_ALLOW_IPS?: string;
		OWNER_ALLOW_IPS?: string;
		RATE_LIMIT?: KVNamespace;
		BV_WEB?: Fetcher;
		BV_WEB_INTERNAL_KEY?: string;
		OAUTH_SIGNING_SECRET?: string;
		/** Optional retired signing secret, accepted on verify only during a rotation window. */
		OAUTH_SIGNING_SECRET_PREVIOUS?: string;
		OAUTH_ISSUER?: string;
		SESSION_STORE?: KVNamespace;
		QUOTA_COORDINATOR?: DurableObjectNamespace<QuotaCoordinator>;
		KV_ENVELOPE_KEY?: string;
	},
	clientIp: string | undefined,
	requestUrl: string,
	options: {
		readOnly?: boolean;
		/** Bucket for the key-resolution limiter when the caller has no client IP of its own (the bound door). Defaults to the client IP. */
		ratePrincipal?: string;
	} = {},
): Promise<TierAuthResult> {
	if (!token) return { authenticated: false };

	// This separate, temporary owner capability deliberately works without an IP
	// allowlist. Match before every other authentication path so invalid/expired
	// configuration cannot fall through to a cached entitlement or aliased key.
	const tokenRaw = await hashTokenRaw(token);
	const keyHash = Array.from(tokenRaw)
		.map((b) => b.toString(16).padStart(2, '0'))
		.join('');
	if (await matchesStaticKey(tokenRaw, env.BV_ROAMING_OWNER_KEY)) {
		const expiry = env.BV_ROAMING_OWNER_EXPIRES_AT;
		const expiresAt = expiry ? Date.parse(expiry) : NaN;
		if (
			!isStrongDistinctSecurityCapability(env, 'BV_ROAMING_OWNER_KEY') ||
			!expiry ||
			!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(expiry) ||
			!Number.isFinite(expiresAt) ||
			new Date(expiresAt).toISOString() !== expiry ||
			expiresAt <= Date.now()
		) {
			return { authenticated: false };
		}
		return {
			authenticated: true,
			tier: 'owner',
			keyHash,
			legacyOwnerId: keyHash.slice(0, 16),
			credentialHash: keyHash,
			ownerIpGate: 'not_required',
		};
	}

	// 0. OAuth 2.1 Bearer JWT path — a valid access token short-circuits before
	// any KV / service-binding work. Shape check (3 dot-separated segments) is a cheap gate that
	// lets a non-JWT bearer (e.g. static BV_API_KEY) skip straight to the legacy flow without
	// paying a signing-key lookup. The jti revocation lookup is defense-in-depth.
	//
	// OWNER_ALLOW_IPS is re-checked here for owner-tier claims (M1 fix). Previously the gate
	// was only enforced once at /oauth/authorize consent; that meant anyone briefly on an
	// allowlisted IP could mint a bearer JWT usable from any subsequent IP. We now mirror the
	// BV_API_KEY path: when OWNER_ALLOW_IPS is configured and the requesting clientIp isn't in
	// it, downgrade to 'partner' tier. Empty/unset allowlist preserves backward compat for
	// self-hosted/dev installations that don't IP-gate their owner.
	if (env.OAUTH_SIGNING_SECRET && env.SESSION_STORE && token.split('.').length === 3) {
		try {
			// Fail closed on a Host that doesn't match a pinned OAUTH_ISSUER: resolveIssuerStrict
			// throws, the surrounding catch swallows it, and control falls through to the static-key
			// path — which a 3-segment JWT can't satisfy, yielding an unauthenticated result. When
			// OAUTH_ISSUER is unset (self-hosts) it stays a no-op Host-derivation, so their tokens
			// still verify against their own Host (security-audit item 9).
			const issuer = resolveIssuerStrict(requestUrl, env.OAUTH_ISSUER);
			const claims = await verifyJwt(token, {
				secret: env.OAUTH_SIGNING_SECRET,
				previousSecret: env.OAUTH_SIGNING_SECRET_PREVIOUS,
				issuer,
				audience: `${issuer}/mcp`,
				clockSkewSeconds: OAUTH_JWT_CLOCK_SKEW_SECONDS,
				maxLifetimeSeconds: OAUTH_JWT_TTL_SECONDS,
			});
			const tierResult = JwtIssuableTierSchema.safeParse(claims.tier);
			if (typeof claims.sub === 'string' && tierResult.success) {
				if (await isRevoked(env.SESSION_STORE, claims.jti, env.QUOTA_COORDINATOR, options.readOnly)) {
					return { authenticated: false };
				}
				// Token version (FIND-13) and, for an EMA subject, tenant-wide revocation.
				if (
					!(await tokenVersionAndTenantCurrent(env.SESSION_STORE, claims, env.QUOTA_COORDINATOR, env.KV_ENVELOPE_KEY, options.readOnly))
				) {
					return { authenticated: false };
				}
				// A monotonic entitlement generation makes delayed revocation delivery safe:
				// an old event can raise the floor for old tokens without invalidating a token
				// minted after the plan transition. Pre-claim JWTs remain generation 1.
				const minimumEntitlementGeneration = await getMinimumEntitlementGeneration(
					env.SESSION_STORE,
					claims.sub,
					env.QUOTA_COORDINATOR,
					options.readOnly,
				);
				const tokenEntitlementGeneration = typeof claims.entitlementGeneration === 'number' ? claims.entitlementGeneration : 1;
				if (tokenEntitlementGeneration < minimumEntitlementGeneration) {
					return { authenticated: false };
				}
				const resolvedTier = applyOwnerIpGate(tierResult.data, env.OWNER_ALLOW_IPS, clientIp);
				// OAuth access tokens rotate, but the authenticated security principal must
				// not. Key quotas, concurrency limits, audit ownership, and downstream M365
				// authorization to a domain-separated hash of the verified issuer + subject.
				// Including the raw token or jti here would let one subscriber multiply every
				// limit merely by minting another access token and would orphan resources at
				// each hourly renewal. Static/cache/trial credentials remain keyed by their
				// credential digest below because those credentials have no signed subject.
				const principalKind = tierResult.data === 'owner' ? 'owner' : 'tenant';
				const jwtKeyHash = await deriveCanonicalOAuthPrincipal(issuer, claims.sub, principalKind);
				const emaTenantId = emaSubjectTenantId(claims.sub);
				const quotaPrincipal = emaTenantId
					? await deriveCanonicalOAuthPrincipal(issuer, `${EMA_SUBJECT_PREFIX}${emaTenantId}`, principalKind)
					: undefined;
				const legacyOwnerId = Array.from(await hashTokenRaw(token))
					.map((b) => b.toString(16).padStart(2, '0'))
					.join('')
					.slice(0, 16);
				// D2 contract-flag entitlement — carried as a boolean JWT claim by
				// bv-web-prod once the developer-claim carve-out lands. Absent today →
				// undefined (falsy); the gate stays inert until both the claim and
				// ENFORCE_CONTRACT_FLAG_GATE are in place.
				const contractFlag = claims.contractFlag === true;
				return {
					authenticated: true,
					tier: resolvedTier,
					keyHash: jwtKeyHash,
					...(quotaPrincipal ? { quotaPrincipal } : {}),
					legacyOwnerId,
					oauthPrincipalKind: principalKind,
					...(principalKind === 'tenant' ? { oauthTenantId: claims.sub } : {}),
					contractFlag,
					ownerIpGate: ownerIpGateDisposition(tierResult.data, env.OWNER_ALLOW_IPS, clientIp),
				};
			}
			// JWT verified but payload is not a recognized MCP tier — fall through so static key
			// path still has a chance for legacy operators with unusual three-segment keys.
		} catch (error) {
			// A verified, expired access token needs a fresh sign-in. An opaque-key lookup
			// could mask that 401 with an unrelated throttle or backend outage.
			if (error instanceof ExpiredJwtError) return { authenticated: false };
			// Only reachable for a cryptographically valid token: the storage helpers run after
			// verifyJwt. An outage means revocation/version state is unknowable, so fail closed
			// with a distinct result (never fall through to the legacy paths or serve the request).
			if (error instanceof StrongStateUnavailableError) return { authenticated: false, storageUnavailable: true };
			// Not a valid OAuth JWT — fall through to the legacy static/service-binding path
			// so an operator using a 3-segment static key isn't accidentally rejected.
		}
	}

	// Dedicated, temporary production load-test credential. It is intentionally
	// separate from the two operator/dev keys and fails closed unless an explicit
	// source-IP allowlist is configured and the Cloudflare-observed client IP is
	// present. This prevents a leaked test key from degrading into another
	// authenticated tier or reaching the normal key-resolution fallbacks.
	if (await matchesStaticKey(tokenRaw, env.BV_LOAD_TEST_KEY)) {
		const allowedIps = parseOwnerAllowIps(env.BV_LOAD_TEST_ALLOW_IPS);
		if (allowedIps.length === 0 || !clientIp || !allowedIps.includes(clientIp)) {
			return { authenticated: false };
		}
		return {
			authenticated: true,
			tier: 'owner',
			keyHash,
			legacyOwnerId: keyHash.slice(0, 16),
			credentialHash: keyHash,
			ownerIpGate: 'allowed',
		};
	}

	// 0. Static internal-dev key short-circuit. The dev keys are hardcoded
	// "us only" secrets (load tests, ops scripts); they must not be subject to
	// KV-cache staleness or bv-web validate-key fallback — those paths can
	// quietly demote them to partner-tier and crash benchmarks on the 200/mo
	// quota. Comparison is constant-time XOR over raw SHA-256 digests.
	// Two independent slots (BV_INTERNAL_DEV_KEY + BV_INTERNAL_DEV_KEY_2) allow
	// adding a per-machine key without rotating the shared one out from under
	// other consumers. Both resolve to owner tier and remain OWNER_ALLOW_IPS-gated.
	if ((await matchesStaticKey(tokenRaw, env.BV_INTERNAL_DEV_KEY)) || (await matchesStaticKey(tokenRaw, env.BV_INTERNAL_DEV_KEY_2))) {
		const resolvedTier = applyOwnerIpGate('owner', env.OWNER_ALLOW_IPS, clientIp);
		return {
			authenticated: true,
			tier: resolvedTier,
			keyHash,
			legacyOwnerId: keyHash.slice(0, 16),
			credentialHash: keyHash,
			ownerIpGate: ownerIpGateDisposition('owner', env.OWNER_ALLOW_IPS, clientIp),
		};
	}

	// The configured static key is authoritative independently of remote
	// entitlements. Resolve it before the cache so a remote negative entry cannot
	// reject it on the next request, and a stale positive tier cannot demote it.
	// Keep the dedicated load-test denial above and apply the owner IP gate on
	// every request; static credentials never populate the entitlement cache.
	if (await matchesStaticKey(tokenRaw, env.BV_API_KEY)) {
		const resolvedTier = applyOwnerIpGate('owner', env.OWNER_ALLOW_IPS, clientIp);
		return {
			authenticated: true,
			tier: resolvedTier,
			keyHash,
			legacyOwnerId: keyHash.slice(0, 16),
			credentialHash: keyHash,
			ownerIpGate: ownerIpGateDisposition('owner', env.OWNER_ALLOW_IPS, clientIp),
		};
	}

	// 1. Try KV cache
	// Metadata authentication must not consume trials or change a stored key.
	if (options.readOnly) return resolveStoredCredentialReadOnly(env, keyHash, clientIp, options.ratePrincipal);
	if (env.RATE_LIMIT) {
		try {
			const cached = await env.RATE_LIMIT.get(`tier:${keyHash}`);
			if (cached) {
				const raw = JSON.parse(cached);
				const cacheResult = TierCacheEntrySchema.safeParse(raw);
				if (!cacheResult.success) {
					await env.RATE_LIMIT.delete(`tier:${keyHash}`);
				} else {
					if (cacheResult.data.revokedAt) return { authenticated: false };
					// Trial cache entries may accelerate discovery but may never authorize:
					// every successful trial request must atomically consume one use.
					if (cacheResult.data.trialExpiresAt !== undefined) {
						await env.RATE_LIMIT.delete(`tier:${keyHash}`);
						if (cacheResult.data.trialExpiresAt < Date.now()) return { authenticated: false };
					} else {
						const resolvedTier = applyOwnerIpGate(cacheResult.data.tier, env.OWNER_ALLOW_IPS, clientIp);
						return { authenticated: true, tier: resolvedTier, keyHash, legacyOwnerId: keyHash.slice(0, 16), credentialHash: keyHash };
					}
				}
			}
		} catch {
			// Invalid cache entry, fall through
		}
	}

	// 2. Try trial key lookup
	if (env.RATE_LIMIT) {
		try {
			const trialResult = await resolveTrialKey(
				env.RATE_LIMIT,
				keyHash,
				parseEnvelopeKey(env.KV_ENVELOPE_KEY) ?? undefined,
				env.QUOTA_COORDINATOR,
			);
			if (trialResult) {
				if (!trialResult.authenticated) {
					// Strong-state outage (QuotaCoordinator DO error): retryable 503, same as the
					// JWT path. Never negative-cache it — that would harden the outage into a lockout.
					if (trialResult.reason === 'unavailable') return { authenticated: false, storageUnavailable: true };
					// Expired, exhausted or revoked — cache as revoked to avoid repeated lookups
					await env.RATE_LIMIT.put(`tier:${keyHash}`, JSON.stringify({ tier: 'free', revokedAt: Date.now() }), {
						expirationTtl: TRIAL_KEY_CACHE_TTL,
					});
					return { authenticated: false };
				}
				// Deliberately do not positive-cache trials: a cache hit would bypass
				// atomic maxUses consumption. Negative entries remain short-lived.
				const resolvedTier = applyOwnerIpGate(trialResult.tier, env.OWNER_ALLOW_IPS, clientIp);
				return { authenticated: true, tier: resolvedTier, keyHash, legacyOwnerId: keyHash.slice(0, 16), credentialHash: keyHash };
			}
		} catch {
			// Trial lookup failed, fall through
		}
	}

	// 3. Try service binding to bv-web. Only uncached, non-trial credentials reach
	// this point. Give those resolutions a dedicated IP bucket before making the
	// service call so unique invalid bearer tokens cannot amplify into unbounded
	// BV_WEB requests. Prefixing the principal keeps this separate from ordinary
	// MCP control-plane quotas while reusing their distributed KV/DO machinery.
	let authResolutionRateLimited = false;
	let authResolutionRetryAfterMs: number | undefined;
	if (env.BV_WEB && env.BV_WEB_INTERNAL_KEY) {
		const resolutionRate = await checkControlPlaneRateLimit(
			await authResolutionRateKey(options.ratePrincipal ?? clientIp),
			env.RATE_LIMIT,
			env.QUOTA_COORDINATOR,
		);
		authResolutionRateLimited = !resolutionRate.allowed;
		authResolutionRetryAfterMs = resolutionRate.retryAfterMs;
	}

	if (env.BV_WEB && env.BV_WEB_INTERNAL_KEY && !authResolutionRateLimited) {
		return resolveViaBvWeb(env.BV_WEB, env.BV_WEB_INTERNAL_KEY, env.RATE_LIMIT, keyHash, env.OWNER_ALLOW_IPS, clientIp);
	}

	return authResolutionRateLimited
		? { authenticated: false, rateLimited: true, retryAfterMs: authResolutionRetryAfterMs }
		: { authenticated: false };
}
