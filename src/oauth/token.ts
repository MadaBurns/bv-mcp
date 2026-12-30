// SPDX-License-Identifier: BUSL-1.1
import type { Context } from 'hono';
import type { AppEnv } from '../index';
import {
	JwtBearerTokenRequestSchema,
	RenewalTokenRequestSchema,
	TokenRequestSchema,
	type CodeRecord,
	type JwtBearerTokenRequest,
	type TokenRequest,
} from '../schemas/oauth';
import type { EmaTenantRecord } from '../schemas/ema';
import {
	claimAssertionJti,
	getMinimumEntitlementGeneration,
	getTokenVersion,
	prepareAuthorizationCode,
	refreshClientTtl,
	StrongStateUnavailableError,
} from './storage';
import { signJwt, newJti, constantTimeEqual } from './jwt';
import { AssertionVerifyError, getJwksCached, JwksFetchError, sha256Hex, verifyJwsWithJwks, type JsonWebKeySet } from './jwks';
import { isCimdClientId, resolveClient } from './cimd';
import { EMA_SUBJECT_PREFIX, getEmaTenantByIssuer, isTenantActive, normalizeIssuer, tenantEpoch, type EmaRegistry } from './ema-tenants';
import {
	checkKeptSignIn,
	firstRenewalCode,
	grantedScope,
	keptSignInEnabled,
	KeptSignInUnavailableError,
	nextRenewalCode,
	parseRenewalCode,
	RENEWAL_GRANT_TYPE,
	RENEWAL_SCOPE,
	renewKeptSignIn,
	startKeptSignIn,
	type RenewalCode,
} from './kept-sign-in';
import {
	isAllowedOAuthRedirectUri,
	MAX_REQUEST_BODY_BYTES,
	OAUTH_JWT_BEARER_GRANT_TYPE,
	OAUTH_JWT_CLOCK_SKEW_SECONDS,
	OAUTH_JWT_TTL_SECONDS,
	OAUTH_KV_PREFIX,
	OAUTH_SIGNING_SECRET_MIN_BYTES,
} from '../lib/config';
import { resolveIssuerStrict } from './discovery';
import { clientRateKey, resolveClientIpFromRequestHeaders } from '../lib/client-ip';
import { parseEnvelopeKey } from '../lib/kv-envelope';
import { logEvent } from '../lib/log';
import { readBoundedText } from '../lib/request-body';
import { consumeOAuthRateLimit, requestWaitUntil, type OAuthRateLimitResult } from './rate-limit';
import type { QuotaCoordinator } from '../lib/quota-coordinator';

// Fixed-window per-IP rate limit on /oauth/token. Token exchange happens once per OAuth
// flow for legitimate clients — 30/min is generous for humans and tight for attackers
// flooding invalid codes to burn KV ops. Kept local (not in lib/config.ts) per Phase 7 scope.
const TOKEN_RATE_LIMIT = 30;
const TOKEN_RATE_WINDOW_SECONDS = 60;

// jwt-bearer (EMA) exchanges leave the shared per-IP bucket above: every claude.ai exchange for
// every tenant arrives from Anthropic's small egress range, so 30/min per IP would throttle
// unrelated tenants against each other. They are limited per (client IP, claimed issuer) instead.
const JWT_BEARER_ISSUER_RATE_LIMIT = 120;
// Per-IP ceiling on EVERY token request from a known client IP, consumed before the body is read
// (the grant type is not known yet), so a flood of max-size bodies is cut by the cheapest gate. It
// is also jwt-bearer's abuse backstop: many issuers cannot multiply one IP's allowance.
const TOKEN_IP_CEILING = 600;
/** Issuer-bucket label for an assertion with no usable `iss`: all such requests share one bucket per IP. */
const UNUSABLE_ISSUER_BUCKET = 'invalid';

/** SQ-199/SQ-234: shared retryable body for a strong-state (KV/DO) outage on a bearer/token path. */
export const AUTH_STATE_UNAVAILABLE_BODY = {
	error: 'temporarily_unavailable',
	error_description: 'Authorization state is unavailable',
} as const;

const NO_STORE: Record<string, string> = { 'Cache-Control': 'no-store' };

// Identity Assertion JWT Authorization Grant (ID-JAG, draft-ietf-oauth-identity-assertion-authz-grant).
const ID_JAG_TYP = 'oauth-id-jag+jwt';
const ID_JAG_ALLOWED_ALGS = ['RS256', 'ES256'] as const;
const ID_JAG_MAX_LIFETIME_SECONDS = 3600;
const ID_JAG_MAX_CLAIM_LENGTH = 256;
/** Single resource scope: every jwt-bearer grant gets exactly this, whatever else was requested. */
const ID_JAG_GRANTED_SCOPE = 'mcp';
/** The one description for EVERY tenant-state rejection, so error text cannot enumerate trusted or lapsed issuers. */
const TENANT_NOT_ACCEPTED = 'Assertion not accepted';

/** A token-endpoint rejection: an RFC 6749 §5.2 error code and a STATIC description (never caller input). */
class TokenEndpointError extends Error {
	readonly code: string;
	readonly status: 400 | 500 | 503;

	constructor(code: string, description: string, status: 400 | 500 | 503 = 400) {
		super(description);
		this.name = 'TokenEndpointError';
		this.code = code;
		this.status = status;
	}
}

/**
 * Atomically consume one token-endpoint request from `principal`'s per-minute bucket. `label`
 * namespaces the KV key and coordinator scope: `token` is the shared per-IP bucket, `token-ceiling`
 * the per-IP ceiling, `jwtb-iss` the jwt-bearer (IP, issuer) bucket.
 */
function tokenRateLimit(c: Context<AppEnv>, label: string, principal: string, limit: number): Promise<OAuthRateLimitResult> {
	return consumeOAuthRateLimit({
		kv: c.env.SESSION_STORE!,
		quotaCoordinator: c.env.QUOTA_COORDINATOR,
		waitUntil: requestWaitUntil(c),
		coordinationScope: label,
		kvKey: `${OAUTH_KV_PREFIX}${label}-rl:${principal}`,
		principal,
		limit,
		windowSeconds: TOKEN_RATE_WINDOW_SECONDS,
	});
}

/** The 503 (state unavailable) / 429 (exceeded) response for a rate-limit verdict, or null to proceed. */
function rateLimitResponse(c: Context<AppEnv>, verdict: OAuthRateLimitResult): Response | null {
	if (verdict.unavailable) {
		return c.json({ error: 'temporarily_unavailable', error_description: 'Token rate-limit state is unavailable' }, 503, {
			'Retry-After': String(verdict.retryAfterSeconds),
		});
	}
	if (verdict.exceeded) {
		return c.json({ error: 'invalid_request', error_description: 'Too many token requests' }, 429, {
			'Retry-After': String(verdict.retryAfterSeconds),
		});
	}
	return null;
}

/** Decode a base64url string. Returns null on any non-base64url input rather than throwing. */
function base64UrlDecodeSafe(s: string): Uint8Array | null {
	if (!/^[A-Za-z0-9_-]*$/.test(s)) return null;
	const pad = s.length % 4 === 0 ? '' : '='.repeat(4 - (s.length % 4));
	try {
		const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + pad);
		const bytes = new Uint8Array(bin.length);
		for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
		return bytes;
	} catch {
		return null;
	}
}

/**
 * Verify an RFC 7636 PKCE challenge. Computes `SHA256(verifier)` and compares it
 * against the decoded `code_challenge` bytes in constant time. Only the S256
 * method is supported — the authorize schema rejects anything else, so `plain`
 * never reaches here.
 *
 * Exported for unit testing — callers in this module should use it directly.
 */
export async function verifyPkce(verifier: string, challenge: string): Promise<boolean> {
	const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)));
	const challengeBytes = base64UrlDecodeSafe(challenge);
	if (!challengeBytes) return false;
	return constantTimeEqual(digest, challengeBytes);
}

/**
 * Render a token-endpoint failure. A strong-state (KV/DO) outage is the shared retryable 503;
 * anything that is not a TokenEndpointError is a bug and propagates to the app error handler.
 */
function tokenErrorResponse(c: Context<AppEnv>, error: unknown, headers: Record<string, string> = {}): Response {
	if (error instanceof StrongStateUnavailableError || error instanceof KeptSignInUnavailableError) {
		return c.json(AUTH_STATE_UNAVAILABLE_BODY, 503, NO_STORE);
	}
	if (!(error instanceof TokenEndpointError)) throw error;
	return c.json({ error: error.code, error_description: error.message }, error.status, headers);
}

// Treat missing and too-short identically — the static description deliberately does not
// leak which branch failed, so an operator probing the endpoint can't fingerprint config.
function requireSigningSecret(secret: string | undefined): string {
	if (!secret || secret.length < OAUTH_SIGNING_SECRET_MIN_BYTES) {
		throw new TokenEndpointError('server_error', 'OAUTH_SIGNING_SECRET not configured', 500);
	}
	return secret;
}

// Fail closed when OAUTH_ISSUER is pinned and the request Host does not match it: refuse to
// mint a JWT whose iss/aud would embed an anomalous origin. When OAUTH_ISSUER is unset (BSL
// self-hosts) resolveIssuerStrict is a no-op and derives the issuer from the request Host, so
// self-hosters are unaffected. Cloudflare's route binding constrains Host in prod — this is the
// defense-in-depth layer behind it (security-audit item 9).
function requireStrictIssuer(requestUrl: string, configured: string | undefined): string {
	try {
		return resolveIssuerStrict(requestUrl, configured);
	} catch {
		throw new TokenEndpointError('invalid_request', 'Invalid issuer');
	}
}

// Clamp the JWT lifetime to the paid entitlement window (A01 token-persistence). The entitlement
// (epoch SECONDS — same units as the JWT iat/exp) is carried on the code record when a Stripe
// subscription gates the grant, and on the EMA tenant record for jwt-bearer. Without this clamp a
// lapsed entitlement would keep resolving to the paid tier for up to the flat short default if
// nobody calls /internal/oauth/revoke-subject. An already-passed entitlement is rejected rather
// than minted as an already-expired token.
function accessTokenTtlSeconds(entitlementExpiresAt: number | undefined, now: number): number {
	if (entitlementExpiresAt === undefined) return OAUTH_JWT_TTL_SECONDS;
	const remaining = entitlementExpiresAt - now;
	if (remaining <= 0) throw new TokenEndpointError('invalid_grant', 'Entitlement expired');
	return Math.min(OAUTH_JWT_TTL_SECONDS, remaining);
}

export interface MintAccessTokenOptions {
	subject: string;
	tier: 'owner' | 'developer' | 'enterprise';
	clientId: string;
	entitlementGeneration: number;
	/** Epoch SECONDS. The minted token never outlives it. */
	entitlementExpiresAt?: number;
	/** EMA only: the tenant epoch, minted as the `tep` claim. Absent for every other grant (no claim). */
	tenantEpoch?: number;
	scope: string;
	/** jwt-bearer only: echo the granted resource (`${issuer}/mcp`) in the response (RFC 8707 style). Absent for every other grant. */
	echoResource?: boolean;
	/**
	 * Claim the credential after all authorization reads succeed and before signing.
	 * A transient read failure leaves the original grant available for retry.
	 * A throw is rendered like any other mint failure (TokenEndpointError or the shared 503).
	 * Receives the subject's current token version. A claim that returns a renewal code has it
	 * sent as `refresh_token`; `scope`, when returned, replaces the one above.
	 */
	claimGrant: (tokenVersion: number) => Promise<{ renewalCode?: string; scope?: string } | void>;
}

/**
 * Sign an access token for an already-authorized grant and render the RFC 6749 §5.1 response
 * (`Cache-Control: no-store`). Shared by every grant so the signing-secret floor, the issuer
 * pin, the entitlement clamp and the per-subject token version apply identically. The JWT is
 * bound to the resolved issuer with `${issuer}/mcp` as audience. `errorHeaders` is added to a
 * 4xx/5xx response (the jwt-bearer grant sends no-store on every response).
 */
export async function mintAccessToken(
	c: Context<AppEnv>,
	env: AppEnv['Bindings'],
	opts: MintAccessTokenOptions,
	errorHeaders: Record<string, string> = {},
): Promise<Response> {
	try {
		const secret = requireSigningSecret(env.OAUTH_SIGNING_SECRET);
		const issuer = requireStrictIssuer(c.req.url, env.OAUTH_ISSUER);
		// Read the current token-version for this subject so the minted JWT can be
		// invalidated before its natural expiry (FIND-13).
		const ver = await getTokenVersion(env.SESSION_STORE!, opts.subject, env.QUOTA_COORDINATOR);
		// Check the same floor as the bearer verifier. A delayed approval cannot
		// acquire newer rights, and a failed read must precede any one-time grant claim.
		const minimum = await getMinimumEntitlementGeneration(env.SESSION_STORE!, opts.subject, env.QUOTA_COORDINATOR);
		if (opts.entitlementGeneration < minimum) {
			throw new TokenEndpointError('invalid_grant', 'Entitlement changed. Authorize again.');
		}
		accessTokenTtlSeconds(opts.entitlementExpiresAt, Math.floor(Date.now() / 1000));
		const claimed = (await opts.claimGrant(ver)) ?? {};
		// A slow claim must neither extend the entitlement nor mint after it lapses.
		const now = Math.floor(Date.now() / 1000);
		const ttlSeconds = accessTokenTtlSeconds(opts.entitlementExpiresAt, now);
		const token = await signJwt(
			{
				sub: opts.subject,
				jti: newJti(),
				tier: opts.tier,
				client_id: opts.clientId,
				ver,
				entitlementGeneration: opts.entitlementGeneration,
				tep: opts.tenantEpoch,
			},
			{ secret, ttlSeconds, now, issuer, audience: `${issuer}/mcp` },
		);
		const resource = opts.echoResource ? { resource: `${issuer}/mcp` } : {};
		const renewal = claimed.renewalCode ? { refresh_token: claimed.renewalCode } : {};
		const scope = claimed.scope ?? opts.scope;
		return c.json({ access_token: token, token_type: 'Bearer', expires_in: ttlSeconds, scope, ...resource, ...renewal }, 200, {
			'Cache-Control': 'no-store',
			Pragma: 'no-cache',
		});
	} catch (error) {
		return tokenErrorResponse(c, error, errorHeaders);
	}
}

type TokenForm = { body: Record<string, string> } | { failure: { status: 400 | 413 | 415; description: string } };

/** Enforce `application/x-www-form-urlencoded` and the body cap, then decode the form into a flat record. */
async function readTokenForm(request: Request): Promise<TokenForm> {
	const ct = request.headers.get('content-type') ?? '';
	if (!ct.toLowerCase().includes('application/x-www-form-urlencoded')) {
		return { failure: { status: 415, description: 'Content-Type must be application/x-www-form-urlencoded' } };
	}
	const bodyRead = await readBoundedText(request, MAX_REQUEST_BODY_BYTES);
	if (!bodyRead.ok) return { failure: { status: 413, description: 'Request body exceeds the configured limit' } };
	try {
		const body: Record<string, string> = {};
		new URLSearchParams(bodyRead.text).forEach((value, key) => {
			body[key] = value;
		});
		return { body };
	} catch {
		return { failure: { status: 400, description: 'Request body failed validation' } };
	}
}

/** A jwt-bearer exchange from a known IP is limited per (IP, issuer) in handleJwtBearerGrant, never by the shared bucket. */
function hasOwnBucket(form: TokenForm, ip: string): boolean {
	return 'body' in form && form.body.grant_type === OAUTH_JWT_BEARER_GRANT_TYPE && ip !== 'unknown';
}

/**
 * Read the token form behind the endpoint's limiters, cheapest gate first. A known client IP's
 * per-IP ceiling (every grant) runs BEFORE the body read, so a flood of max-size bodies is cut
 * without reading them. The grant type is only known after the bounded read; then every request
 * except a jwt-bearer exchange from a known IP takes the shared 30/min bucket before any response,
 * including the 415/413/400 body failures. An unknown IP (no cf-connecting-ip) has no ceiling and
 * keeps the shared bucket for every grant. Returns the form, or the 429/503 response.
 */
async function readRateLimitedTokenForm(c: Context<AppEnv>, ip: string): Promise<TokenForm | Response> {
	if (ip !== 'unknown') {
		const ceiling = rateLimitResponse(c, await tokenRateLimit(c, 'token-ceiling', ip, TOKEN_IP_CEILING));
		if (ceiling) return ceiling;
	}
	const form = await readTokenForm(c.req.raw);
	if (hasOwnBucket(form, ip)) return form;
	return rateLimitResponse(c, await tokenRateLimit(c, 'token', ip, TOKEN_RATE_LIMIT)) ?? form;
}

const INVALID_CODE = 'Code unknown, expired, or already used';

async function codeBindingError(record: CodeRecord, request: TokenRequest): Promise<string | undefined> {
	if (record.client_id !== request.client_id) return 'client_id mismatch';
	if (record.redirect_uri !== request.redirect_uri) return 'redirect_uri mismatch';
	// A legacy code must still satisfy the current redirect policy.
	if (!isAllowedOAuthRedirectUri(record.redirect_uri)) return 'redirect_uri not allowed';
	if (!(await verifyPkce(request.code_verifier, record.code_challenge))) return 'PKCE verification failed';
}

// ─── Kept sign-ins (ENABLE_KEPT_SIGN_IN; see kept-sign-in.ts) ───────────────

/**
 * What a just-claimed authorization code earns beyond its one-hour token. A sign-in the owner did
 * not keep earns nothing. Neither does one bv-web refuses or cannot start: the person still gets
 * the hour they approved, and signs in again after it.
 */
async function startRenewal(
	c: Context<AppEnv>,
	record: CodeRecord,
	tokenVersion: number,
): Promise<{ renewalCode?: string; scope?: string }> {
	if (!keptSignInEnabled(c.env)) return {};
	const first = record.keptSignIn && firstRenewalCode(record.keptSignIn.handle, tokenVersion);
	const started = first !== undefined && (await tryStart(c, first, record.client_id));
	return { scope: grantedScope(record.scope, started), ...(started ? { renewalCode: first.code } : {}) };
}

async function tryStart(c: Context<AppEnv>, first: RenewalCode, clientId: string): Promise<boolean> {
	try {
		return await startKeptSignIn(c.env, first, clientId);
	} catch (error) {
		if (!(error instanceof KeptSignInUnavailableError)) throw error;
		logEvent({
			timestamp: new Date().toISOString(),
			severity: 'warn',
			category: 'oauth',
			result: 'kept_sign_in_not_started',
			error: error.message,
		});
		return false;
	}
}

/**
 * Run one bv-web call of a renewal. An outage or a rejected key leaves one warning naming the step, then
 * is rethrown for the 503. Logged here because mintAccessToken renders a failed `renew` itself. The
 * error's text is fixed apart from the HTTP status, so it carries no code, handle or key. A refusal is an
 * ordinary answer and is not logged.
 */
async function logIfUnavailable<T>(step: 'check' | 'renew', asked: Promise<T>): Promise<T> {
	try {
		return await asked;
	} catch (error) {
		if (error instanceof KeptSignInUnavailableError) {
			logEvent({
				timestamp: new Date().toISOString(),
				severity: 'warn',
				category: 'oauth',
				result: 'kept_sign_in_not_renewed',
				error: error.message,
				details: { step },
			});
		}
		throw error;
	}
}

/** One description for every refused renewal, so the text never says which check failed. */
const RENEWAL_REFUSED = 'Sign-in ended. Authorize again.';

/**
 * RFC 6749 §6 renewal of a kept sign-in, rotating the code each time. bv-web is asked twice: `check`
 * supplies the current entitlement without spending the code, so a failed state read here leaves it
 * usable, and `renew` spends it as the last fallible step before signing. A refusal is
 * `invalid_grant`; an outage is the retryable 503.
 */
async function handleRenewalGrant(c: Context<AppEnv>, body: Record<string, string>): Promise<Response> {
	const env = c.env;
	const parsed = RenewalTokenRequestSchema.safeParse(body);
	if (!parsed.success) return c.json({ error: 'invalid_request', error_description: 'Request body failed validation' }, 400);
	try {
		const signingSecret = requireSigningSecret(env.OAUTH_SIGNING_SECRET);
		const clientId = parsed.data.client_id;
		const current = parseRenewalCode(parsed.data.refresh_token);
		const entitlement = current && (await logIfUnavailable('check', checkKeptSignIn(env, current, clientId)));
		if (!entitlement) throw new TokenEndpointError('invalid_grant', RENEWAL_REFUSED);
		return await mintAccessToken(c, env, {
			subject: entitlement.subject,
			tier: entitlement.tier,
			clientId,
			entitlementGeneration: entitlement.entitlementGeneration,
			entitlementExpiresAt: entitlement.entitlementExpiresAt,
			scope: `mcp ${RENEWAL_SCOPE}`,
			claimGrant: async (tokenVersion) => {
				// The subject was revoked after this code was issued.
				if (current.version !== tokenVersion) throw new TokenEndpointError('invalid_grant', RENEWAL_REFUSED);
				const next = await nextRenewalCode(current, signingSecret);
				const renewed = await logIfUnavailable('renew', renewKeptSignIn(env, current, next, clientId));
				if (!renewed) throw new TokenEndpointError('invalid_grant', RENEWAL_REFUSED);
				return { renewalCode: next.code };
			},
		});
	} catch (error) {
		return tokenErrorResponse(c, error);
	}
}

/**
 * RFC 6749 §4.1.3 + RFC 7636 token endpoint, plus the RFC 7523 jwt-bearer grant for
 * Enterprise Managed Auth (see handleJwtBearerGrant). The authorization_code flow:
 *   1. Enforce `application/x-www-form-urlencoded` (415 otherwise).
 *   2. Dispatch on grant type BEFORE Zod so an unknown one surfaces the spec-correct
 *      `unsupported_grant_type` (the plan intentionally splits these two checks).
 *   3. Zod-validate the body; on failure return `invalid_request` with a static description
 *      (never echo `ZodError.message` — mirrors the Phase 4 register.ts hardening).
 *   4. Validate the stored client, redirect and S256 PKCE bindings. A mismatch spends the code.
 *   5. Read current revocation and entitlement state, then atomically claim the code.
 *      Expiry or replay yields `invalid_grant`. Only the winner can sign a token.
 *
 * Scope defaults to `mcp` when the original authorize request omitted one — keeps a
 * recognizable scope claim for downstream Bearer-path policy decisions (Phase 8).
 */
export async function handleToken(c: Context<AppEnv>): Promise<Response> {
	// Every response from this endpoint (any grant, any status) is uncacheable; set once on the context.
	c.header('Cache-Control', NO_STORE['Cache-Control']);
	const env = c.env;
	const kv = env.SESSION_STORE!;
	const kvEnvelopeKey = parseEnvelopeKey(env.KV_ENVELOPE_KEY) ?? undefined;

	// Rate limits run before any other response, the per-IP ceiling before the body is even read.
	const ip = clientRateKey(resolveClientIpFromRequestHeaders(c.req.raw.headers));
	const form = await readRateLimitedTokenForm(c, ip);
	if (form instanceof Response) return form;
	if ('failure' in form) return c.json({ error: 'invalid_request', error_description: form.failure.description }, form.failure.status);
	const body = form.body;

	// grant_type dispatch runs BEFORE Zod so a wrong value surfaces the spec-correct
	// `unsupported_grant_type` error code rather than the generic `invalid_request`.
	if (body.grant_type === OAUTH_JWT_BEARER_GRANT_TYPE) {
		return handleJwtBearerGrant(c, body, kv, kvEnvelopeKey, ip);
	}
	if (body.grant_type === RENEWAL_GRANT_TYPE && keptSignInEnabled(env)) return handleRenewalGrant(c, body);
	if (body.grant_type !== 'authorization_code') {
		return c.json({ error: 'unsupported_grant_type', error_description: 'Unsupported grant_type' }, 400);
	}

	let parsed;
	try {
		parsed = TokenRequestSchema.parse(body);
	} catch {
		// Static description — never echo caller-controlled validation text (matches register.ts).
		return c.json({ error: 'invalid_request', error_description: 'Request body failed validation' }, 400);
	}

	try {
		const pending = await prepareAuthorizationCode(kv, parsed.code, kvEnvelopeKey, env.QUOTA_COORDINATOR);
		if (!pending) throw new TokenEndpointError('invalid_grant', INVALID_CODE);
		const claimGrant = async () => {
			if (!(await pending.claim())) throw new TokenEndpointError('invalid_grant', INVALID_CODE);
		};
		const record = pending.record;
		const mismatch = await codeBindingError(record, parsed);
		if (mismatch) {
			// Preserve the single attempt for a mismatched client, redirect or verifier.
			await claimGrant();
			throw new TokenEndpointError('invalid_grant', mismatch);
		}

		const response = await mintAccessToken(c, env, {
			subject: record.subject ?? 'owner',
			tier: record.tier ?? 'owner',
			clientId: parsed.client_id,
			entitlementGeneration: record.entitlementGeneration,
			entitlementExpiresAt: record.entitlementExpiresAt,
			scope: record.scope ?? 'mcp',
			claimGrant: async (tokenVersion) => {
				await claimGrant();
				return startRenewal(c, record, tokenVersion);
			},
		});
		// Only the successful redemption refreshes a DCR registration. CIMD uses a separate cache.
		if (response.ok && !isCimdClientId(parsed.client_id)) await refreshClientTtl(kv, parsed.client_id, kvEnvelopeKey);
		return response;
	} catch (error) {
		return tokenErrorResponse(c, error);
	}
}

// ─── RFC 7523 jwt-bearer grant (Enterprise Managed Auth) ────────────────────

/** What a validated ID-JAG authorizes: the tenant, the requesting client and the subject's digest. */
interface AcceptedIdJag {
	tenant: EmaTenantRecord;
	/** The validated record's own epoch: the token's `tep`. Any revoke stored after that read moved the epoch, so it kills the token. */
	tenantEpoch: number;
	clientId: string;
	subjectHash: string;
	/** A resource was requested or claimed (and validated), so the response echoes it. */
	resourceGranted: boolean;
	/** Burns the assertion's one-time jti. The mint calls it as its last fallible step: a replay throws invalid_grant, a state outage the 503. */
	claimAssertion: () => Promise<void>;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** One base64url JSON-object segment of a compact JWS, or null for anything else. */
function decodeJsonSegment(segment: string): Record<string, unknown> | null {
	const bytes = base64UrlDecodeSafe(segment);
	try {
		const value: unknown = bytes ? JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(bytes)) : null;
		return isPlainObject(value) ? value : null;
	} catch {
		return null;
	}
}

function parseJwtBearerRequest(body: Record<string, string>): JwtBearerTokenRequest {
	const parsed = JwtBearerTokenRequestSchema.safeParse(body);
	if (!parsed.success) throw new TokenEndpointError('invalid_request', 'Request body failed validation');
	return parsed.data;
}

/**
 * The claims of a compact JWS whose header declares `typ: oauth-id-jag+jwt`, decoded WITHOUT
 * verifying the signature. Exactly two of them are read unverified, for routing only: `iss`
 * picks the tenant (and so the JWKS and client allowlist), and `client_id` rejects a mismatched
 * request before any JWKS fetch. validateIdJagClaims asserts both again on the verified payload;
 * no other claim is read from here. (claimedIssuerBucket separately reads `iss` unverified, only to
 * choose a rate-limit bucket.)
 */
function decodeIdJagUnverified(assertion: string): Record<string, unknown> {
	const parts = assertion.split('.');
	const header = parts.length === 3 ? decodeJsonSegment(parts[0]) : null;
	if (header?.typ !== ID_JAG_TYP) throw new TokenEndpointError('invalid_grant', 'Assertion must be a JWT of type oauth-id-jag+jwt');
	const claims = decodeJsonSegment(parts[1]);
	if (!claims) throw new TokenEndpointError('invalid_grant', 'Assertion must be a JWT of type oauth-id-jag+jwt');
	return claims;
}

/** A tenant lookup that cannot be read is an outage (503), never an untrusted issuer. */
async function lookupEmaTenant(registry: EmaRegistry, issuer: string): Promise<EmaTenantRecord | null> {
	try {
		return await getEmaTenantByIssuer(registry, issuer);
	} catch {
		throw new StrongStateUnavailableError('ema tenant lookup');
	}
}

/**
 * The active (enabled, approved, in-entitlement) tenant that allowlists `iss`, read as ONE registry record:
 * the assertion is validated against that record (jwks_uri, client allowlist, expiry) and the token stamped
 * with its epoch. Looked up before the signature, so an unregistered issuer fails closed.
 */
async function resolveTrustedTenant(registry: EmaRegistry, iss: unknown, now: number): Promise<EmaTenantRecord> {
	const tenant = typeof iss === 'string' ? await lookupEmaTenant(registry, iss) : null;
	// Unknown, disabled, pending and lapsed tenants are indistinguishable to the caller (same code, same text).
	if (!tenant || !isTenantActive(tenant, now)) {
		throw new TokenEndpointError('invalid_grant', TENANT_NOT_ACCEPTED);
	}
	return tenant;
}

/** The requesting client must be allowlisted by the tenant AND resolve (registered or CIMD). */
async function assertClientAllowed(kv: KVNamespace, tenant: EmaTenantRecord, clientId: string, kvEnvelopeKey?: Uint8Array): Promise<void> {
	const allowed = tenant.allowed_client_ids.includes(clientId) && (await resolveClient(kv, clientId, kvEnvelopeKey)) !== null;
	if (!allowed) throw new TokenEndpointError('invalid_client', 'Client is not authorized for this issuer');
}

function verifyIdJag(assertion: string, jwks: JsonWebKeySet): Promise<{ claims: Record<string, unknown> }> {
	return verifyJwsWithJwks(assertion, { jwks, allowedAlgs: ID_JAG_ALLOWED_ALGS, expectedTyp: ID_JAG_TYP });
}

/**
 * Verify against the tenant JWKS, refetching it ONCE when no key matched (IdP key rotation).
 * The first fetch stays outside the retry so a fetch failure is not followed by a pointless
 * forced refetch; getJwksCached throttles forced refetches to one per URI per 60s.
 */
async function verifyWithJwksRefresh(kv: KVNamespace, jwksUri: string, assertion: string): Promise<Record<string, unknown>> {
	const jwks = await getJwksCached(kv, jwksUri);
	try {
		return (await verifyIdJag(assertion, jwks)).claims;
	} catch (error) {
		if (!(error instanceof AssertionVerifyError) || error.code !== 'no_key') throw error;
	}
	return (await verifyIdJag(assertion, await getJwksCached(kv, jwksUri, { forceRefresh: true }))).claims;
}

/** Log a tenant JWKS that could not be fetched (tenant and failure class, never the URL or body) and build its retryable 503. */
function jwksUnavailable(tenantId: string, error: JwksFetchError): TokenEndpointError {
	logEvent({
		timestamp: new Date().toISOString(),
		severity: 'warn',
		category: 'oauth',
		result: 'ema_jwks_unavailable',
		error: error.message,
		details: { emaTenant: tenantId },
	});
	return new TokenEndpointError('temporarily_unavailable', 'Issuer signing keys are unavailable', 503);
}

/**
 * Verified claims. A JWKS that cannot be fetched (IdP outage, a jwks_uri blocked by policy, an
 * unusable body) is an outage, not a forged assertion: 503 temporarily_unavailable plus one log
 * line. A failed forced refetch serves the cached set, so it only lands here when nothing is
 * cached. Every other signature or key failure, including a kid that is still absent after a
 * successful fetch and refetch, is invalid_grant.
 */
async function verifyIdJagSignature(kv: KVNamespace, tenant: EmaTenantRecord, assertion: string): Promise<Record<string, unknown>> {
	try {
		return await verifyWithJwksRefresh(kv, tenant.jwks_uri, assertion);
	} catch (error) {
		if (error instanceof JwksFetchError) throw jwksUnavailable(tenant.tenant_id, error);
		if (error instanceof AssertionVerifyError) throw new TokenEndpointError('invalid_grant', 'Assertion signature is not valid');
		throw error;
	}
}

/** A string, or an array of EXACTLY one string, equal to `expected` (RFC 7519 §4.1.3 `aud` shape). */
function singleValueEquals(value: unknown, expected: string): boolean {
	const single = Array.isArray(value) && value.length === 1 ? value[0] : value;
	return single === expected;
}

/** A string, or a one-element array holding one, naming `mcpResource` with or without ONE trailing slash. */
function namesMcpResource(value: unknown, mcpResource: string): boolean {
	return singleValueEquals(value, mcpResource) || singleValueEquals(value, `${mcpResource}/`);
}

function isBoundedString(value: unknown): value is string {
	return typeof value === 'string' && value.length > 0 && value.length <= ID_JAG_MAX_CLAIM_LENGTH;
}

/** exp/iat are integers, exp not past and iat not future (±skew), and the lifetime is at most 1h. */
function isTimeWindowValid(exp: unknown, iat: unknown, now: number): exp is number {
	if (!Number.isSafeInteger(exp) || !Number.isSafeInteger(iat)) return false;
	const [expiresAt, issuedAt] = [exp as number, iat as number];
	const fresh = expiresAt > now - OAUTH_JWT_CLOCK_SKEW_SECONDS && issuedAt <= now + OAUTH_JWT_CLOCK_SKEW_SECONDS;
	return fresh && expiresAt - issuedAt <= ID_JAG_MAX_LIFETIME_SECONDS;
}

/** `nbf`, when present, must be an integer not later than now (+skew); absent is fine. */
function assertNotBefore(nbf: unknown, now: number): void {
	if (nbf === undefined) return;
	if (!Number.isSafeInteger(nbf) || (nbf as number) > now + OAUTH_JWT_CLOCK_SKEW_SECONDS) {
		throw new TokenEndpointError('invalid_grant', 'Assertion is expired or not yet valid');
	}
}

/** The normalized form of an `iss` claim, or null when it is not a usable issuer URL. */
function normalizedIssuerOrNull(iss: unknown): string | null {
	try {
		return typeof iss === 'string' ? normalizeIssuer(iss) : null;
	} catch {
		return null;
	}
}

/** What a verified ID-JAG must match. */
export interface IdJagExpectation {
	/** This server's issuer identifier: the required `aud`. */
	audience: string;
	/** The normalized issuer of the tenant the request was routed to. */
	tenantIssuer: string;
	/** The token request's `client_id`. */
	clientId: string;
}

/** The verified `iss` and `client_id` must be the ones the request was routed by (decodeIdJagUnverified). */
function assertRoutedBy(claims: Record<string, unknown>, expected: IdJagExpectation): void {
	const routed = normalizedIssuerOrNull(claims.iss) === expected.tenantIssuer && claims.client_id === expected.clientId;
	if (!routed) throw new TokenEndpointError('invalid_grant', TENANT_NOT_ACCEPTED);
}

/**
 * Claim checks on the VERIFIED payload: iss and client_id match the routing, audience is our
 * issuer, the time window, and sub/jti shape. Exported for unit testing: a signed payload
 * cannot differ from its own unverified decode, so the routing re-check is unreachable over HTTP.
 */
export function validateIdJagClaims(
	claims: Record<string, unknown>,
	expected: IdJagExpectation,
	now: number,
): { sub: string; jti: string; exp: number } {
	assertRoutedBy(claims, expected);
	const { aud, exp, iat, sub, jti } = claims;
	if (!singleValueEquals(aud, expected.audience)) throw new TokenEndpointError('invalid_grant', 'Assertion audience is not this server');
	if (!isTimeWindowValid(exp, iat, now)) throw new TokenEndpointError('invalid_grant', 'Assertion is expired or not yet valid');
	assertNotBefore(claims.nbf, now);
	if (!isBoundedString(sub) || !isBoundedString(jti)) throw new TokenEndpointError('invalid_grant', 'Assertion sub or jti is invalid');
	return { sub, jti, exp };
}

/**
 * A `resource` (request parameter or assertion claim), when present, must name this server's MCP
 * endpoint, with or without one trailing slash. Returns whether either was present (granted).
 */
function assertResourceBinding(requested: string | undefined, claimed: unknown, mcpResource: string): boolean {
	const requestOk = requested === undefined || namesMcpResource(requested, mcpResource);
	const claimOk = claimed === undefined || namesMcpResource(claimed, mcpResource);
	if (!requestOk || !claimOk) throw new TokenEndpointError('invalid_target', 'Requested resource is not served by this server');
	return requested !== undefined || claimed !== undefined;
}

/** One-time use of each assertion: the issuer-scoped jti is claimed until 30s after it expires. */
async function claimAssertionOnce(issuer: string, jti: string, exp: number, quotaCoordinator?: DurableObjectNamespace<QuotaCoordinator>) {
	const claimed = await claimAssertionJti(issuer, jti, (exp + OAUTH_JWT_CLOCK_SKEW_SECONDS) * 1000, quotaCoordinator);
	if (!claimed) throw new TokenEndpointError('invalid_grant', 'Assertion has already been used');
}

/**
 * Validate an ID-JAG token request in the contract order (each step's failure is final):
 * shape + `typ` → trusted issuer → allowlisted, resolvable client → `client_id` claim →
 * signature (a JWKS outage is a 503) → verified iss / client_id / aud / time window / sub / jti →
 * resource → one-time jti. The jti is claimed LAST, by the returned `claimAssertion` after the mint's own
 * fallible reads: a 503 or mint failure before it leaves the assertion reusable, a successful mint burns it.
 */
async function acceptIdJag(
	c: Context<AppEnv>,
	body: Record<string, string>,
	kv: KVNamespace,
	kvEnvelopeKey?: Uint8Array,
): Promise<AcceptedIdJag> {
	const request = parseJwtBearerRequest(body);
	// Resolved first so a request on a non-canonical Host fails before any outbound fetch.
	const issuer = requireStrictIssuer(c.req.url, c.env.OAUTH_ISSUER);
	const now = Math.floor(Date.now() / 1000);
	const unverified = decodeIdJagUnverified(request.assertion);
	// Read before the jti is claimed, so an unreadable registry is a 503 that leaves the assertion reusable.
	const tenant = await resolveTrustedTenant({ coordinator: c.env.QUOTA_COORDINATOR, kv, kvEnvelopeKey }, unverified.iss, now);
	await assertClientAllowed(kv, tenant, request.client_id, kvEnvelopeKey);
	if (unverified.client_id !== request.client_id) throw new TokenEndpointError('invalid_grant', 'Assertion client_id does not match');
	const claims = await verifyIdJagSignature(kv, tenant, request.assertion);
	const expected: IdJagExpectation = { audience: issuer, tenantIssuer: tenant.issuer, clientId: request.client_id };
	const { sub, jti, exp } = validateIdJagClaims(claims, expected, now);
	const resourceGranted = assertResourceBinding(request.resource, claims.resource, `${issuer}/mcp`);
	return {
		tenant,
		tenantEpoch: tenantEpoch(tenant),
		clientId: request.client_id,
		subjectHash: await sha256Hex(sub),
		resourceGranted,
		claimAssertion: () => claimAssertionOnce(tenant.issuer, jti, exp, c.env.QUOTA_COORDINATOR),
	};
}

/** The normalized `iss` of an assertion payload read WITHOUT verification (cheap, no fetch), or a fixed bucket label. */
function claimedIssuerBucket(assertion: string | undefined): string {
	const payload = assertion?.split('.')[1];
	return normalizedIssuerOrNull(payload ? decodeJsonSegment(payload)?.iss : undefined) ?? UNUSABLE_ISSUER_BUCKET;
}

/**
 * The (IP, claimed issuer) bucket of a jwt-bearer exchange from a KNOWN client IP; the per-IP
 * ceiling already ran before the body read (readRateLimitedTokenForm). The bucket key is a digest
 * so an attacker-chosen `iss` cannot shape a KV key. Returns the 429/503 response, or null to proceed.
 */
async function consumeJwtBearerIssuerLimit(c: Context<AppEnv>, assertion: string | undefined, ip: string): Promise<Response | null> {
	const bucket = await sha256Hex(`${ip}|${claimedIssuerBucket(assertion)}`);
	return rateLimitResponse(c, await tokenRateLimit(c, 'jwtb-iss', bucket, JWT_BEARER_ISSUER_RATE_LIMIT));
}

/** Host of a URL-shaped (CIMD) client_id for logs; an opaque DCR id is not logged. */
function clientIdHost(clientId: string): string {
	try {
		return new URL(clientId).host;
	} catch {
		return 'opaque';
	}
}

/**
 * RFC 7523 jwt-bearer grant carrying an Identity Assertion JWT Authorization Grant (ID-JAG)
 * from an Enterprise Managed Auth tenant's IdP. Validation order and error codes are pinned by
 * acceptIdJag; every response carries `Cache-Control: no-store`. The minted token's subject is
 * `ema:<tenant_id>:<32 hex of sha256(sub)>` at the tenant's tier (never owner), clamped to the
 * tenant entitlement, scope `mcp`, and NO refresh_token — the client re-exchanges a fresh
 * assertion from its IdP instead.
 */
async function handleJwtBearerGrant(
	c: Context<AppEnv>,
	body: Record<string, string>,
	kv: KVNamespace,
	kvEnvelopeKey: Uint8Array | undefined,
	ip: string,
): Promise<Response> {
	if (ip !== 'unknown') {
		const limited = await consumeJwtBearerIssuerLimit(c, body.assertion, ip);
		if (limited) return limited;
	}
	let grant: AcceptedIdJag;
	try {
		grant = await acceptIdJag(c, body, kv, kvEnvelopeKey);
	} catch (error) {
		return tokenErrorResponse(c, error, NO_STORE);
	}
	const { tenant, tenantEpoch, clientId, subjectHash, resourceGranted, claimAssertion } = grant;
	const response = await mintAccessToken(
		c,
		c.env,
		{
			subject: `${EMA_SUBJECT_PREFIX}${tenant.tenant_id}:${subjectHash.slice(0, 32)}`,
			tier: tenant.tier,
			clientId,
			entitlementGeneration: 1,
			entitlementExpiresAt: tenant.entitlement_expires_at,
			tenantEpoch,
			scope: ID_JAG_GRANTED_SCOPE,
			echoResource: resourceGranted,
			claimGrant: claimAssertion,
		},
		NO_STORE,
	);
	if (response.ok) {
		logEvent({
			timestamp: new Date().toISOString(),
			severity: 'info',
			category: 'oauth',
			result: 'ema_token_issued',
			details: { emaTenant: tenant.tenant_id, clientHost: clientIdHost(clientId), subHashPrefix: subjectHash.slice(0, 12) },
		});
	}
	return response;
}
