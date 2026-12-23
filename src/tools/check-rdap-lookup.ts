// SPDX-License-Identifier: BUSL-1.1

/**
 * RDAP Lookup tool — Domain Registration Data.
 * Fetches domain registration data via RDAP (modern WHOIS replacement).
 * Uses only HTTP fetch (no DNS queries).
 */

import { buildCheckResult, createFinding } from '../lib/scoring';
import type { CheckResult, CheckCategory } from '../lib/scoring';
import { safeFetch } from '../lib/safe-fetch';
import { disposeUnreadResponseBody, readBoundedOrNull, readJsonResponseCapped } from '../lib/response-body';
import { getIcannRegistrableDomain, getRegistrableDomain } from '../lib/public-suffix';
import { markUnmeasured } from '../lib/unmeasured-result';
import { FALLBACK_RDAP_SERVERS, IANA_BOOTSTRAP_URL } from './rdap-fallback-servers';
import { MAX_RESPONSE_BYTES as WHOIS_RESPONSE_MAX_BYTES } from '@blackveil/dns-checks/whois';

const CATEGORY = 'rdap' as CheckCategory;

/** Domain lock posture derived from EPP/RDAP status codes (RFC 5731 / RFC 9083). */
export interface LockPosture {
	/** Highest-level posture: registry > registrar > unlocked; unknown when no status reported. */
	level: 'registry-lock' | 'registrar-lock' | 'unlocked' | 'unknown';
	/** Transfer prohibited at client OR server level. */
	transferLocked: boolean;
	/** Delete prohibited at client OR server level. */
	deleteLocked: boolean;
	/** Update prohibited at client OR server level. */
	updateLocked: boolean;
	/** Any server*Prohibited present → registry lock service in effect. */
	registryLevel: boolean;
	/** Any client*Prohibited present → basic registrar lock. */
	registrarLevel: boolean;
}

/**
 * Classify a domain's lock posture from its EPP/RDAP status codes.
 *
 * Handles BOTH value formats seen in the wild: EPP camelCase
 * (`serverTransferProhibited`) and RDAP canonical space-separated lowercase
 * (`server transfer prohibited`, per RFC 8056/9083). Normalizes by lowercasing
 * and stripping all whitespace before matching. Pure; no I/O.
 */
export function deriveLockPosture(eppStatus: readonly string[]): LockPosture {
	const norm = new Set(
		(Array.isArray(eppStatus) ? eppStatus : []).map((s) => String(s).toLowerCase().replace(/\s+/g, '')).filter((s) => s.length > 0),
	);
	const has = (code: string) => norm.has(code);

	const serverTransfer = has('servertransferprohibited');
	const serverDelete = has('serverdeleteprohibited');
	const serverUpdate = has('serverupdateprohibited');
	const clientTransfer = has('clienttransferprohibited');
	const clientDelete = has('clientdeleteprohibited');
	const clientUpdate = has('clientupdateprohibited');

	const registryLevel = serverTransfer || serverDelete || serverUpdate;
	const registrarLevel = clientTransfer || clientDelete || clientUpdate;

	let level: LockPosture['level'];
	if (norm.size === 0) {
		level = 'unknown';
	} else if (serverTransfer) {
		level = 'registry-lock';
	} else if (clientTransfer) {
		level = 'registrar-lock';
	} else {
		level = 'unlocked';
	}

	return {
		level,
		transferLocked: serverTransfer || clientTransfer,
		deleteLocked: serverDelete || clientDelete,
		updateLocked: serverUpdate || clientUpdate,
		registryLevel,
		registrarLevel,
	};
}

/**
 * Wall-clock budget for the synchronous `rdap_lookup` tool path, threaded into
 * the orchestrator as the caller AbortSignal AND as `deadlineMs` so retry
 * sleeps + WHOIS follow-on calls clamp against the remaining budget instead of
 * stacking unbounded `Retry-After` waits (otherwise: 10s fetch + 15s server-
 * controlled Retry-After + 10s retry + 10s WHOIS ≈ 45s, well past the 28s
 * tool-call cap). Kept inside `TOOL_CALL_TIMEOUT_MS` so the tool settles
 * before the outer `Promise.race(__tool_timeout__)` fires.
 */
export const RDAP_LOOKUP_SYNC_BUDGET_MS = 24_000;

/**
 * The fallback table and the IANA bootstrap URL now live in the LEAF module
 * `./rdap-fallback-servers` — it imports nothing, so the out-of-band
 * reconciliation script (`scripts/audits/rdap-fallback-reconcile.ts`) can read
 * the SAME object under plain Node/tsx instead of re-declaring it, which is the
 * one thing that would make the reconciliation worthless. This file's import
 * chain (scoring → sanitize → punycode) is workerd-shaped and will not load
 * there.
 *
 * Re-exported so every existing import site — including
 * `test/rdap-fallback-server-map.spec.ts` — is unchanged.
 */
export { FALLBACK_RDAP_SERVERS };

/** TTL for a successful IANA bootstrap fetch (6h). */
const BOOTSTRAP_TTL_MS = 6 * 60 * 60 * 1000;

/** TTL for a failed bootstrap fetch (10s) — short so transient blips recover quickly. The hardcoded fallback map covers the common-TLD path during the negative-cache window. */
const BOOTSTRAP_FAILURE_TTL_MS = 10 * 1000;

/** Module-level bootstrap state (per isolate lifetime). */
let bootstrapState: { value: Record<string, string>; fetchedAt: number } | null = null;
let bootstrapFailure: { failedAt: number } | null = null;

/** Reset bootstrap cache — exported for test isolation. */
export function _resetBootstrapCache(): void {
	bootstrapState = null;
	bootstrapFailure = null;
}

/** Timeout for all outbound RDAP fetches (ms). */
const RDAP_TIMEOUT_MS = 10_000;
const RDAP_RETRYABLE_HTTP_STATUSES = new Set([429, 503, 504]);
const RDAP_RETRY_MAX_ATTEMPTS = 2;
const RDAP_RETRY_DEFAULT_DELAY_MS = 750;
const RDAP_RETRY_MAX_DELAY_MS = 2_000;
const RDAP_BOOTSTRAP_MAX_BODY_BYTES = 2 * 1024 * 1024;
const RDAP_RESPONSE_MAX_BODY_BYTES = 2 * 1024 * 1024;

interface RdapEvent {
	eventAction: string;
	eventDate: string;
}

interface RdapVcardProperty {
	0: string; // property name
	1: Record<string, unknown>; // parameters
	2: string; // type
	3: unknown; // value
}

interface RdapEntity {
	objectClassName?: string;
	roles?: string[];
	publicIds?: Array<{ type?: string; identifier?: string }>;
	vcardArray?: ['vcard', RdapVcardProperty[]];
	entities?: RdapEntity[];
}

interface RdapDomainResponse {
	ldhName?: string;
	status?: string[];
	events?: RdapEvent[];
	entities?: RdapEntity[];
}

/** Did the server send any registration data? Some answer HTTP 200 with an empty or an error object. */
function rdapHasRegistrationData(data: RdapDomainResponse): boolean {
	return [data.entities, data.events, data.status].some((field) => Array.isArray(field) && field.length > 0);
}

/** The first server URL of a bootstrap service entry, or null when the entry is unusable. */
function bootstrapServerUrl(tlds: unknown, urls: unknown): string | null {
	if (!Array.isArray(tlds) || !Array.isArray(urls)) return null;
	return typeof urls[0] === 'string' ? urls[0] : null;
}

function addBootstrapTlds(map: Record<string, string>, tlds: unknown[], serverUrl: string): void {
	for (const tld of tlds) {
		if (typeof tld === 'string') map[tld.toLowerCase()] = serverUrl;
	}
}

/** TLD → server URL map from the bootstrap `services` array; malformed entries are skipped. */
function buildBootstrapMap(services: [string[], string[]][] | undefined): Record<string, string> {
	const map: Record<string, string> = {};
	if (!Array.isArray(services)) return map;
	for (const [tlds, urls] of services) {
		const serverUrl = bootstrapServerUrl(tlds, urls);
		if (serverUrl !== null) addBootstrapTlds(map, tlds, serverUrl);
	}
	return map;
}

/** A still-fresh cached bootstrap success or failure, or null when IANA must be fetched. */
function cachedBootstrapResult(now: number): { map: Record<string, string>; failed: boolean } | null {
	if (bootstrapState && now - bootstrapState.fetchedAt < BOOTSTRAP_TTL_MS) {
		return { map: bootstrapState.value, failed: false };
	}
	if (bootstrapFailure && now - bootstrapFailure.failedAt < BOOTSTRAP_FAILURE_TTL_MS) {
		return { map: {}, failed: true };
	}
	return null;
}

/** Fetches and parses the IANA bootstrap file; null when the registry was not read (non-2xx, unparseable or over-cap). */
async function fetchBootstrapMap(): Promise<Record<string, string> | null> {
	const resp = await fetch(IANA_BOOTSTRAP_URL, {
		redirect: 'manual',
		signal: AbortSignal.timeout(RDAP_TIMEOUT_MS),
		headers: { Accept: 'application/json' },
	});
	if (!resp.ok) {
		await disposeUnreadResponseBody(resp);
		return null;
	}

	const data = await readJsonResponseCapped<{ services?: [string[], string[]][] }>(resp, RDAP_BOOTSTRAP_MAX_BODY_BYTES);
	return data === null ? null : buildBootstrapMap(data.services);
}

/**
 * Fetch and parse the IANA RDAP bootstrap file. Caches the result for
 * BOOTSTRAP_TTL_MS on success, BOOTSTRAP_FAILURE_TTL_MS on failure (so we don't
 * hammer IANA during an outage but recover quickly once it returns).
 * Returns a TLD → RDAP server URL map alongside whether that map is AUTHORITATIVE.
 *
 * #982 — an empty map alone cannot distinguish "IANA says this TLD has no RDAP server" from
 * "we never read IANA". Both used to yield `{}`, and the caller then asserted the former
 * about the registry, on no measurement, for an hour. `failed: true` marks every path where
 * the registry was not read: a cached recent failure, a non-2xx, an unparseable or over-cap
 * body, and any throw (including the fetch timeout).
 */
async function fetchBootstrap(): Promise<{ map: Record<string, string>; failed: boolean }> {
	const cached = cachedBootstrapResult(Date.now());
	if (cached) return cached;
	try {
		const map = await fetchBootstrapMap();
		if (map === null) {
			bootstrapFailure = { failedAt: Date.now() };
			return { map: {}, failed: true };
		}
		bootstrapState = { value: map, fetchedAt: Date.now() };
		bootstrapFailure = null;
		return { map, failed: false };
	} catch {
		bootstrapFailure = { failedAt: Date.now() };
		return { map: {}, failed: true };
	}
}

/**
 * Resolve the RDAP server URL for a given TLD.
 * Tries IANA bootstrap first, then hardcoded fallbacks.
 *
 * `bootstrapUnavailable` is true only when the answer is a non-answer: the bootstrap registry
 * could not be read AND no hardcoded fallback covered the TLD. With a fallback hit, or with a
 * registry we did read, the `null` is a real "this TLD has no RDAP server" (#982).
 */
async function resolveRdapServer(tld: string): Promise<{ url: string | null; bootstrapUnavailable: boolean }> {
	const normalizedTld = tld.toLowerCase();

	// Try bootstrap
	const bootstrap = await fetchBootstrap();
	const fromBootstrap = bootstrap.map[normalizedTld];
	if (fromBootstrap) return { url: fromBootstrap, bootstrapUnavailable: false };

	// Fallback to hardcoded map
	const fallback = FALLBACK_RDAP_SERVERS[normalizedTld] ?? null;
	return { url: fallback, bootstrapUnavailable: bootstrap.failed && fallback === null };
}

/** Extract the full name from a vCard array for a given role. */
function extractVcardName(entity: RdapEntity): string | null {
	if (!entity.vcardArray || entity.vcardArray[0] !== 'vcard') return null;
	const properties = entity.vcardArray[1];
	if (!Array.isArray(properties)) return null;

	for (const prop of properties) {
		if (Array.isArray(prop) && prop[0] === 'fn' && typeof prop[3] === 'string') {
			return prop[3];
		}
	}
	for (const prop of properties) {
		if (!Array.isArray(prop) || prop[0] !== 'org') continue;
		const value = prop[3];
		if (typeof value === 'string' && value.trim().length > 0) return value.trim();
		if (Array.isArray(value)) {
			const joined = value.filter((item): item is string => typeof item === 'string' && item.trim().length > 0).join(' ');
			if (joined.length > 0) return joined;
		}
	}
	return null;
}

/**
 * Extract the registrant organisation from a parsed RDAP domain response and
 * normalise it for cross-domain equality comparison (lowercase, collapsed
 * whitespace). Returns `null` when there's no registrant entity or no usable
 * name/org field. Exported so the lookalike check can reuse the exact same
 * entity-parsing logic for same-entity (shared-registrant) detection without
 * duplicating the vCard traversal.
 *
 * Accepts `unknown` so callers parsing a lightweight RDAP fetch (no shared
 * type) can pass the raw JSON; non-conforming shapes fall through to `null`.
 */
export function extractRegistrantOrg(rdapData: unknown): string | null {
	if (typeof rdapData !== 'object' || rdapData === null) return null;
	const entities = (rdapData as { entities?: unknown }).entities;
	if (!Array.isArray(entities)) return null;
	const registrant = findEntityByRole(entities as RdapEntity[], 'registrant');
	if (!registrant) return null;
	const raw = extractVcardName(registrant);
	return normalizeRegistrantOrg(raw);
}

/**
 * Normalise a registrant org string for equality comparison: trim, lowercase,
 * and collapse internal whitespace. Returns `null` for empty / whitespace-only
 * input. Exported for direct unit testing of the comparison contract.
 */
export function normalizeRegistrantOrg(value: string | null | undefined): string | null {
	if (typeof value !== 'string') return null;
	const normalized = value.trim().toLowerCase().replace(/\s+/g, ' ');
	return normalized.length > 0 ? normalized : null;
}

/**
 * Substrings that, when present in a NORMALISED registrant-org string, mean the
 * field carries no identity information — a privacy/proxy service placeholder,
 * a redaction marker, or a generic filler.
 *
 * WHY THIS EXISTS (Task 7b fix round 1, review finding F1). The registrant org
 * is free text the registrant TYPES; RDAP does not verify it, and no part of
 * the parse path (`extractVcardName` → `normalizeRegistrantOrg`) filters
 * redaction. Two consequences make it unsafe to treat equality as an identity
 * signal:
 *   (a) FORGERY — anyone can type the target's org name into one registrar form
 *       field and manufacture a "match";
 *   (b) COLLISION (the bigger problem, and zero-effort) — a large fraction of
 *       real registrations sit behind the same handful of privacy services, so
 *       seed and candidate normalise EQUAL for reasons that say nothing about
 *       who owns either domain.
 *
 * Matching is substring-on-normalised (already lowercased and
 * whitespace-collapsed by {@link normalizeRegistrantOrg}). The generic tokens
 * subsume the named services listed after them — the named entries are kept for
 * documentation value, so a reader can see which real-world strings motivated
 * the list.
 */
export const REDACTED_REGISTRANT_ORG_TOKENS: readonly string[] = [
	// Generic redaction / privacy-proxy vocabulary.
	'redacted',
	'privacy',
	'whois',
	'proxy',
	'withheld',
	'not disclosed',
	'non-public',
	'data protected',
	'gdpr',
	'masked',
	'masking',
	'anonym',
	'identity protect',
	'registration private',
	// Named services (redundant with the tokens above; retained as documentation).
	'domains by proxy',
	'perfect privacy',
	'contact privacy',
	'withheld for privacy',
	'privacyguardian',
	'namecheap inc', // resells "WhoisGuard"-style masking under its own name
];

/**
 * Normalised registrant-org strings that are present but carry no identity —
 * filler a registrar or registrant left in the field. Exact-match (not
 * substring) so a real organisation whose name merely CONTAINS one of these
 * words is unaffected.
 */
const GENERIC_REGISTRANT_ORG_VALUES: ReadonlySet<string> = new Set([
	'',
	'-',
	'.',
	'n/a',
	'na',
	'none',
	'null',
	'nil',
	'unknown',
	'not applicable',
	'not available',
	'private',
	'registrant',
	'domain administrator',
	'domain admin',
	'individual',
	'personal',
]);

/**
 * True when a normalised registrant-org string must NOT be used as a
 * same-entity signal — it is absent, a privacy-proxy/redaction placeholder, or
 * generic filler. See {@link REDACTED_REGISTRANT_ORG_TOKENS} for the rationale.
 *
 * Callers MUST gate every use of a registrant-org match behind this predicate,
 * on BOTH sides of the comparison.
 */
export function isRedactedRegistrantOrg(normalizedOrg: string | null | undefined): boolean {
	if (typeof normalizedOrg !== 'string') return true;
	const value = normalizedOrg.trim().toLowerCase().replace(/\s+/g, ' ');
	if (GENERIC_REGISTRANT_ORG_VALUES.has(value)) return true;
	return REDACTED_REGISTRANT_ORG_TOKENS.some((token) => value.includes(token));
}

/** Extract country from a vCard adr property. */
function extractVcardCountry(entity: RdapEntity): string | null {
	if (!entity.vcardArray || entity.vcardArray[0] !== 'vcard') return null;
	const properties = entity.vcardArray[1];
	if (!Array.isArray(properties)) return null;

	for (const prop of properties) {
		if (Array.isArray(prop) && prop[0] === 'adr') {
			const value = prop[3];
			if (Array.isArray(value) && value.length > 0) {
				const country = value[value.length - 1];
				return typeof country === 'string' && country.length > 0 ? country : null;
			}
		}
	}
	return null;
}

/** Find an entity with the given role. Searches top-level and nested entities. */
export function findEntityByRole(entities: RdapEntity[] | undefined, role: string): RdapEntity | null {
	if (!Array.isArray(entities)) return null;
	for (const entity of entities) {
		if (Array.isArray(entity.roles) && entity.roles.includes(role)) {
			return entity;
		}
		// Search nested entities
		if (Array.isArray(entity.entities)) {
			const nested = findEntityByRole(entity.entities, role);
			if (nested) return nested;
		}
	}
	return null;
}

function extractRegistrarIanaId(entity: RdapEntity | null): string | null {
	if (!entity || !Array.isArray(entity.publicIds)) return null;
	for (const publicId of entity.publicIds) {
		if (
			typeof publicId.type === 'string' &&
			/^IANA Registrar ID$/i.test(publicId.type.trim()) &&
			typeof publicId.identifier === 'string' &&
			publicId.identifier.trim().length > 0
		) {
			return publicId.identifier.trim();
		}
	}
	return null;
}

function findEntityByRegistrarIanaId(entities: RdapEntity[] | undefined): RdapEntity | null {
	if (!Array.isArray(entities)) return null;
	for (const entity of entities) {
		if (extractRegistrarIanaId(entity)) return entity;
		if (Array.isArray(entity.entities)) {
			const nested = findEntityByRegistrarIanaId(entity.entities);
			if (nested) return nested;
		}
	}
	return null;
}

/**
 * Parse an HTTP `Retry-After` header into a sleep duration (ms), clamped both
 * by the orchestrator's internal `RDAP_RETRY_MAX_DELAY_MS` ceiling AND by the
 * remaining tool-call budget if `remainingBudgetMs` is supplied. The header
 * value is server-controlled — a misbehaving (or DoS-adversarial) RDAP server
 * can ship `Retry-After: 60`, which would otherwise eat the whole sync budget
 * on a single retry. Returning `0` here tells the caller to skip the sleep
 * and short-circuit retry attempts (the budget is exhausted anyway).
 */
function parseRetryAfterMs(value: string | null, remainingBudgetMs?: number): number {
	// If the caller passes a budget and it's already exhausted, don't sleep —
	// the next loop iteration would just abort on the composed signal anyway,
	// burning the entire `Retry-After` wait for nothing.
	if (typeof remainingBudgetMs === 'number' && remainingBudgetMs <= 0) return 0;

	const ceiling =
		typeof remainingBudgetMs === 'number' ? Math.max(0, Math.min(RDAP_RETRY_MAX_DELAY_MS, remainingBudgetMs)) : RDAP_RETRY_MAX_DELAY_MS;

	if (!value) return Math.min(RDAP_RETRY_DEFAULT_DELAY_MS, ceiling);
	const seconds = Number(value);
	if (Number.isFinite(seconds) && seconds >= 0) {
		return Math.min(seconds * 1000, ceiling);
	}
	const dateMs = Date.parse(value);
	if (Number.isFinite(dateMs)) {
		return Math.min(Math.max(dateMs - Date.now(), 0), ceiling);
	}
	return Math.min(RDAP_RETRY_DEFAULT_DELAY_MS, ceiling);
}

async function sleep(ms: number, signal?: AbortSignal): Promise<void> {
	if (ms <= 0) return;
	await new Promise<void>((resolve, reject) => {
		const timeout = setTimeout(resolve, ms);
		const onAbort = () => {
			clearTimeout(timeout);
			reject(signal?.reason instanceof Error ? signal.reason : new Error('aborted'));
		};
		if (signal?.aborted) {
			onAbort();
			return;
		}
		signal?.addEventListener('abort', onAbort, { once: true });
	});
}

async function fetchRdapResponse(rdapUrl: string, callerSignal?: AbortSignal, deadlineMs?: number): Promise<Response> {
	// The RDAP server host is derived from the network-sourced IANA bootstrap
	// registry, so it is NOT a statically-trusted destination — route through
	// safeFetch so validateOutboundUrl() re-validates the host (SSRF gate). One
	// init builder is shared by the retry loop and the terminal fallback so the
	// request options can't drift apart.
	const remainingBudget = () => (typeof deadlineMs === 'number' ? deadlineMs - Date.now() : undefined);
	const rdapFetch = (): Promise<Response> =>
		safeFetch(rdapUrl, {
			redirect: 'manual',
			signal: composeFetchSignal(callerSignal, remainingBudget()),
			headers: { Accept: 'application/rdap+json, application/json' },
		});
	let lastResponse: Response | null = null;
	for (let attempt = 1; attempt <= RDAP_RETRY_MAX_ATTEMPTS; attempt++) {
		const resp = await rdapFetch();
		if (resp.ok || !RDAP_RETRYABLE_HTTP_STATUSES.has(resp.status) || attempt === RDAP_RETRY_MAX_ATTEMPTS) {
			return resp;
		}
		lastResponse = resp;
		await disposeUnreadResponseBody(resp);
		// Clamp the `Retry-After` sleep against the remaining sync budget so a
		// server-controlled header can't blow past the tool-call cap. If the
		// budget is already exhausted, skip the sleep AND the next attempt —
		// the composed signal would just abort the retry fetch anyway.
		const postFetchRemaining = remainingBudget();
		const sleepMs = parseRetryAfterMs(resp.headers.get('Retry-After'), postFetchRemaining);
		if (typeof postFetchRemaining === 'number' && postFetchRemaining <= 0) {
			return resp;
		}
		await sleep(sleepMs, callerSignal);
	}
	// Defensive terminal (only reachable if RDAP_RETRY_MAX_ATTEMPTS < 1): the
	// loop above always returns on its final attempt.
	return lastResponse ?? rdapFetch();
}

/** Find an event by action name. */
function findEvent(events: RdapEvent[] | undefined, action: string): RdapEvent | null {
	if (!Array.isArray(events)) return null;
	return events.find((e) => e.eventAction === action) ?? null;
}

/** Minimal Fetcher shape — matches Cloudflare service binding. */
interface FetcherLike {
	fetch(input: RequestInfo, init?: RequestInit): Promise<Response>;
}

import { z } from 'zod';
import { parseWhoisResponse } from '@blackveil/dns-checks/whois';

/**
 * Failure tokens the bv-whois shim emits on `source: 'error'`
 * (`packages/bv-whois/src/lookup.ts` → `WhoisFailureReason`). Closed enum on
 * purpose: the token is echoed into finding `detail`/metadata, so an unlisted
 * value degrades to the opaque `whois_error` rather than being echoed.
 */
const WhoisShimFailureReasonSchema = z.enum(['invalid_domain', 'no_whois_server', 'timeout', 'connect_error', 'unrecognised_response']);

const WhoisFallbackPayloadSchema = z.object({
	registrar: z.string().max(256).nullable(),
	registrarIanaId: z.string().max(64).nullable().optional(),
	// Registration details surfaced by the bv-whois shim (3.32.0+) — optional so
	// an older shim that omits them still Zod-validates; missing = simply absent.
	creationDate: z.string().max(64).nullable().optional(),
	updatedDate: z.string().max(64).nullable().optional(),
	expiryDate: z.string().max(64).nullable().optional(),
	registrantOrg: z.string().max(256).nullable().optional(),
	// `null` = the shim never read a registrant record (#931).
	registrantPrivacy: z.boolean().nullable().optional(),
	source: z.enum(['whois', 'redacted', 'notfound', 'error']),
	// Optional so pre-#931 shims (no token) and unknown tokens both fall back to
	// `whois_error`; `.catch(undefined)` keeps a bad token from failing the whole
	// payload (which would itself read as a transport error).
	failureReason: WhoisShimFailureReasonSchema.optional().catch(undefined),
});
type WhoisFallbackPayload = z.infer<typeof WhoisFallbackPayloadSchema>;

function parseStructuredWhoisPayload(body: string): WhoisFallbackPayload | null {
	const trimmed = body.trim();
	if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) return null;
	try {
		const parsed = WhoisFallbackPayloadSchema.safeParse(JSON.parse(trimmed));
		return parsed.success ? parsed.data : { registrar: null, source: 'error' };
	} catch {
		return { registrar: null, source: 'error' };
	}
}

/**
 * Parse a raw (non-JSON) WHOIS body via the shared `@blackveil/dns-checks/whois`
 * core so the fallback text path surfaces the SAME registrar + date + privacy
 * fidelity as the structured shim payload. Returns null when nothing usable is
 * found (caller treats that as a soft error).
 */
function parseRawWhoisBody(body: string): WhoisFallbackPayload | null {
	const parsed = parseWhoisResponse(body);
	const hasData = Boolean(parsed.registrar || parsed.creationDate || parsed.updatedDate || parsed.expiryDate);
	if (!hasData) return null;
	return {
		registrar: parsed.registrar,
		registrarIanaId: parsed.registrarIanaId ?? null,
		creationDate: parsed.creationDate,
		updatedDate: parsed.updatedDate,
		expiryDate: parsed.expiryDate,
		registrantOrg: parsed.registrantOrg,
		registrantPrivacy: parsed.registrantPrivacy,
		source: 'whois',
	};
}

/**
 * Normalise a raw WHOIS date to ISO where parseable; keep the raw string when
 * not. Returns a display form (date-only, matching the RDAP success path) plus
 * the machine value for metadata. `null` for empty/absent input.
 */
function normalizeWhoisDate(raw: string | null | undefined): { value: string; display: string } | null {
	if (typeof raw !== 'string') return null;
	const trimmed = raw.trim();
	if (trimmed.length === 0) return null;
	const ms = Date.parse(trimmed);
	if (Number.isFinite(ms)) {
		const iso = new Date(ms).toISOString();
		return { value: iso, display: iso.split('T')[0] };
	}
	return { value: trimmed, display: trimmed };
}

/** True when the WHOIS fallback yielded any registration detail worth surfacing. */
function whoisHasRegistrationData(w: WhoisFallbackPayload | null): boolean {
	return Boolean(w && (w.registrar || w.creationDate || w.updatedDate || w.expiryDate));
}

/**
 * Call the bv-whois shim Worker via service binding. Returns the structured
 * result, or { registrar: null, source: 'error' } on any failure (fail-soft).
 */
async function fetchWhoisRegistrar(
	domain: string,
	binding: FetcherLike | undefined,
	signal?: AbortSignal,
	deadlineMs?: number,
): Promise<WhoisFallbackPayload | null> {
	if (!binding) return null;
	// If the orchestrator deadline is already past, don't bother with a follow-on
	// WHOIS call — composeFetchSignal would yield an already-aborted signal and
	// we'd just return `error`. Surface that as a soft-null so the caller picks
	// up the prior RDAP outcome verbatim.
	if (typeof deadlineMs === 'number' && deadlineMs - Date.now() <= 0) {
		return { registrar: null, source: 'error' };
	}
	const remainingBudgetMs = typeof deadlineMs === 'number' ? deadlineMs - Date.now() : undefined;
	try {
		const resp = await binding.fetch('https://bv-whois/lookup', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ domain }),
			signal: composeFetchSignal(signal, remainingBudgetMs),
		});
		if (!resp.ok) {
			await disposeUnreadResponseBody(resp);
			return { registrar: null, source: 'error' };
		}
		const body = await readBoundedOrNull(resp.body, WHOIS_RESPONSE_MAX_BYTES);
		if (body === null) return { registrar: null, source: 'error' };
		const structured = parseStructuredWhoisPayload(body);
		if (structured) return structured;
		// Non-JSON body (a shim that streams raw port-43 text): parse it with the
		// shared core so registrar + dates + privacy still surface.
		const raw = parseRawWhoisBody(body);
		if (raw) return raw;
		return { registrar: null, source: 'error' };
	} catch {
		return { registrar: null, source: 'error' };
	}
}

export type RegistrarSourceTag = 'rdap' | 'whois' | 'redacted' | 'notfound' | 'lookup_failed' | 'unknown';

interface RegistrarOutcome {
	source: RegistrarSourceTag;
	/** Stable token identifying *why* a lookup failed transiently. Set iff source === 'lookup_failed'. */
	failureReason?: string;
}

/**
 * Failure reasons — from EITHER side of the lookup — that describe a TRANSIENT
 * condition. A result carrying one is stamped `partial: true` so the direct
 * `rdap_lookup` registry path (`handlers/tool-registry.ts`, cache predicate `!r.partial`,
 * TTL 3600s) does not pin a flake for an hour as if it were a deterministic
 * answer (#931 review, widened in #943).
 *
 * Deterministic reasons keep today's caching: the concrete WHOIS set
 * (`whois_no_whois_server`, `whois_invalid_domain`, `whois_unrecognised_response`) and every
 * RDAP 4xx (`rdap_http_404` is a real "no such registration", not a flake).
 *
 * Two reasons moved INTO this set in #982:
 *
 * - **Every RDAP 5xx**, not just 503/504. The retry loop honours 429/503/504, but a 500, a
 *   502, or the Cloudflare 52x/530 family a .co registry returns is an origin error — pure
 *   infrastructure, and never a statement about the domain. `isTransientRdapHttpReason`
 *   parses the status out of the token under a strict anchored pattern, so this is still an
 *   exact numeric decision and not a `rdap_http_` prefix match.
 * - **The opaque `whois_error`.** The shim emits it with NO `failureReason` for four
 *   conditions, every one of them transient: a deadline already past, a non-2xx from the
 *   shim, an over-cap body, and any throw including the budget AbortError. Nothing
 *   deterministic reaches it — a shim that knows why it failed sends a concrete token
 *   instead. This also resolves a direct contradiction: `src/lib/registrar-retry.ts` has
 *   always classified the opaque `whois_error` as retryable, so the two surfaces returned
 *   opposite verdicts on one token.
 *
 * Three notes for whoever is tempted to tidy a token back out:
 *
 * 1. `caller_aborted` is a fact about OUR OWN clock, never about the domain.
 *    The synchronous tool path arms `RDAP_LOOKUP_SYNC_BUDGET_MS` (24s) as both
 *    the caller `AbortSignal` and `deadlineMs` (wired in `src/handlers/tool-registry.ts`
 *    at the `rdap_lookup` registry entry), so a slow-but-healthy registry that
 *    overruns our budget produces this reason. Caching that for an hour would
 *    publish our timeout as the registry's answer.
 * 2. No WHOIS-outcome gate is needed here. `reconcileWithWhois()` (below) lets a
 *    deterministic WHOIS answer (`whois` / `redacted` / `notfound`) win outright
 *    and returns an outcome with NO `failureReason`, and
 *    `buildWhoisFallbackFinding()` only writes `registrarFailureReason` when one
 *    is present. So an RDAP-side reason reaches this set ONLY when WHOIS also
 *    failed to answer — a WHOIS-rescued result stays cacheable.
 * 3. `rdap_bootstrap_error` is about the IANA registry, never about the TLD. It is emitted
 *    only when the bootstrap file could not be read AND no hardcoded fallback covered the
 *    TLD — i.e. when "no RDAP server for this TLD" would be a claim we never measured.
 */
const TRANSIENT_FAILURE_REASONS: ReadonlySet<string> = new Set([
	'whois_timeout',
	'whois_connect_error',
	'whois_error',
	'rdap_fetch_error',
	'rdap_bootstrap_error',
	'caller_aborted',
]);

/** Matches exactly `rdap_http_<three digits>`; nothing else may reach the status test. */
const RDAP_HTTP_REASON_PATTERN = /^rdap_http_(\d{3})$/;

/**
 * True for an RDAP HTTP status that describes the SERVER's condition rather than the domain's:
 * 429 (rate limited) and the whole 5xx range. 4xx stays deterministic — a 404 is a real "no
 * such registration" and a 400/403 is a real refusal, both of which are answers.
 */
function isTransientRdapHttpReason(reason: string): boolean {
	const match = RDAP_HTTP_REASON_PATTERN.exec(reason);
	if (!match) return false;
	const status = Number(match[1]);
	return status === 429 || status >= 500;
}

/** True when a failure reason describes a condition that may resolve on its own. */
function isTransientFailureReason(reason: string): boolean {
	return TRANSIENT_FAILURE_REASONS.has(reason) || isTransientRdapHttpReason(reason);
}

/** Build the CheckResult, marking it uncacheable when the registrar lookup failed transiently. */
function finishRdapResult(findings: ReturnType<typeof createFinding>[]): CheckResult {
	const result = buildCheckResult(CATEGORY, findings) as CheckResult;
	const transient = findings.some((f) => {
		const reason = f.metadata?.registrarFailureReason ?? f.metadata?.rdapFailureReason;
		return typeof reason === 'string' && isTransientFailureReason(reason);
	});
	if (transient) result.partial = true;
	// A lookup no source answered is not a clean result: withhold the verdict.
	return markUnmeasured(result);
}

/**
 * Reconcile the RDAP code-path tag (`rdap` / 'lookup_failed' / 'unknown') with the
 * WHOIS shim's reported source. WHOIS deterministic answers (whois / redacted /
 * notfound) always win over an RDAP transient failure — we got an authoritative
 * answer, just from a different source. WHOIS `error` combined with an RDAP
 * failure carries through as `lookup_failed` (still retryable).
 */
function reconcileWithWhois(rdap: RegistrarOutcome, w: WhoisFallbackPayload | null): RegistrarOutcome {
	if (w?.source === 'whois' && w.registrar) return { source: 'whois' };
	if (w?.source === 'redacted') return { source: 'redacted' };
	if (w?.source === 'notfound') return { source: 'notfound' };
	if (w?.source === 'error') {
		// Prefer the shim's concrete cause (`whois_timeout`, `whois_connect_error`,
		// `whois_no_whois_server`, …) over the opaque `whois_error` (#931) so a
		// consumer can tell an unrouted TLD from a refused socket.
		const failureReason = w.failureReason ? `whois_${w.failureReason}` : 'whois_error';
		return rdap.source === 'lookup_failed' ? rdap : { source: 'lookup_failed', failureReason };
	}
	// w === null (binding absent): RDAP outcome stands.
	return rdap;
}

const MS_PER_DAY = 1000 * 60 * 60 * 24;

/** Whole days from `from` to `to` (both epoch ms or parseable dates); null when either is unreadable. */
function daysBetween(from: string | number, to: string | number): number | null {
	const days = Math.floor((new Date(to).getTime() - new Date(from).getTime()) / MS_PER_DAY);
	return Number.isFinite(days) ? days : null;
}

/**
 * The instant an expiry takes effect. A date reported without a clock time holds until the end
 * of that day (UTC), so a domain expiring today has not passed yet.
 */
function expiryDeadline(raw: string | null | undefined): number | null {
	if (!raw) return null;
	const ms = Date.parse(raw.trim());
	if (!Number.isFinite(ms)) return null;
	return /\d:\d\d/.test(raw) ? ms : ms + MS_PER_DAY - 1;
}

/** Domain age and time to expiry, present only for dates that could be read. */
function registrationAges(creationDate: string | null, expiresAt: number | null) {
	const domainAgeDays = creationDate ? daysBetween(creationDate, Date.now()) : null;
	const daysUntilExpiration = expiresAt !== null ? daysBetween(Date.now(), expiresAt) : null;
	return {
		...(domainAgeDays !== null ? { domainAgeDays } : {}),
		...(daysUntilExpiration !== null ? { daysUntilExpiration } : {}),
	};
}

/** Warnings derived from the registration and expiry dates, whichever source reported them. */
function dateFindings(
	domain: string,
	creationDate: string | null,
	expirationDate: string | null,
	expiresAt: number | null,
	metadata: Record<string, unknown>,
) {
	const { domainAgeDays, daysUntilExpiration } = registrationAges(creationDate, expiresAt);
	const findings: ReturnType<typeof createFinding>[] = [];
	const days = (n: number) => `${n} day${n !== 1 ? 's' : ''}`;

	// Medium: newly registered (< 30 days)
	if (domainAgeDays !== undefined && domainAgeDays < 30) {
		findings.push(
			createFinding(
				CATEGORY,
				'Newly registered domain',
				'medium',
				`${domain} was registered ${days(domainAgeDays)} ago (${creationDate}). Newly registered domains are commonly used for phishing and spam.`,
				metadata,
			),
		);
	}

	if (daysUntilExpiration !== undefined && daysUntilExpiration < 0) {
		findings.push(
			createFinding(
				CATEGORY,
				'Domain registration expired',
				'high',
				`The expiry date for ${domain} passed ${days(-daysUntilExpiration)} ago (${expirationDate}). It may be in a renewal grace period, or the record may not yet show a renewal. A registration that is not renewed can stop resolving and be registered by someone else.`,
				// The expiry date was read, so nothing is missing; the domain's own name must not suggest it.
				{ ...metadata, missingControl: false },
			),
		);
	} else if (daysUntilExpiration !== undefined && daysUntilExpiration <= 30) {
		// Low: expiring within 30 days
		findings.push(
			createFinding(
				CATEGORY,
				'Domain expiring soon',
				'low',
				`${domain} expires ${daysUntilExpiration === 0 ? 'within a day' : `in ${days(daysUntilExpiration)}`} (${expirationDate}). Expired domains can be re-registered by attackers.`,
				metadata,
			),
		);
	}
	return findings;
}

/**
 * A WHOIS date safe to compute with. Day-first and month-first numeric forms cannot be told
 * apart, so they are shown as received and never turned into an age or an expiry warning.
 */
function computableWhoisDate(raw: string | null | undefined): string | null {
	if (typeof raw !== 'string' || /^\s*\d{1,2}[./-]\d{1,2}[./-]\d{4}/.test(raw)) return null;
	return normalizeWhoisDate(raw)?.value ?? null;
}

/**
 * Emit a Registration details finding carrying the WHOIS-sourced registrar
 * (or marking the source as lookup_failed / unknown / redacted / notfound).
 * Used by the RDAP-failure code paths to surface fallback data with provenance.
 */
function buildWhoisFallbackFindings(domain: string, w: WhoisFallbackPayload | null, rdapOutcome: RegistrarOutcome) {
	const outcome = reconcileWithWhois(rdapOutcome, w);
	const registrar = w?.registrar ?? null;
	const registrarIanaId = w?.registrarIanaId ?? null;
	const creation = normalizeWhoisDate(w?.creationDate);
	const updated = normalizeWhoisDate(w?.updatedDate);
	const expiry = normalizeWhoisDate(w?.expiryDate);
	const registrantOrg = w?.registrantOrg ?? null;
	// Fail-open guard (#931): `false` is a MEASUREMENT ("record read, no privacy
	// marker"), so it is only honoured when the shim actually read a record.
	// Absent binding, shim error, or a missing/null field → `null` (unknown).
	// A pre-#931 shim sent a confident `false` on its error path, hence the
	// source gate on top of the type check.
	const registrantPrivacy: boolean | null =
		w && w.source !== 'error' && typeof w.registrantPrivacy === 'boolean' ? w.registrantPrivacy : null;
	const detailParts: string[] = [];
	if (registrar) detailParts.push(`Registrar: ${registrar}`);
	// Registry answered but withholds registrar attribution by policy (DENIC;
	// Punktum dk for registrant-managed .dk — #931). Say so, so the reader does
	// not mistake a bare `Source: redacted` for a lookup that returned nothing.
	else if (outcome.source === 'redacted') detailParts.push('Registrar: withheld by registry');
	if (creation) detailParts.push(`Created: ${creation.display}`);
	if (updated) detailParts.push(`Updated: ${updated.display}`);
	if (expiry) detailParts.push(`Expires: ${expiry.display}`);
	const creationForMaths = computableWhoisDate(w?.creationDate);
	const expiryForMaths = computableWhoisDate(w?.expiryDate);
	const expiresAt = expiryForMaths ? expiryDeadline(w?.expiryDate) : null;
	const ages = registrationAges(creationForMaths, expiresAt);
	if (ages.domainAgeDays !== undefined) detailParts.push(`Age: ${ages.domainAgeDays} days`);
	if (registrantOrg) detailParts.push(`Registrant: ${registrantOrg}`);
	if (registrantPrivacy) detailParts.push('Registrant privacy: enabled');
	detailParts.push(`Source: ${outcome.source}`);
	if (outcome.failureReason) detailParts.push(`Reason: ${outcome.failureReason}`);
	// Only registration data counts as an answer: some registries are reported as `redacted` without
	// being asked, and `notfound` leaves nothing to assess. "Not found" is kept apart from "did not answer".
	const answered = whoisHasRegistrationData(w);
	const notRegistered = !answered && outcome.source === 'notfound';
	const noRecord = notRegistered || rdapOutcome.source === 'unknown' || rdapOutcome.failureReason === 'rdap_http_404';
	const metadata = {
		domain,
		registrar,
		registrarIanaId,
		registrarSource: outcome.source,
		...(outcome.failureReason ? { registrarFailureReason: outcome.failureReason } : {}),
		// Registration details recovered from WHOIS (the #1 OSINT pivot RDAP-failure
		// paths used to drop). Normalised to ISO where parseable, raw otherwise; a
		// missing field is simply absent (fail-soft).
		creationDate: creation?.value ?? null,
		updatedDate: updated?.value ?? null,
		expirationDate: expiry?.value ?? null,
		registrantOrg,
		// `null` = not measured. NEVER a default `false` on a failed lookup (#931).
		registrantPrivacy,
		...ages,
		...(answered ? {} : { [noRecord ? 'upstreamNotFound' : 'upstreamUnavailable']: true }),
		// A withheld registrar answers nothing about a failed RDAP call, so that failure still decides caching.
		...(!answered && !outcome.failureReason && !notRegistered && rdapOutcome.failureReason
			? { rdapFailureReason: rdapOutcome.failureReason }
			: {}),
	};
	return [
		...(notRegistered
			? [
					createFinding(CATEGORY, 'Domain not registered', 'info', `The WHOIS server reports no registration for ${domain}.`, {
						domain,
						missingControl: false,
					}),
				]
			: []),
		createFinding(CATEGORY, 'Registration details', 'info', detailParts.join('. ') + '.', metadata),
		...dateFindings(domain, creationForMaths, expiryForMaths, expiresAt, metadata),
	];
}

export interface RdapCheckOptions {
	/** Service binding to bv-whois shim Worker — enables WHOIS fallback for non-RDAP TLDs. */
	whoisBinding?: FetcherLike;
	/**
	 * Caller AbortSignal — when fired, in-flight RDAP and WHOIS fetches cancel
	 * via composed AbortSignal.any() and a pre-check at the top of the function
	 * short-circuits to a lookup_failed finding. Threaded from the brand-audit
	 * pipeline so deadline aborts actually unwind RDAP work.
	 */
	signal?: AbortSignal;
	/**
	 * Wall-clock deadline (epoch ms) for the synchronous tool path. Used to
	 * clamp `Retry-After` sleeps, per-request fetch timeouts, and the WHOIS
	 * follow-on call against the remaining sync budget. When the handler
	 * threads `AbortSignal.timeout(RDAP_LOOKUP_SYNC_BUDGET_MS)` as the signal,
	 * it should pass `Date.now() + RDAP_LOOKUP_SYNC_BUDGET_MS` here so the
	 * orchestrator can introspect "how much budget is left" — `AbortSignal`
	 * alone can't answer that.
	 */
	deadlineMs?: number;
}

/**
 * Build a fetch signal that aborts on EITHER the per-request timeout OR caller
 * abort. When a `remainingBudgetMs` is supplied, the per-request timeout is
 * clamped to it so a single fetch can't outlive the orchestrator's tool-call
 * budget. A non-positive remaining budget produces an already-aborted signal
 * (the fetch returns immediately, the caller handles it as `caller_aborted`).
 */
function composeFetchSignal(callerSignal: AbortSignal | undefined, remainingBudgetMs?: number): AbortSignal {
	const perRequestMs = typeof remainingBudgetMs === 'number' ? Math.max(0, Math.min(RDAP_TIMEOUT_MS, remainingBudgetMs)) : RDAP_TIMEOUT_MS;
	const timeoutSignal = AbortSignal.timeout(perRequestMs);
	if (!callerSignal) return timeoutSignal;
	return AbortSignal.any([timeoutSignal, callerSignal]);
}

/**
 * Look up registration data for the registered domain behind `domain`: registries hold no
 * record for a subdomain, so `www.example.com` is looked up as `example.com`.
 *
 * A name under a private suffix (`tenant.github.io`) is queried as it stands, because some such
 * suffixes register names; when nothing answers, the result points at the ICANN registered
 * domain instead of attributing that domain's registration to the tenant.
 *
 * @param domain - The domain to look up
 * @param options - Optional fallback bindings
 * @returns CheckResult with registration findings
 */
export async function checkRdapLookup(domain: string, options: RdapCheckOptions = {}): Promise<CheckResult> {
	const name = domain.toLowerCase();
	const target = getRegistrableDomain(name) ?? name;
	const result = await lookupRegistration(target, options);

	const notes: ReturnType<typeof createFinding>[] = [];
	if (target !== name) {
		notes.push(
			createFinding(
				CATEGORY,
				'Looked up the registered domain',
				'info',
				`${name} is a subdomain, so the registration data here is for ${target}.`,
				{ queriedDomain: name, registeredDomain: target },
			),
		);
	}
	const parent = getIcannRegistrableDomain(target);
	if (result.verdictWithheld && parent && parent !== target) {
		notes.push(
			createFinding(
				CATEGORY,
				'Name sits under another registered domain',
				'info',
				`No registration was read for ${target}. It sits under ${parent}; look up ${parent} for that registration.`,
				{ queriedDomain: name, registeredDomain: parent },
			),
		);
	}
	return notes.length > 0 ? { ...result, findings: [...notes, ...result.findings] } : result;
}

/**
 * Look up domain registration data via RDAP, falling back to WHOIS (via the
 * BV_WHOIS service binding) when RDAP can't answer.
 *
 * @param domain - The domain to look up
 * @param options - Optional fallback bindings
 * @returns CheckResult with registration findings
 */
async function lookupRegistration(domain: string, options: RdapCheckOptions): Promise<CheckResult> {
	const findings: ReturnType<typeof createFinding>[] = [];
	const callerSignal = options.signal;
	const deadlineMs = options.deadlineMs;

	// Pre-check: caller signal already aborted → short-circuit to lookup_failed
	// without doing any I/O. Cuts wasted budget when the audit deadline fires
	// between scheduling and execution of this lookup.
	if (callerSignal?.aborted) {
		findings.push(
			createFinding(CATEGORY, 'Registration details', 'info', 'Source: lookup_failed. Reason: caller_aborted.', {
				domain,
				registrar: null,
				registrarIanaId: null,
				registrarSource: 'lookup_failed',
				registrarFailureReason: 'caller_aborted',
				upstreamUnavailable: true,
			}),
		);
		return finishRdapResult(findings);
	}

	// Extract TLD
	const labels = domain.split('.');
	const tld = labels[labels.length - 1];

	// Resolve RDAP server
	const { url: rdapServerUrl, bootstrapUnavailable } = await resolveRdapServer(tld);
	if (!rdapServerUrl) {
		// Two different conditions land here and only one of them is an answer (#982).
		// With the IANA bootstrap registry read, "no RDAP server for this TLD" is
		// deterministic and stays cacheable. With the registry UNREAD and no hardcoded
		// fallback for the TLD, we measured nothing about the TLD at all — so the finding
		// says the lookup failed, and `rdap_bootstrap_error` marks the result uncacheable
		// rather than pinning a network flake for an hour as a claim about a registry.
		// Fetch WHOIS FIRST either way so the primary finding can present WHOIS-sourced
		// registration details instead of a bare "unavailable" when WHOIS answered.
		const whois = await fetchWhoisRegistrar(domain, options.whoisBinding, callerSignal, deadlineMs);
		const hasData = whoisHasRegistrationData(whois);
		findings.push(
			createFinding(
				CATEGORY,
				bootstrapUnavailable ? 'RDAP lookup failed' : 'No RDAP server found',
				'info',
				bootstrapUnavailable
					? hasData
						? `Could not determine an RDAP server for TLD ".${tld}": the IANA bootstrap registry could not be read, so this is not a finding that the TLD has no RDAP server. Registration details sourced from WHOIS instead.`
						: `Could not determine an RDAP server for TLD ".${tld}": the IANA bootstrap registry could not be read. This is not a finding that the TLD has no RDAP server — the lookup did not complete.`
					: hasData
						? `No RDAP server found for TLD ".${tld}"; registration details sourced from WHOIS instead.`
						: `No RDAP server found for TLD ".${tld}". RDAP data unavailable for this domain.`,
				{
					domain,
					tld,
					...(bootstrapUnavailable ? { bootstrapUnavailable: true } : {}),
				},
			),
		);
		findings.push(
			...buildWhoisFallbackFindings(
				domain,
				whois,
				bootstrapUnavailable ? { source: 'lookup_failed', failureReason: 'rdap_bootstrap_error' } : { source: 'unknown' },
			),
		);
		return finishRdapResult(findings);
	}

	// Fetch RDAP domain data
	let rdapData: RdapDomainResponse;
	try {
		const baseUrl = rdapServerUrl.endsWith('/') ? rdapServerUrl : `${rdapServerUrl}/`;
		const rdapUrl = `${baseUrl}domain/${domain}`;
		const resp = await fetchRdapResponse(rdapUrl, callerSignal, deadlineMs);

		if (!resp.ok) {
			await disposeUnreadResponseBody(resp);
			// e.g. .co registries return HTTP 530. Fetch WHOIS first so we present
			// the WHOIS-sourced registration details rather than asserting the data
			// is unavailable when it isn't.
			const whois = await fetchWhoisRegistrar(domain, options.whoisBinding, callerSignal, deadlineMs);
			const hasData = whoisHasRegistrationData(whois);
			findings.push(
				createFinding(
					CATEGORY,
					'RDAP lookup failed',
					'info',
					hasData
						? `RDAP server returned HTTP ${resp.status} for ${domain}; registration details sourced from WHOIS instead.`
						: `RDAP server returned HTTP ${resp.status} for ${domain}. ${resp.status === 404 ? 'The registry reports no record of it, so it may not be registered.' : 'Registration data unavailable.'}`,
					{
						domain,
						httpStatus: resp.status,
					},
				),
			);
			findings.push(...buildWhoisFallbackFindings(domain, whois, { source: 'lookup_failed', failureReason: `rdap_http_${resp.status}` }));
			return finishRdapResult(findings);
		}

		const parsedRdap = await readJsonResponseCapped<RdapDomainResponse>(resp, RDAP_RESPONSE_MAX_BODY_BYTES);
		if (parsedRdap === null) throw new Error('RDAP response was malformed or exceeded the response limit');
		rdapData = parsedRdap;
	} catch (err) {
		const message = err instanceof Error ? err.message : 'Unknown error';
		// Caller-abort during fetch surfaces as a distinct reason so the retry
		// policy can distinguish budget exhaustion from upstream RDAP flake.
		const reason = callerSignal?.aborted ? 'caller_aborted' : 'rdap_fetch_error';
		const whois = await fetchWhoisRegistrar(domain, options.whoisBinding, callerSignal, deadlineMs);
		const hasData = whoisHasRegistrationData(whois);
		findings.push(
			createFinding(
				CATEGORY,
				'RDAP lookup failed',
				'info',
				hasData
					? `RDAP lookup failed for ${domain}: ${message}; registration details sourced from WHOIS instead.`
					: `RDAP lookup failed for ${domain}: ${message}`,
				{
					domain,
					error: message,
				},
			),
		);
		findings.push(...buildWhoisFallbackFindings(domain, whois, { source: 'lookup_failed', failureReason: reason }));
		return finishRdapResult(findings);
	}

	if (!rdapHasRegistrationData(rdapData)) {
		const whois = await fetchWhoisRegistrar(domain, options.whoisBinding, callerSignal, deadlineMs);
		const notFound = (rdapData as { errorCode?: unknown }).errorCode === 404;
		// A failed WHOIS call names the reason, so a timeout is not cached behind an empty RDAP answer. "No such domain" is an answer and is.
		const whoisFailure = whois?.source === 'error' ? reconcileWithWhois({ source: 'unknown' }, whois).failureReason : undefined;
		findings.push(
			createFinding(
				CATEGORY,
				'RDAP lookup failed',
				'info',
				`The RDAP server answered for ${domain} without any registration data${whoisHasRegistrationData(whois) ? '; registration details sourced from WHOIS instead' : ''}.`,
				{ domain },
			),
		);
		findings.push(
			...buildWhoisFallbackFindings(domain, whois, {
				source: 'lookup_failed',
				failureReason: notFound ? 'rdap_http_404' : (whoisFailure ?? 'rdap_no_data'),
			}),
		);
		return finishRdapResult(findings);
	}

	// Parse registrar
	const registrarEntity = findEntityByRole(rdapData.entities, 'registrar');
	let registrarName = registrarEntity ? extractVcardName(registrarEntity) : null;
	let registrarIanaId = extractRegistrarIanaId(registrarEntity);
	if (!registrarName) {
		const publicIdEntity = findEntityByRegistrarIanaId(rdapData.entities);
		registrarName = publicIdEntity ? extractVcardName(publicIdEntity) : null;
		registrarIanaId = extractRegistrarIanaId(publicIdEntity);
	}
	let registrarSource: RegistrarSourceTag = registrarName ? 'rdap' : 'unknown';
	let registrarFailureReason: string | undefined;
	let whoisCreation: string | null = null;
	let whoisExpiry: string | null = null;
	let whoisExpiryRaw: string | null = null;
	if (!registrarName) {
		const whois = await fetchWhoisRegistrar(domain, options.whoisBinding, callerSignal, deadlineMs);
		// Phase 7: this path is the success-side RDAP-rescue branch; keep the
		// unknown→whois reconcile (not lookup_failed) as established in Phase 1.
		// RDAP didn't return a registrar entity — that's a structural miss, not a transient
		// failure. So pass 'unknown' as the RDAP-side outcome (NOT lookup_failed); WHOIS
		// can still elevate to deterministic answer or 'whois_error'.
		const reconciled = reconcileWithWhois({ source: 'unknown' }, whois);
		// #982 — `redacted` is a DETERMINISTIC verdict ("the registry withholds registrar
		// attribution by policy"), and the detail line says exactly that. Rewriting every
		// `lookup_failed` to it turned a WHOIS timeout or an opaque shim error into a policy
		// statement that was never measured, dropped the `failureReason` so the caching
		// chokepoint could not see the flake, and made #935's own `whois_timeout` token inert
		// on this branch. Only a WHOIS failure that is itself deterministic — the registry
		// answered and had nothing to attribute — supports the redaction reading.
		const outcome: RegistrarOutcome =
			reconciled.source === 'lookup_failed' &&
			!(typeof reconciled.failureReason === 'string' && isTransientFailureReason(reconciled.failureReason))
				? { source: 'redacted' }
				: reconciled;
		registrarSource = outcome.source;
		registrarFailureReason = outcome.failureReason;
		if (whois?.registrar) registrarName = whois.registrar;
		if (whois?.registrarIanaId) registrarIanaId = whois.registrarIanaId;
		whoisCreation = computableWhoisDate(whois?.creationDate);
		whoisExpiry = computableWhoisDate(whois?.expiryDate);
		whoisExpiryRaw = whoisExpiry ? (whois?.expiryDate ?? null) : null;
	}

	// Parse registrant
	const registrantEntity = findEntityByRole(rdapData.entities, 'registrant');
	const registrantName = registrantEntity ? extractVcardName(registrantEntity) : null;
	const registrantCountry = registrantEntity ? extractVcardCountry(registrantEntity) : null;

	// Parse events
	const registrationEvent = findEvent(rdapData.events, 'registration');
	const expirationEvent = findEvent(rdapData.events, 'expiration');
	const lastChangedEvent = findEvent(rdapData.events, 'last changed');

	// RDAP dates win; the WHOIS fallback fills only what RDAP left out.
	const creationDate = registrationEvent?.eventDate ?? whoisCreation;
	const expirationDate = expirationEvent?.eventDate ?? whoisExpiry;
	const expiresAt = expiryDeadline(expirationEvent?.eventDate ?? whoisExpiryRaw);
	const ages = registrationAges(creationDate, expiresAt);

	// EPP status
	const eppStatus = Array.isArray(rdapData.status) ? rdapData.status : [];
	const lockPosture = deriveLockPosture(eppStatus);

	// Build metadata
	const metadata: Record<string, unknown> = {
		domain,
		registrar: registrarName,
		registrarIanaId,
		registrarSource,
		...(registrarFailureReason ? { registrarFailureReason } : {}),
		registrant: registrantName,
		registrantCountry,
		creationDate,
		expirationDate,
		lastChanged: lastChangedEvent?.eventDate ?? null,
		eppStatus,
		lockPosture,
		rdapServer: rdapServerUrl,
	};

	Object.assign(metadata, ages);

	// Findings
	findings.push(...dateFindings(domain, creationDate, expirationDate, expiresAt, metadata));

	// Lock posture finding (transfer-driven; at most one). Severities per Spec A:
	// only a genuine gap (unlocked) escalates above info; the registry lock upsell is
	// derived by the sales layer from metadata.lockPosture.level, not from severity.
	if (lockPosture.level === 'unlocked') {
		findings.push(
			createFinding(
				CATEGORY,
				'Domain transfer not locked',
				'medium',
				`${domain} has no transfer-prohibited status at the registrar or registry level. Without a transfer lock the domain is exposed to unauthorized transfer (domain hijacking). Recommend enabling at minimum a registrar transfer lock (clientTransferProhibited).`,
				metadata,
			),
		);
	} else if (lockPosture.level === 'registrar-lock') {
		findings.push(
			createFinding(
				CATEGORY,
				'Registrar lock active (no registry lock)',
				'info',
				`${domain} has a registrar-level transfer lock but no registry-level (server) lock. A registry lock adds out-of-band manual authorization for the strongest protection against unauthorized transfer.`,
				metadata,
			),
		);
	} else if (lockPosture.level === 'registry-lock') {
		findings.push(
			createFinding(
				CATEGORY,
				'Registry lock active',
				'info',
				`${domain} has a registry-level transfer lock (server-prohibited), the strongest standard protection against unauthorized transfer.`,
				metadata,
			),
		);
	}

	// Info: standard registration details (always present)
	const parts: string[] = [];
	if (registrarName) parts.push(`Registrar: ${registrarName}`);
	if (registrantName) parts.push(`Registrant: ${registrantName}`);
	if (registrantCountry) parts.push(`Country: ${registrantCountry}`);
	if (creationDate) parts.push(`Created: ${creationDate.split('T')[0]}`);
	if (expirationDate) parts.push(`Expires: ${expirationDate.split('T')[0]}`);
	if (lastChangedEvent?.eventDate) parts.push(`Updated: ${lastChangedEvent.eventDate.split('T')[0]}`);
	if (eppStatus.length > 0) parts.push(`Status: ${eppStatus.join(', ')}`);
	if (lockPosture.level !== 'unknown') parts.push(`Lock posture: ${lockPosture.level}`);
	if (ages.domainAgeDays !== undefined) parts.push(`Age: ${ages.domainAgeDays} days`);

	findings.push(
		createFinding(
			CATEGORY,
			'Registration details',
			'info',
			parts.length > 0 ? parts.join('. ') + '.' : `RDAP data retrieved for ${domain} but no structured fields found.`,
			metadata,
		),
	);

	return finishRdapResult(findings);
}
