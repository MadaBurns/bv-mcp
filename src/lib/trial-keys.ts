// SPDX-License-Identifier: BUSL-1.1

/**
 * Trial API Key Management
 *
 * Self-contained trial key system stored in the RATE_LIMIT KV namespace
 * under the `trial:` prefix. Keys are crypto-random 64-char hex strings;
 * only their SHA-256 hash is persisted. Trial keys map to an existing
 * tier (default: `developer`) and enforce both time and usage limits.
 *
 * Resolution is integrated into the `resolveTier()` cascade in `tier-auth.ts`:
 * KV tier cache → **trial key lookup** → bv-web service binding → BV_API_KEY.
 */

import type { McpApiKeyTier } from './config';
import { TRIAL_DEFAULT_EXPIRES_DAYS, TRIAL_DEFAULT_MAX_USES, TRIAL_DEFAULT_TIER } from './config';
import { TrialKeyRecordSchema } from '../schemas/auth';
import type { TrialKeyRecord } from '../schemas/auth';
import { sealKv, openKv, isSealed } from './kv-envelope';
import {
	hasMarkerWithCoordinator,
	peekBudgetWithCoordinator,
	reserveBudgetWithCoordinator,
	setMarkerWithCoordinator,
	type QuotaCoordinator,
} from './quota-coordinator';

const TRIAL_KEY_TIERS: ReadonlySet<McpApiKeyTier> = new Set(['free', 'agent', 'developer', 'enterprise', 'partner']);
/** Longer than the maximum trial lifetime; token hashes are never reused. */
const TRIAL_REVOCATION_TTL_MS = 366 * 24 * 60 * 60 * 1000;

function trialRevocationMarkerKey(tokenHash: string): string {
	return `trial-revoked:${tokenHash}`;
}

// ---------------------------------------------------------------------------
// Hashing (mirrors tier-auth.ts pattern)
// ---------------------------------------------------------------------------

/** SHA-256 hex digest of a raw token. */
async function hashToken(token: string): Promise<string> {
	const raw = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(token)));
	return Array.from(raw)
		.map((b) => b.toString(16).padStart(2, '0'))
		.join('');
}

// ---------------------------------------------------------------------------
// Key creation
// ---------------------------------------------------------------------------

export interface CreateTrialKeyOptions {
	label: string;
	tier?: McpApiKeyTier;
	expiresInDays?: number;
	maxUses?: number;
}

export interface CreateTrialKeyResult {
	/** Raw API key — display once. */
	rawKey: string;
	/** SHA-256 hex hash — used for KV lookups. */
	hash: string;
	/** The stored record. */
	record: TrialKeyRecord;
}

/**
 * Generate a trial API key and persist it in KV.
 *
 * Returns the raw key (shown once to admin), its hash, and the stored record.
 * The raw key is never stored — only the hash is persisted.
 */
export async function createTrialKey(
	kv: KVNamespace,
	opts: CreateTrialKeyOptions,
	kvEnvelopeKey?: Uint8Array,
): Promise<CreateTrialKeyResult> {
	const tier = opts.tier ?? TRIAL_DEFAULT_TIER;
	const expiresInDays = opts.expiresInDays ?? TRIAL_DEFAULT_EXPIRES_DAYS;
	const maxUses = opts.maxUses ?? TRIAL_DEFAULT_MAX_USES;

	if (!TRIAL_KEY_TIERS.has(tier)) {
		throw new Error('Trial keys cannot use owner tier');
	}

	// Generate 32 crypto-random bytes → 64-char hex key
	const bytes = new Uint8Array(32);
	crypto.getRandomValues(bytes);
	const rawKey = Array.from(bytes)
		.map((b) => b.toString(16).padStart(2, '0'))
		.join('');

	const hash = await hashToken(rawKey);
	const now = Date.now();
	const expiresAt = now + expiresInDays * 24 * 60 * 60 * 1000;

	const record: TrialKeyRecord = {
		tier,
		expiresAt,
		maxUses,
		currentUses: 0,
		label: opts.label.slice(0, 200),
		createdAt: now,
	};

	// Store with KV expiration TTL matching the trial expiry (auto-cleanup).
	// Add 1 hour buffer so the record is readable slightly past expiry for status checks.
	const ttlSeconds = Math.ceil((expiresAt - now) / 1000) + 3600;
	const plaintext = JSON.stringify(record);
	const value = kvEnvelopeKey ? await sealKv(plaintext, kvEnvelopeKey) : plaintext;
	await kv.put(`trial:${hash}`, value, { expirationTtl: ttlSeconds });

	return { rawKey, hash, record };
}

/** Parse a stored record, sealed or legacy plaintext. Null when it cannot be read. */
async function decodeTrialRecord(raw: string, kvEnvelopeKey?: Uint8Array): Promise<TrialKeyRecord | null> {
	try {
		const json = kvEnvelopeKey && isSealed(raw) ? await openKv(raw, kvEnvelopeKey) : raw;
		const result = TrialKeyRecordSchema.safeParse(JSON.parse(json));
		return result.success ? result.data : null;
	} catch {
		return null;
	}
}

// ---------------------------------------------------------------------------
// Key resolution (called from resolveTier cascade)
// ---------------------------------------------------------------------------

export interface TrialResolution {
	authenticated: true;
	tier: McpApiKeyTier;
	keyHash: string;
	trialInfo: {
		usesRemaining: number;
		expiresAt: number;
		label: string;
	};
}

export interface TrialExpired {
	authenticated: false;
	reason: 'expired' | 'exhausted' | 'revoked' | 'unavailable';
}

/**
 * Look up a trial key by token hash.
 *
 * Returns a `TrialResolution` on success, `TrialExpired` if the key is
 * over its time/usage limit, or `null` if no trial key exists for this hash.
 */
export async function resolveTrialKey(
	kv: KVNamespace,
	tokenHash: string,
	kvEnvelopeKey?: Uint8Array,
	quotaCoordinator?: DurableObjectNamespace<QuotaCoordinator>,
): Promise<TrialResolution | TrialExpired | null> {
	let raw: string | null;
	try {
		raw = await kv.get(`trial:${tokenHash}`);
	} catch {
		return null;
	}
	if (!raw) return null;

	const record = await decodeTrialRecord(raw, kvEnvelopeKey);
	if (!record) return null;

	// Check time expiry
	if (Date.now() >= record.expiresAt) {
		return { authenticated: false, reason: 'expired' };
	}

	// KV deletion is eventually consistent. A strong deny marker prevents a
	// stale replica from authorizing and then rewriting a revoked trial record.
	try {
		const revocation = await hasMarkerWithCoordinator(trialRevocationMarkerKey(tokenHash), quotaCoordinator);
		if (!revocation || typeof revocation.present !== 'boolean') return { authenticated: false, reason: 'unavailable' };
		if (revocation.present) return { authenticated: false, reason: 'revoked' };
	} catch {
		return { authenticated: false, reason: 'unavailable' };
	}

	// Trial usage is an entitlement boundary: atomically reserve one lifetime use
	// in the coordinator, seeding from the legacy KV counter on first access.
	let reservation;
	try {
		reservation = await reserveBudgetWithCoordinator(
			`trial:${tokenHash}`,
			1,
			record.maxUses,
			record.expiresAt,
			quotaCoordinator,
			record.currentUses,
		);
	} catch {
		return { authenticated: false, reason: 'unavailable' };
	}
	if (
		!reservation ||
		typeof reservation.allowed !== 'boolean' ||
		reservation.limit !== record.maxUses ||
		!Number.isSafeInteger(reservation.used) ||
		reservation.used < 0 ||
		reservation.used > record.maxUses
	) {
		return { authenticated: false, reason: 'unavailable' };
	}
	if (!reservation.allowed) return { authenticated: false, reason: 'exhausted' };
	if (reservation.used < 1) return { authenticated: false, reason: 'unavailable' };

	record.currentUses = reservation.used;
	const remainingTtlMs = record.expiresAt - Date.now();
	const remainingTtlSeconds = Math.max(Math.ceil(remainingTtlMs / 1000) + 3600, 60);
	try {
		const plaintext = JSON.stringify(record);
		const value = kvEnvelopeKey ? await sealKv(plaintext, kvEnvelopeKey) : plaintext;
		await kv.put(`trial:${tokenHash}`, value, {
			expirationTtl: remainingTtlSeconds,
		});
	} catch {
		// Non-authoritative mirror only; the atomic reservation has committed.
	}

	return {
		authenticated: true,
		tier: record.tier,
		keyHash: tokenHash,
		trialInfo: {
			usesRemaining: record.maxUses - record.currentUses,
			expiresAt: record.expiresAt,
			label: record.label,
		},
	};
}

/**
 * The verdict `resolveTrialKey` would give, without spending a use or writing anything.
 * Null when no readable trial key exists for this hash. Throws when KV cannot be read.
 */
export async function peekTrialKey(
	kv: KVNamespace,
	tokenHash: string,
	kvEnvelopeKey?: Uint8Array,
	quotaCoordinator?: DurableObjectNamespace<QuotaCoordinator>,
): Promise<{ authenticated: true; tier: McpApiKeyTier } | TrialExpired | null> {
	const raw = await kv.get(`trial:${tokenHash}`);
	if (!raw) return null;
	const record = await decodeTrialRecord(raw, kvEnvelopeKey);
	if (!record) return null; // Unreadable: skipped, as on the ordinary path.
	if (Date.now() >= record.expiresAt) return { authenticated: false, reason: 'expired' };
	try {
		const revocation = await hasMarkerWithCoordinator(trialRevocationMarkerKey(tokenHash), quotaCoordinator, true);
		if (!revocation || typeof revocation.present !== 'boolean') return { authenticated: false, reason: 'unavailable' };
		if (revocation.present) return { authenticated: false, reason: 'revoked' };
		const budget = await peekBudgetWithCoordinator(`trial:${tokenHash}`, quotaCoordinator);
		if (!budget || (budget.used !== null && !Number.isSafeInteger(budget.used))) return { authenticated: false, reason: 'unavailable' };
		if ((budget.used ?? record.currentUses) >= record.maxUses) return { authenticated: false, reason: 'exhausted' };
	} catch {
		return { authenticated: false, reason: 'unavailable' };
	}
	return { authenticated: true, tier: record.tier };
}

// ---------------------------------------------------------------------------
// Management helpers
// ---------------------------------------------------------------------------

/** Get the current status of a trial key by its hash. */
export async function getTrialKeyStatus(kv: KVNamespace, hash: string, kvEnvelopeKey?: Uint8Array): Promise<TrialKeyRecord | null> {
	try {
		const raw = await kv.get(`trial:${hash}`);
		if (!raw) return null;
		return await decodeTrialRecord(raw, kvEnvelopeKey);
	} catch {
		return null;
	}
}

/**
 * Revoke a trial key. Strong state is committed before the eventually
 * consistent KV mirror is deleted, so stale replicas cannot resurrect it.
 */
export async function revokeTrialKey(
	kv: KVNamespace,
	hash: string,
	quotaCoordinator?: DurableObjectNamespace<QuotaCoordinator>,
): Promise<boolean> {
	const marker = await setMarkerWithCoordinator(
		trialRevocationMarkerKey(hash),
		Date.now() + TRIAL_REVOCATION_TTL_MS,
		quotaCoordinator,
	);
	if (marker?.present !== true) {
		throw new Error('Trial revocation state is unavailable');
	}
	// KV reads are eventually consistent, so absence here cannot cancel the
	// revocation intent. Commit the authoritative deny marker first: another
	// replica may still hold (and otherwise authorize) the trial record.
	const existing = await kv.get(`trial:${hash}`);
	await kv.delete(`trial:${hash}`);
	return existing !== null;
}

/** List trial keys (KV list with `trial:` prefix). Returns hashes and records. */
export async function listTrialKeys(
	kv: KVNamespace,
	opts?: { limit?: number },
	kvEnvelopeKey?: Uint8Array,
): Promise<{ hash: string; record: TrialKeyRecord }[]> {
	const limit = opts?.limit ?? 100;
	const list = await kv.list({ prefix: 'trial:', limit });
	const results: { hash: string; record: TrialKeyRecord }[] = [];

	for (const key of list.keys) {
		const hash = key.name.replace('trial:', '');
		const record = await getTrialKeyStatus(kv, hash, kvEnvelopeKey);
		if (record) results.push({ hash, record });
	}

	return results;
}
