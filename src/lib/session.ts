// SPDX-License-Identifier: BUSL-1.1

/**
 * Session Management
 *
 * KV-backed (when configured) or in-memory (fallback) session store.
 * Sessions are created
 * on `initialize`, refreshed on successful validation, and removed
 * on `DELETE /mcp` or when expired.
 */

import { clientRateKey } from './client-ip';
import {
	ACTIVE_SESSIONS,
	checkSessionCreateRateLimitInMemory,
	createSessionInMemory,
	deleteSessionInMemory,
	isSessionTombstoned,
	resetSessions,
	SESSION_CREATE_LIMIT_PER_MINUTE,
	SESSION_CREATE_WINDOW_MS,
	SESSION_REFRESH_INTERVAL_MS,
	SESSION_TTL_MS,
	type SessionCreateRateResult,
	type SessionRecord,
	validateSessionInMemory,
} from './session-memory';
import {
	checkSessionCreateRateLimitWithCoordinator,
	SINGLETON_ROUTING,
	type QuotaCoordinator,
	type ShardRouting,
} from './quota-coordinator';
import { withIpKvLock } from './rate-limiter';
import { logError } from './log';
import { SessionRecordSchema } from '../schemas/session';
import { SessionIdSchema } from '../schemas/primitives';
import type { AnalyticsClient } from './analytics';

export { ACTIVE_SESSIONS, resetSessions, SESSION_REFRESH_INTERVAL_MS, SESSION_TTL_MS };

const SESSION_TTL_SECONDS = Math.ceil(SESSION_TTL_MS / 1000);

const SESSION_KEY_PREFIX = 'session:';
const SESSION_TOMBSTONE_KEY_PREFIX = 'session-tombstone:';
// Another isolate can retain a live copy without ever seeing the delete. Keep
// the shared marker past that copy's idle lifetime, including a refresh in flight.
const SESSION_TOMBSTONE_TTL_SECONDS = SESSION_TTL_SECONDS + Math.ceil(SESSION_REFRESH_INTERVAL_MS / 1000);
const SESSION_CREATE_RATE_KEY_PREFIX = 'rl:session-create';

function sessionKey(id: string): string {
	return `${SESSION_KEY_PREFIX}${id}`;
}

function tombstoneKey(id: string): string {
	return `${SESSION_TOMBSTONE_KEY_PREFIX}${id}`;
}

export async function checkSessionCreateRateLimit(
	ip: string,
	kv?: KVNamespace,
	quotaCoordinator?: DurableObjectNamespace<QuotaCoordinator>,
	routing: ShardRouting = SINGLETON_ROUTING,
): Promise<SessionCreateRateResult> {
	ip = clientRateKey(ip);
	if (quotaCoordinator) {
		try {
			const coordinated = await checkSessionCreateRateLimitWithCoordinator(
				ip,
				SESSION_CREATE_LIMIT_PER_MINUTE,
				SESSION_CREATE_WINDOW_MS,
				quotaCoordinator,
				routing,
			);
			if (coordinated) return coordinated;
		} catch {
			logError('[session] quota coordinator create limiter failed, falling back to KV/in-memory', { category: 'session' });
		}
	}
	if (kv) {
		try {
			return await withIpKvLock(`session-create:${ip || 'unknown'}`, async () => {
				const now = Date.now();
				const keyIp = ip || 'unknown';
				const minuteWindow = Math.floor(now / SESSION_CREATE_WINDOW_MS);
				const key = `${SESSION_CREATE_RATE_KEY_PREFIX}:${keyIp}:${minuteWindow}`;
				const currentVal = await kv.get(key);
				const parsed = currentVal ? parseInt(currentVal, 10) : 0;
				const currentCount = Number.isFinite(parsed) && parsed >= 0 ? parsed : 0;

				if (currentCount >= SESSION_CREATE_LIMIT_PER_MINUTE) {
					const windowEnd = (minuteWindow + 1) * SESSION_CREATE_WINDOW_MS;
					return {
						allowed: false,
						retryAfterMs: Math.max(windowEnd - now, 0),
						remaining: 0,
					};
				}

				const nextCount = currentCount + 1;
				await kv.put(key, String(nextCount), { expirationTtl: 60 });
				return {
					allowed: true,
					remaining: SESSION_CREATE_LIMIT_PER_MINUTE - nextCount,
				};
			});
		} catch {
			logError('[session] KV create limiter failed, falling back to in-memory', { category: 'session' });
		}
	}

	return checkSessionCreateRateLimitInMemory(ip);
}

async function createSessionKVRecord(id: string, kv: KVNamespace, record: SessionRecord): Promise<void> {
	await kv.put(sessionKey(id), JSON.stringify(record), { expirationTtl: SESSION_TTL_SECONDS });
}

async function readSessionKVRecord(id: string, kv: KVNamespace): Promise<SessionRecord | undefined> {
	const record = await kv.get(sessionKey(id), 'json');
	const parsed = SessionRecordSchema.safeParse(record);
	if (!parsed.success) return undefined;
	return parsed.data;
}

/** Check if a session ID has been explicitly tombstoned (deleted) in KV */
async function isSessionTombstonedInKV(id: string, kv: KVNamespace): Promise<boolean> {
	try {
		const tombstone = await kv.get(tombstoneKey(id));
		return tombstone !== null;
	} catch {
		// Deliberately fail OPEN (operator decision 2026-10-20): sessions are transport state and auth is
		// resolved per request (src/index.ts), while fail-closed would 404 every MCP request during a KV
		// read outage because this revocation check runs first in validateSession. Log so it is visible.
		logError('[session] KV tombstone read failed; failing open', { category: 'session' });
		return false;
	}
}

/** Validate that a session ID matches the expected format (64 lowercase hex chars) */
export function isValidSessionIdFormat(id: string): boolean {
	return SessionIdSchema.safeParse(id).success;
}

/** Generate a cryptographically secure session ID (hex, visible ASCII) */
export function generateSessionId(): string {
	const bytes = new Uint8Array(32);
	crypto.getRandomValues(bytes);
	return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/** Create a new session and return its ID */
export async function createSession(
	kv?: KVNamespace,
	analytics?: AnalyticsClient,
): Promise<string> {
	const id = generateSessionId();
	const now = Date.now();
	const record: SessionRecord = { createdAt: now, lastAccessedAt: now };

	// Always write to in-memory for same-isolate read-through (avoids KV replication lag)
	createSessionInMemory(id);

	if (kv) {
		// Always await the KV put before handing the ID to the client. Deferring it via
		// waitUntil let the client's next request land on another isolate before the write
		// was visible, answering 404 "session expired or terminated" (recorded in production
		// 2026-10-25). KV negative lookups are cached at the edge, so a miss that early
		// sticks. Cost: a cold initialize can take up to ~1s on a cold store write.
		await createSessionKVRecord(id, kv, record).catch(() => {
			// Intentional single-isolate degradation: session exists only in this isolate's
			// memory. Cross-isolate requests will fail to find it, but same-isolate requests
			// continue working. No retry — KV failures are typically transient and the next
			// session creation will succeed.
			logError('[session] KV create failed, in-memory fallback active', { category: 'session' });
			analytics?.emitDegradationEvent({ degradationType: 'kv_fallback', component: 'session' });
		});
	}

	return id;
}

/** Check whether a session ID exists in the active sessions store */
export async function validateSession(id: string, kv?: KVNamespace): Promise<boolean> {
	// Reject malformed session IDs before any storage lookup
	if (!isValidSessionIdFormat(id)) return false;
	// Explicit tombstone (session was deleted) — prevents revival after DELETE
	if (await isSessionRevoked(id, kv)) return false;
	// In-memory first (same-isolate fast path, avoids KV replication lag)
	if (await validateFromMemory(id, kv)) return !isSessionTombstoned(id);
	// Not (usably) in local memory — check KV (cross-isolate path)
	return kv ? validateFromKv(id, kv) : false;
}

/** True when the session was explicitly deleted, locally or on another isolate (KV tombstone). */
async function isSessionRevoked(id: string, kv?: KVNamespace): Promise<boolean> {
	if (isSessionTombstoned(id)) return true;
	if (!kv || !(await isSessionTombstonedInKV(id, kv))) return false;
	// Deleted on another isolate: evict any local copy (and tombstone locally) so the session
	// cannot revive from this isolate's memory if the shared marker disappears.
	deleteSessionInMemory(id);
	return true;
}

/**
 * Same-isolate fast path. True = live in memory (refreshing the KV copy when stale).
 * False = absent or idle-expired here (an expired local copy is dropped): fall through to KV,
 * in case another isolate refreshed it.
 */
async function validateFromMemory(id: string, kv?: KVNamespace): Promise<boolean> {
	const inMemoryRecord = ACTIVE_SESSIONS.get(id);
	if (!inMemoryRecord) return false;
	const now = Date.now();
	if (now - inMemoryRecord.lastAccessedAt > SESSION_TTL_MS) {
		ACTIVE_SESSIONS.delete(id);
		return false;
	}
	// Capture staleness before validateSessionInMemory refreshes the timestamp
	const needsKvRefresh = kv && now - inMemoryRecord.lastAccessedAt >= SESSION_REFRESH_INTERVAL_MS;
	validateSessionInMemory(id); // Updates in-memory lastAccessedAt
	if (needsKvRefresh) await refreshKvFromMemory(id, kv);
	return true;
}

/** Push the (just-refreshed) in-memory record to KV. A write failure is non-fatal. */
async function refreshKvFromMemory(id: string, kv: KVNamespace): Promise<void> {
	const refreshedRecord = ACTIVE_SESSIONS.get(id);
	if (!refreshedRecord) return;
	try {
		await createSessionKVRecord(id, kv, refreshedRecord);
	} catch {
		// Refresh write failure is non-fatal
	}
}

/** Cross-isolate path. Any KV fault denies the session (fail closed). */
async function validateFromKv(id: string, kv: KVNamespace): Promise<boolean> {
	try {
		const record = await readSessionKVRecord(id, kv);
		// A concurrent DELETE can complete while the KV read is pending.
		if (!record || isSessionTombstoned(id)) return false;
		const now = Date.now();
		// An expired replica may already have been refreshed elsewhere. All
		// session writes set expirationTtl, so let KV expire the old record.
		if (now - record.lastAccessedAt > SESSION_TTL_MS) return false;

		// Hydrate into local in-memory cache for subsequent same-isolate requests,
		// preserving the original createdAt from KV (not resetting to now).
		// Use fresh lastAccessedAt since this IS a valid access (avoid stale KV value).
		createSessionInMemory(id, record.createdAt);
		await refreshStaleKvRecord(id, kv, record, now);
		return !isSessionTombstoned(id);
	} catch {
		logError('[session] KV validate failed', { category: 'session' });
		return false;
	}
}

/** Rewrite a KV record whose last access is older than the refresh interval. A write failure is non-fatal. */
async function refreshStaleKvRecord(id: string, kv: KVNamespace, record: SessionRecord, now: number): Promise<void> {
	if (now - record.lastAccessedAt >= SESSION_REFRESH_INTERVAL_MS) {
		record.lastAccessedAt = now;
		try {
			await createSessionKVRecord(id, kv, record);
		} catch {
			logError('[session] KV refresh write failed (session still valid)', { category: 'session' });
		}
	}
}

/** Revoke a validated session. With KV, success requires a shared deletion marker. */
export async function deleteSession(id: string, kv?: KVNamespace): Promise<boolean> {
	// Reject malformed session IDs before any storage lookup
	if (!isValidSessionIdFormat(id)) return false;

	if (!kv) return deleteSessionInMemory(id);
	try {
		// Keep local validation available for a retry if the marker cannot be written.
		await kv.put(tombstoneKey(id), '1', { expirationTtl: SESSION_TOMBSTONE_TTL_SECONDS });
	} catch {
		logError('[session] KV deletion marker write failed', { category: 'session' });
		return false;
	}

	deleteSessionInMemory(id);
	try {
		await kv.delete(sessionKey(id));
	} catch {
		// The marker outlives the record, even if this cleanup fails.
		logError('[session] KV revoked record cleanup failed', { category: 'session' });
	}
	return true;
}
