// SPDX-License-Identifier: BUSL-1.1

import { INFLIGHT_CLEANUP_MS } from './config';
import { logError } from './log';
import { SERVER_VERSION } from './server-version';
import { DNS_CHECKS_PACKAGE_VERSION } from './dns-checks-version';

// The scoring logic lives in `@blackveil/dns-checks`; its version (read through the
// one worker-side accessor, `lib/dns-checks-version.ts`, so the cache key and the
// `dnsChecksPackageVersion` scan stamp can never describe different packages) is
// folded into every cache key. A `dns-checks`-only deploy
// (recalibrating scores) does NOT bump SERVER_VERSION, so without this a redeploy would keep
// serving STALE pre-deploy scores until the TTL expired (observed 2026-06-01: cross-system
// parity showed dns-mcp serving old CAA/DKIM/DANE scores after the dns-checks bump).
const DNS_CHECKS_VERSION = DNS_CHECKS_PACKAGE_VERSION;

/**
 * TTL cache for DNS scan results.
 *
 * Uses Cloudflare KV for persistent caching when available,
 * with in-memory fallback when KV is not configured.
 *
 * Cloudflare Workers compatible - no Node.js APIs.
 */

interface CacheEntry<T> {
	value: T;
	expiresAt: number;
}

interface CacheOptions {
	/** Time-to-live in milliseconds. Default: 5 minutes (300_000ms) */
	ttlMs?: number;
	/** Maximum number of entries. Default: 1000 */
	maxEntries?: number;
}

const DEFAULT_TTL_MS = 5 * 60 * 1000; // 5 minutes
const DEFAULT_TTL_SECONDS = 300; // 5 minutes in seconds (for KV expirationTtl)
const DEFAULT_MAX_ENTRIES = 1000;

export class TTLCache<T = unknown> {
	private readonly store = new Map<string, CacheEntry<T>>();
	private readonly ttlMs: number;
	private readonly maxEntries: number;

	constructor(options: CacheOptions = {}) {
		this.ttlMs = options.ttlMs ?? DEFAULT_TTL_MS;
		this.maxEntries = options.maxEntries ?? DEFAULT_MAX_ENTRIES;
	}

	/**
	 * Get a cached value by key. Returns undefined if not found or expired.
	 */
	get(key: string): T | undefined {
		const entry = this.store.get(key);
		if (!entry) {
			return undefined;
		}
		if (Date.now() > entry.expiresAt) {
			this.store.delete(key);
			return undefined;
		}
		return entry.value;
	}

	/**
	 * Set a value in the cache with optional custom TTL.
	 */
	set(key: string, value: T, ttlMs?: number): void {
		// Evict expired entries if at capacity
		if (this.store.size >= this.maxEntries && !this.store.has(key)) {
			this.evictExpired();
		}
		// If still at capacity after eviction, remove oldest entry
		if (this.store.size >= this.maxEntries && !this.store.has(key)) {
			const firstKey = this.store.keys().next().value;
			if (firstKey !== undefined) {
				this.store.delete(firstKey);
			}
		}
		this.store.set(key, {
			value,
			expiresAt: Date.now() + (ttlMs ?? this.ttlMs),
		});
	}

	/**
	 * Check if a key exists and is not expired.
	 */
	has(key: string): boolean {
		return this.get(key) !== undefined;
	}

	/**
	 * Delete a specific key from the cache.
	 */
	delete(key: string): boolean {
		return this.store.delete(key);
	}

	/**
	 * Remove all entries from the cache.
	 */
	clear(): void {
		this.store.clear();
	}

	/**
	 * Get the number of entries (including potentially expired ones).
	 */
	get size(): number {
		return this.store.size;
	}

	/**
	 * Remove all expired entries from the cache.
	 */
	evictExpired(): number {
		const now = Date.now();
		let evicted = 0;
		for (const [key, entry] of this.store) {
			if (now > entry.expiresAt) {
				this.store.delete(key);
				evicted++;
			}
		}
		return evicted;
	}
}

// ---------------------------------------------------------------------------
// Versioned cache-key builders
// ---------------------------------------------------------------------------
//
// Every scan/check KV cache key embeds BOTH the server version AND the dns-checks
// (scoring) version: `cache:v<serverVersion>-dc<dnsChecksVersion>:`. The cache must
// cold-start whenever EITHER changes. SERVER_VERSION alone is insufficient: a
// dns-checks-only deploy recalibrates scores without moving SERVER_VERSION, so a
// server-version-only key kept serving stale pre-deploy results until the TTL expired
// (2026-06-01 parity finding). Including the dns-checks version closes that.
// For this scanner's traffic the cold start is acceptable; correctness after deploy
// beats a few extra cache misses.
//
// Both call sites (handlers dispatch + scan-domain orchestrator) MUST use these
// helpers so the per-check and top-level keys stay version-consistent — the
// analyze_drift `baseline: "cached"` path reads the top-level scan key directly,
// so a drift between the two key shapes would silently break cached baselines.

/** Cache key prefix shared by scan and per-check results. */
export const CACHE_KEY_PREFIX = 'cache:';

/**
 * Build the versioned cache key for a single check result.
 * Shape: `cache:v<serverVersion>-dc<dnsChecksVersion>:<domain>:check:<checkName>`.
 *
 * @param version - Defaults to the live {@link SERVER_VERSION}; overridable for tests.
 * @param dnsChecksVersion - Scoring (dns-checks) version; defaults to the live value.
 */
export function buildCheckCacheKey(
	domain: string,
	checkName: string,
	version: string = SERVER_VERSION,
	dnsChecksVersion: string = DNS_CHECKS_VERSION,
): string {
	return `${CACHE_KEY_PREFIX}v${version}-dc${dnsChecksVersion}:${domain}:check:${checkName}`;
}

/**
 * Key segment for a scan (or per-check run) computed with the TLS-probe enrichment active (SQ-567).
 * Appended only when the caller is probe-eligible AND the probe binding is bound, so anonymous
 * traffic and deployments without the binding keep their existing key.
 */
export const TLS_PROBE_KEY_SEGMENT = 'tls-probe';

/**
 * Build the versioned cache key for a top-level scan result.
 * Shape: `cache:v<serverVersion>-dc<dnsChecksVersion>:<domain>` (default profile) or
 * `…:<domain>:profile:<profile>` when an explicit profile is set.
 *
 * @param version - Defaults to the live {@link SERVER_VERSION}; overridable for tests.
 * @param dnsChecksVersion - Scoring (dns-checks) version; defaults to the live value.
 */
export function buildScanCacheKey(
	domain: string,
	profile?: string,
	version: string = SERVER_VERSION,
	dnsChecksVersion: string = DNS_CHECKS_VERSION,
): string {
	const base = `${CACHE_KEY_PREFIX}v${version}-dc${dnsChecksVersion}:${domain}`;
	return profile ? `${base}:profile:${profile}` : base;
}

/**
 * Build the in-isolate dedup key for one scan_domain per-check run (SQ-561).
 * Shape: `cache:v<serverVersion>-dc<dnsChecksVersion>:<domain>:scan-check:<checkName>`.
 *
 * Deliberately distinct from {@link buildCheckCacheKey}, the direct check_* key. The two call
 * sites produce different results for the same check: the direct `check_ssl` adds CT certificate
 * metadata, while the scan's run is wrapped in its own per-check timeout, abort signal, fetch
 * budget and zone context. Sharing one in-flight promise handed each caller the other's result,
 * including the scan's cancellation. Scans still share runs with each other under this key.
 *
 * `variant` (SQ-567) partitions runs whose output depends on a caller capability, e.g.
 * {@link TLS_PROBE_KEY_SEGMENT}; omitted, the key is unchanged.
 */
export function buildScanCheckInflightKey(domain: string, checkName: string, variant?: string): string {
	return `${buildScanCacheKey(domain)}:scan-check:${checkName}${variant ? `:${variant}` : ''}`;
}

/** In-flight promise map for cache stampede (thundering herd) protection */
const INFLIGHT = new Map<string, Promise<unknown>>();

// Only the latest local write may update or invalidate a memory fallback.
const CACHE_WRITES = new Map<string, object>();

/** In-memory cache instance used as fallback when KV is unavailable */
export const IN_MEMORY_CACHE = new TTLCache<unknown>({
	ttlMs: DEFAULT_TTL_MS,
	maxEntries: DEFAULT_MAX_ENTRIES,
});

// ---------------------------------------------------------------------------
// KV-backed cache functions
// ---------------------------------------------------------------------------

/**
 * Get a cached value by key.
 * Uses KV when available, falls back to in-memory.
 *
 * @param key - Cache key
 * @param kv - Optional KV namespace for persistent caching
 */
export async function cacheGet<T>(key: string, kv?: KVNamespace): Promise<T | undefined> {
	// Sub-60s TTL entries (KV's minimum expirationTtl) are written to memory only, so
	// memory must be consulted before KV (TTLCache.get already honors expiry).
	const inMemory = IN_MEMORY_CACHE.get(key);
	if (inMemory !== undefined) return inMemory as T;
	if (kv) {
		try {
			const val = await kv.get(key, 'json');
			return (val ?? undefined) as T | undefined; // KV.get('json') returns unknown; generic T is caller-enforced
		} catch {
			// KV error — log warning and fall through to in-memory
			logError('[cache] KV get failed, falling back to in-memory');
		}
	}
	return IN_MEMORY_CACHE.get(key) as T | undefined;
}

/**
 * Delete a cached value by key from both KV and in-memory stores.
 * Best-effort: silently ignores KV errors.
 */
export async function cacheDelete(key: string, kv?: KVNamespace): Promise<void> {
	IN_MEMORY_CACHE.delete(key);
	if (kv) {
		try {
			await kv.delete(key);
		} catch {
			/* best-effort */
		}
	}
}

/**
 * Set a cached value with configurable TTL.
 * Uses KV when available, falls back to in-memory.
 *
 * @param key - Cache key
 * @param value - Value to cache (must be JSON-serializable for KV)
 * @param kv - Optional KV namespace for persistent caching
 * @param ttlSeconds - Cache TTL in seconds (default: 300 = 5 minutes)
 */
/**
 * Set a cached value, deferring the KV write via ctx.waitUntil() to avoid blocking the response.
 * Falls back to synchronous cacheSet when no ExecutionContext is provided.
 */
export function cacheSetDeferred(key: string, value: unknown, ctx: ExecutionContext, kv?: KVNamespace, ttlSeconds?: number): void {
	ctx.waitUntil(cacheSet(key, value, kv, ttlSeconds));
}

export async function cacheSet(key: string, value: unknown, kv?: KVNamespace, ttlSeconds?: number): Promise<void> {
	const ttl = ttlSeconds ?? DEFAULT_TTL_SECONDS;
	// ttl <= 0 means "do not cache".
	if (ttl <= 0) return;
	const write = {};
	CACHE_WRITES.set(key, write);
	try {
		// KV requires a minimum 60s TTL; shorter poller results remain memory-only.
		if (kv && ttl >= 60) {
			try {
				await kv.put(key, JSON.stringify(value), { expirationTtl: ttl });
				// A newer write may have installed a fallback while this put was pending.
				if (CACHE_WRITES.get(key) === write) IN_MEMORY_CACHE.delete(key);
				return;
			} catch {
				logError('[cache] KV put failed, falling back to in-memory');
			}
		}
		if (CACHE_WRITES.get(key) === write) IN_MEMORY_CACHE.set(key, value, ttl * 1000);
	} finally {
		if (CACHE_WRITES.get(key) === write) CACHE_WRITES.delete(key);
	}
}

/**
 * Run a function with cache-aside logic: returns cached value if available,
 * otherwise executes the function and caches the result.
 * Includes in-flight deduplication to prevent cache stampedes.
 *
 * When KV is available, uses a sentinel key (`key:computing`) for cross-isolate
 * deduplication. If another isolate is already computing, polls KV for the result
 * with exponential backoff before falling back to re-execution.
 *
 * @param key - Cache key
 * @param run - Async function to execute on cache miss
 * @param kv - Optional KV namespace for persistent caching
 * @param ttlSeconds - Cache TTL in seconds (default: 300 = 5 minutes)
 * @param skipCache - When true, bypass cache lookup and always execute the function (result is still cached)
 * @param shouldCache - Optional predicate. When provided and returns false for the computed
 *   result, the result is NOT written to KV / in-memory cache. Sentinel cleanup still runs.
 *   Used to suppress caching of partial results (e.g. lookalike timeouts) without the
 *   put-then-delete anti-pattern. See bv-web 2026-05-14 analytics remediation (cluster F5).
 * @param skipSentinel - When true, skips the cross-isolate KV sentinel (`key:computing`
 *   get/put/delete) while keeping the main-key cache read, INFLIGHT in-isolate dedup, and
 *   result write. Cuts 2 KV ops per check on high-volume low-contention paths (e.g. scan
 *   per-check, ~98% unique domains) where sentinel overhead exceeds the rare stampede it
 *   prevents. INFLIGHT still dedups concurrent calls within the same isolate.
 * @returns The cached or freshly computed result
 */
export async function runWithCache<T>(
	key: string,
	run: () => Promise<T>,
	kv?: KVNamespace,
	ttlSeconds?: number,
	skipCache?: boolean,
	shouldCache?: (result: T) => boolean,
	skipSentinel?: boolean,
): Promise<T> {
	if (!skipCache) {
		const cached = await cacheGet<T>(key, kv);
		if (cached !== undefined) return cached;
	}

	// Per-isolate INFLIGHT dedup. The run being joined may belong to another request in this
	// isolate, and its failure is not this caller's: without this, a joiner reported another
	// request's failure as its own internal error in milliseconds, without measuring anything.
	// A joiner whose shared run fails therefore runs the work again, but only once per failure: the first
	// joiner to see it starts the new run and every later joiner joins that run, so the
	// in-isolate stampede protection survives a failure. A failure of the new run is final
	// for its joiners (one re-join, no retry loop), so a genuine fault is still reported.
	const existing = INFLIGHT.get(key);
	if (existing) {
		return (existing as Promise<T>).catch(() => {
			const current = INFLIGHT.get(key);
			if (current && current !== existing) return current as Promise<T>;
			return startInflightRun(key, run, kv, ttlSeconds, skipCache, shouldCache, skipSentinel);
		});
	}
	return startInflightRun(key, run, kv, ttlSeconds, skipCache, shouldCache, skipSentinel);
}

/** Compute, cache and publish one run under `key` in INFLIGHT; see {@link runWithCache}. */
function startInflightRun<T>(
	key: string,
	run: () => Promise<T>,
	kv?: KVNamespace,
	ttlSeconds?: number,
	skipCache?: boolean,
	shouldCache?: (result: T) => boolean,
	skipSentinel?: boolean,
): Promise<T> {
	// Publish the local promise before any sentinel I/O or callback can yield.
	// KV is eventually consistent, so it cannot replace in-isolate deduplication.
	const cleanup = setTimeout(() => {
		if (INFLIGHT.get(key) === promise) INFLIGHT.delete(key);
	}, INFLIGHT_CLEANUP_MS);
	const promise = Promise.resolve()
		.then(async () => {
			let wroteSentinel = false;
			if (kv && !skipCache && !skipSentinel) {
				const sentinelKey = `${key}:computing`;
				try {
					const sentinel = await kv.get(sentinelKey);
					if (sentinel) {
						// Another isolate is computing — poll for result
						const polled = await pollForResult<T>(key, kv);
						if (polled !== undefined) return polled;
						// Poll exhausted — fall through and re-execute (acceptable double-execution)
					} else {
						// Claim the computation
						await kv.put(sentinelKey, String(Date.now()), { expirationTtl: SENTINEL_TTL_SECONDS });
						wroteSentinel = true;
					}
				} catch {
					// KV error — proceed without cross-isolate dedup
				}
			}

			try {
				const result = await run();
				if (!shouldCache || shouldCache(result)) {
					await cacheSet(key, result, kv, ttlSeconds);
				}
				return result;
			} finally {
				if (kv && wroteSentinel) {
					try {
						await kv.delete(`${key}:computing`);
					} catch {
						/* best-effort */
					}
				}
			}
		})
		.finally(() => {
			clearTimeout(cleanup);
			// An expired computation must not remove a newer computation's slot.
			if (INFLIGHT.get(key) === promise) INFLIGHT.delete(key);
		});

	INFLIGHT.set(key, promise);
	return promise;
}

export interface CacheResult<T> {
	data: T;
	cacheStatus: 'hit' | 'miss';
}

/**
 * Like `runWithCache`, but returns cache hit/miss metadata alongside the result.
 * Used where callers need to report cache status (e.g. analytics).
 *
 * @param shouldCache - Optional predicate. When provided and returns false, the
 *   freshly-computed result is NOT written to KV. See {@link runWithCache} for context.
 */
export async function runWithCacheTracked<T>(
	key: string,
	run: () => Promise<T>,
	kv?: KVNamespace,
	ttlSeconds?: number,
	skipCache?: boolean,
	shouldCache?: (result: T) => boolean,
): Promise<CacheResult<T>> {
	if (!skipCache) {
		const cached = await cacheGet<T>(key, kv);
		if (cached !== undefined) return { data: cached, cacheStatus: 'hit' };
	}

	const data = await runWithCache(key, run, kv, ttlSeconds, true, shouldCache);
	return { data, cacheStatus: 'miss' };
}

/** Sentinel TTL — short-lived to avoid stale dedup locks. */
// KV rejects expirationTtl below 60s, so the sentinel uses the minimum. The
// happy/error paths delete the sentinel explicitly; the TTL only garbage-collects
// it if the isolate dies mid-compute, in which case other isolates poll (~1.5s)
// then re-execute — bounded extra latency, not a correctness issue.
const SENTINEL_TTL_SECONDS = 60;

/** Poll intervals for cross-isolate dedup. */
const POLL_DELAYS_MS = [250, 500, 750];

/** Poll KV for a result with exponential backoff. */
async function pollForResult<T>(key: string, kv: KVNamespace): Promise<T | undefined> {
	for (const delay of POLL_DELAYS_MS) {
		await new Promise((r) => setTimeout(r, delay));
		try {
			const val = await kv.get(key, 'json');
			if (val !== null) return val as T;
		} catch {
			return undefined; // KV error — stop polling
		}
	}
	return undefined;
}
