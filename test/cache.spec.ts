import { describe, it, expect, vi, afterEach } from 'vitest';
import { TTLCache, cacheGet, cacheSet, runWithCache, IN_MEMORY_CACHE, buildCheckCacheKey, buildScanCheckInflightKey } from '../src/lib/cache';

afterEach(() => {
	vi.restoreAllMocks();
	IN_MEMORY_CACHE.clear();
});

describe('TTLCache', () => {
	it('should store and retrieve values correctly', () => {
		const cache = new TTLCache<string>();
		cache.set('a', 'hello');
		expect(cache.get('a')).toBe('hello');
	});

	it('should return undefined for missing keys', () => {
		const cache = new TTLCache<string>();
		expect(cache.get('missing')).toBeUndefined();
	});

	it('should return undefined after TTL expires', () => {
		const now = Date.now();
		vi.spyOn(Date, 'now').mockReturnValue(now);
		const cache = new TTLCache<string>({ ttlMs: 100 });
		cache.set('a', 'value');
		expect(cache.get('a')).toBe('value');
		vi.spyOn(Date, 'now').mockReturnValue(now + 101);
		expect(cache.get('a')).toBeUndefined();
	});

	it('should override default TTL per set call', () => {
		const now = Date.now();
		vi.spyOn(Date, 'now').mockReturnValue(now);
		const cache = new TTLCache<string>({ ttlMs: 1000 });
		cache.set('short', 'val', 50);
		vi.spyOn(Date, 'now').mockReturnValue(now + 51);
		expect(cache.get('short')).toBeUndefined();
	});

	it('should return true for existing and false for missing/expired keys', () => {
		const now = Date.now();
		vi.spyOn(Date, 'now').mockReturnValue(now);
		const cache = new TTLCache<string>({ ttlMs: 100 });
		cache.set('a', 'val');
		expect(cache.has('a')).toBe(true);
		expect(cache.has('missing')).toBe(false);
		vi.spyOn(Date, 'now').mockReturnValue(now + 101);
		expect(cache.has('a')).toBe(false);
	});

	it('should remove entry and return true; return false for missing', () => {
		const cache = new TTLCache<string>();
		cache.set('a', 'val');
		expect(cache.delete('a')).toBe(true);
		expect(cache.delete('missing')).toBe(false);
	});

	it('delete removes entry so get returns undefined', () => {
		const cache = new TTLCache<string>();
		cache.set('a', 'val');
		cache.delete('a');
		expect(cache.get('a')).toBeUndefined();
		expect(cache.delete('a')).toBe(false);
	});

	it('clear empties all entries and size becomes 0', () => {
		const cache = new TTLCache<string>();
		cache.set('a', '1');
		cache.set('b', '2');
		expect(cache.size).toBe(2);
		cache.clear();
		expect(cache.size).toBe(0);
	});

	it('size returns correct count', () => {
		const cache = new TTLCache<string>();
		expect(cache.size).toBe(0);
		cache.set('a', '1');
		expect(cache.size).toBe(1);
		cache.set('b', '2');
		expect(cache.size).toBe(2);
	});

	it('evicts expired entries first when at maxEntries', () => {
		const now = Date.now();
		vi.spyOn(Date, 'now').mockReturnValue(now);

		const cache = new TTLCache<string>({ ttlMs: 100, maxEntries: 2 });
		cache.set('old', 'val1');
		cache.set('recent', 'val2');

		// Advance time so 'old' and 'recent' are expired
		vi.spyOn(Date, 'now').mockReturnValue(now + 101);
		cache.set('new', 'val3');

		// Expired entries should be evicted, only 'new' remains
		expect(cache.size).toBe(1);
		expect(cache.get('new')).toBe('val3');
	});

	it('removes oldest entry (FIFO) when at maxEntries and nothing expired', () => {
		const cache = new TTLCache<string>({ ttlMs: 60000, maxEntries: 2 });
		cache.set('first', 'a');
		cache.set('second', 'b');
		cache.set('third', 'c');

		// 'first' should have been evicted as oldest
		expect(cache.get('first')).toBeUndefined();
		expect(cache.get('second')).toBe('b');
		expect(cache.get('third')).toBe('c');
		expect(cache.size).toBe(2);
	});

	it('evictExpired returns count of evicted entries', () => {
		const now = Date.now();
		vi.spyOn(Date, 'now').mockReturnValue(now);

		const cache = new TTLCache<string>({ ttlMs: 100 });
		cache.set('a', '1');
		cache.set('b', '2');
		cache.set('c', '3');

		vi.spyOn(Date, 'now').mockReturnValue(now + 101);
		const evicted = cache.evictExpired();
		expect(evicted).toBe(3);
		expect(cache.size).toBe(0);
	});
});

describe('cacheGet / cacheSet (KV-backed)', () => {
	it('without KV: cacheGet returns value from in-memory cache', async () => {
		IN_MEMORY_CACHE.set('key1', 'memval');
		const result = await cacheGet<string>('key1');
		expect(result).toBe('memval');
	});

	it('without KV: cacheSet writes to in-memory cache', async () => {
		await cacheSet('key2', 'written');
		expect(IN_MEMORY_CACHE.get('key2')).toBe('written');
	});

	it('with KV: cacheGet returns value from KV', async () => {
		const mockKV = {
			get: vi.fn().mockResolvedValue({ data: 'from-kv' }),
			put: vi.fn(),
		};
		const result = await cacheGet<{ data: string }>('key', mockKV as unknown as KVNamespace);
		expect(result).toEqual({ data: 'from-kv' });
		expect(mockKV.get).toHaveBeenCalledWith('key', 'json');
	});

	it('with KV: cacheSet writes to KV with correct expirationTtl', async () => {
		const mockKV = {
			get: vi.fn(),
			put: vi.fn().mockResolvedValue(undefined),
		};
		await cacheSet('key', { val: 1 }, mockKV as unknown as KVNamespace);
		expect(mockKV.put).toHaveBeenCalledWith('key', JSON.stringify({ val: 1 }), { expirationTtl: 300 });
	});

	it('KV error on get: silently falls back to in-memory', async () => {
		IN_MEMORY_CACHE.set('fallback', 'inmem');
		const mockKV = {
			get: vi.fn().mockRejectedValue(new Error('KV failure')),
			put: vi.fn(),
		};
		const result = await cacheGet<string>('fallback', mockKV as unknown as KVNamespace);
		expect(result).toBe('inmem');
	});

	it('KV error on set: silently falls back to in-memory', async () => {
		const mockKV = {
			get: vi.fn(),
			put: vi.fn().mockRejectedValue(new Error('KV failure')),
		};
		await cacheSet('errkey', 'errval', mockKV as unknown as KVNamespace);
		expect(IN_MEMORY_CACHE.get('errkey')).toBe('errval');
	});

	it('with KV: a sub-60s TTL entry (memory-only write) is served by cacheGet without consulting KV', async () => {
		const mockKV = {
			get: vi.fn().mockResolvedValue(null),
			put: vi.fn().mockResolvedValue(undefined),
		};
		await cacheSet('poller:sub60', { status: 'running' }, mockKV as unknown as KVNamespace, 15);
		expect(mockKV.put).not.toHaveBeenCalled(); // KV rejects expirationTtl < 60
		const result = await cacheGet<{ status: string }>('poller:sub60', mockKV as unknown as KVNamespace);
		expect(result).toEqual({ status: 'running' });
	});

	it('with KV: an expired sub-60s memory entry is not served and falls through to KV', async () => {
		const now = Date.now();
		vi.spyOn(Date, 'now').mockReturnValue(now);
		const mockKV = {
			get: vi.fn().mockResolvedValue(null),
			put: vi.fn().mockResolvedValue(undefined),
		};
		await cacheSet('poller:expiry', 'v', mockKV as unknown as KVNamespace, 15);
		vi.spyOn(Date, 'now').mockReturnValue(now + 16_000);
		const result = await cacheGet<string>('poller:expiry', mockKV as unknown as KVNamespace);
		expect(result).toBeUndefined();
		expect(mockKV.get).toHaveBeenCalledWith('poller:expiry', 'json');
	});

	it('IN_MEMORY_CACHE is the global in-memory TTLCache instance', () => {
		expect(IN_MEMORY_CACHE).toBeInstanceOf(TTLCache);
		IN_MEMORY_CACHE.set('test', 'val');
		expect(IN_MEMORY_CACHE.get('test')).toBe('val');
	});
});

describe('cache recovery and concurrent misses', () => {
	it('replaces a memory fallback when KV writes recover', async () => {
		const store = new Map<string, unknown>();
		const kv = {
			get: vi.fn(async (key: string) => store.get(key) ?? null),
			put: vi.fn(async (key: string, value: string) => {
				store.set(key, JSON.parse(value));
			}),
		};
		kv.put.mockRejectedValueOnce(new Error('KV unavailable'));
		await cacheSet('recovery', 'old', kv as unknown as KVNamespace);
		expect(await cacheGet('recovery', kv as unknown as KVNamespace)).toBe('old');
		await cacheSet('recovery', 'fresh', kv as unknown as KVNamespace);
		expect(await cacheGet('recovery', kv as unknown as KVNamespace)).toBe('fresh');
	});

	it('an older KV write cannot remove a newer memory fallback', async () => {
		let finishOlder!: () => void;
		const kv = {
			get: vi.fn().mockResolvedValue('old'),
			put: vi
				.fn()
				.mockImplementationOnce(
					() =>
						new Promise<void>((resolve) => {
							finishOlder = resolve;
						}),
				)
				.mockRejectedValueOnce(new Error('KV unavailable')),
		};
		const older = cacheSet('write-race', 'old', kv as unknown as KVNamespace);
		await cacheSet('write-race', 'fresh', kv as unknown as KVNamespace);
		finishOlder();
		await older;
		expect(await cacheGet('write-race', kv as unknown as KVNamespace)).toBe('fresh');
	});

	it('deduplicates same-isolate misses before awaiting the KV sentinel', async () => {
		const kv = {
			get: vi.fn().mockResolvedValue(null),
			put: vi.fn().mockResolvedValue(undefined),
			delete: vi.fn().mockResolvedValue(undefined),
		};
		const run = vi.fn(async () => 'computed');
		const results = await Promise.all([
			runWithCache('concurrent-kv', run, kv as unknown as KVNamespace),
			runWithCache('concurrent-kv', run, kv as unknown as KVNamespace),
		]);
		expect(results).toEqual(['computed', 'computed']);
		expect(run).toHaveBeenCalledOnce();
	});

	it('an expired computation cannot remove a newer in-flight promise', async () => {
		vi.useFakeTimers();
		try {
			let finishFirst!: (value: string) => void;
			let finishSecond!: (value: string) => void;
			const first = runWithCache(
				'replacement',
				() =>
					new Promise<string>((resolve) => {
						finishFirst = resolve;
					}),
				undefined,
				0,
				true,
			);
			await vi.advanceTimersByTimeAsync(30_000);
			const second = runWithCache(
				'replacement',
				() =>
					new Promise<string>((resolve) => {
						finishSecond = resolve;
					}),
				undefined,
				0,
				true,
			);
			await vi.advanceTimersByTimeAsync(0);
			finishFirst('first');
			await first;
			const unexpectedRun = vi.fn(async () => 'duplicate');
			const third = runWithCache('replacement', unexpectedRun, undefined, 0, true);
			finishSecond('second');
			expect(await Promise.all([second, third])).toEqual(['second', 'second']);
			expect(unexpectedRun).not.toHaveBeenCalled();
		} finally {
			vi.useRealTimers();
		}
	});

	it('cleans up the sentinel when the callback throws synchronously', async () => {
		const kv = {
			get: vi.fn().mockResolvedValue(null),
			put: vi.fn().mockResolvedValue(undefined),
			delete: vi.fn().mockResolvedValue(undefined),
		};
		const run = vi.fn(() => {
			throw new Error('sync failure');
		});
		await expect(runWithCache('sync-throw', run, kv as unknown as KVNamespace)).rejects.toThrow('sync failure');
		expect(kv.delete).toHaveBeenCalledWith('sync-throw:computing');
		expect(await runWithCache('sync-throw', async () => 'recovered', kv as unknown as KVNamespace)).toBe('recovered');
	});

	it('a joiner whose shared run fails runs the work itself instead of inheriting that failure', async () => {
		let failShared!: (reason: Error) => void;
		const shared = runWithCache(
			'joined-run-fails',
			() =>
				new Promise<string>((_resolve, reject) => {
					failShared = reject;
				}),
			undefined,
			0,
		);
		const ownRun = vi.fn(async () => 'measured by the joiner');
		const joiner = runWithCache('joined-run-fails', ownRun, undefined, 0);
		await new Promise((resolve) => setTimeout(resolve, 0));
		expect(ownRun).not.toHaveBeenCalled();

		failShared(new Error('the request that started this run was canceled'));

		// The starter still sees its own failure; the joiner gets its own result.
		await expect(shared).rejects.toThrow('canceled');
		expect(await joiner).toBe('measured by the joiner');
		expect(ownRun).toHaveBeenCalledOnce();
	});

	it('a joiner still fails when its own run fails too (a genuine fault is not hidden)', async () => {
		let failShared!: (reason: Error) => void;
		const shared = runWithCache(
			'joined-run-genuine-fault',
			() =>
				new Promise<string>((_resolve, reject) => {
					failShared = reject;
				}),
			undefined,
			0,
		);
		const joiner = runWithCache(
			'joined-run-genuine-fault',
			async () => {
				throw new Error('genuine fault');
			},
			undefined,
			0,
		);
		await new Promise((resolve) => setTimeout(resolve, 0));
		failShared(new Error('first failure'));
		await expect(shared).rejects.toThrow('first failure');
		await expect(joiner).rejects.toThrow('genuine fault');
	});

	it('several joiners of one failed run start one new run between them, not one each', async () => {
		let failShared!: (reason: Error) => void;
		const shared = runWithCache(
			'joined-run-fails-many',
			() =>
				new Promise<string>((_resolve, reject) => {
					failShared = reject;
				}),
			undefined,
			0,
		);
		let finishRerun!: (value: string) => void;
		const rerunGate = new Promise<string>((resolve) => {
			finishRerun = resolve;
		});
		let running = 0;
		let maxRunning = 0;
		const rerun = vi.fn(async () => {
			running++;
			maxRunning = Math.max(maxRunning, running);
			try {
				return await rerunGate;
			} finally {
				running--;
			}
		});
		const joiners = Array.from({ length: 5 }, () => runWithCache('joined-run-fails-many', rerun, undefined, 0));
		await new Promise((resolve) => setTimeout(resolve, 0));
		expect(rerun).not.toHaveBeenCalled();

		failShared(new Error('the request that started this run was canceled'));
		await expect(shared).rejects.toThrow('canceled');
		await new Promise((resolve) => setTimeout(resolve, 0));
		finishRerun('measured once');

		expect(await Promise.all(joiners)).toEqual(Array(5).fill('measured once'));
		expect(rerun).toHaveBeenCalledOnce();
		expect(maxRunning).toBe(1);
	});
});

describe('runWithCache', () => {
	it('returns cached value when available', async () => {
		IN_MEMORY_CACHE.set('rw:hit', 'cached-value');
		const run = vi.fn().mockResolvedValue('fresh-value');
		const result = await runWithCache('rw:hit', run);
		expect(result).toBe('cached-value');
		expect(run).not.toHaveBeenCalled();
	});

	it('calls run() and caches result on cache miss', async () => {
		const run = vi.fn().mockResolvedValue('computed');
		const result = await runWithCache('rw:miss', run);
		expect(result).toBe('computed');
		expect(run).toHaveBeenCalledOnce();
		// Value should now be in cache
		expect(IN_MEMORY_CACHE.get('rw:miss')).toBe('computed');
	});

	it('passes custom ttlSeconds to cacheSet', async () => {
		const mockKV = {
			get: vi.fn().mockResolvedValue(null),
			put: vi.fn().mockResolvedValue(undefined),
		};
		const run = vi.fn().mockResolvedValue('data');
		await runWithCache('rw:ttl', run, mockKV as unknown as KVNamespace, 600);
		expect(mockKV.put).toHaveBeenCalledWith('rw:ttl', JSON.stringify('data'), { expirationTtl: 600 });
	});

	it('bypasses cache when skipCache is true', async () => {
		IN_MEMORY_CACHE.set('rw:skip', 'stale');
		const run = vi.fn().mockResolvedValue('fresh');
		const result = await runWithCache('rw:skip', run, undefined, undefined, true);
		expect(result).toBe('fresh');
		expect(run).toHaveBeenCalledOnce();
		// The fresh value should now be cached
		expect(IN_MEMORY_CACHE.get('rw:skip')).toBe('fresh');
	});

	it('uses cache when skipCache is false (default)', async () => {
		IN_MEMORY_CACHE.set('rw:noskip', 'cached');
		const run = vi.fn().mockResolvedValue('fresh');
		const result = await runWithCache('rw:noskip', run, undefined, undefined, false);
		expect(result).toBe('cached');
		expect(run).not.toHaveBeenCalled();
	});
});

describe('runWithCache — cross-isolate dedup', () => {
	it('writes sentinel to KV before executing on cache miss', async () => {
		const mockKV = {
			get: vi
				.fn()
				.mockResolvedValueOnce(null) // cacheGet
				.mockResolvedValueOnce(null), // sentinel check
			put: vi.fn().mockResolvedValue(undefined),
			delete: vi.fn().mockResolvedValue(undefined),
		};
		const run = vi.fn().mockResolvedValue('computed');
		await runWithCache('sentinel:write', run, mockKV as unknown as KVNamespace);
		expect(run).toHaveBeenCalledOnce();
		// Sentinel was written (second put call — first is the result cache write)
		const sentinelPut = mockKV.put.mock.calls.find((c: unknown[]) => c[0] === 'sentinel:write:computing');
		expect(sentinelPut).toBeDefined();
	});

	it('writes sentinel with 10-second TTL', async () => {
		const mockKV = {
			get: vi
				.fn()
				.mockResolvedValueOnce(null) // cacheGet
				.mockResolvedValueOnce(null), // sentinel check
			put: vi.fn().mockResolvedValue(undefined),
			delete: vi.fn().mockResolvedValue(undefined),
		};
		const run = vi.fn().mockResolvedValue('result');
		await runWithCache('sentinel:ttl', run, mockKV as unknown as KVNamespace);
		const sentinelPut = mockKV.put.mock.calls.find((c: unknown[]) => c[0] === 'sentinel:ttl:computing');
		expect(sentinelPut).toBeDefined();
		// Sentinel TTL is 60s — Cloudflare KV's minimum expirationTtl (values
		// below 60 are rejected, which made the previous 10s sentinel a no-op).
		// Explicit deletes remain the real cleanup; the TTL is crash GC only.
		expect(sentinelPut![2]).toEqual({ expirationTtl: 60 });
	});

	it('cleans up sentinel after successful computation', async () => {
		const mockKV = {
			get: vi
				.fn()
				.mockResolvedValueOnce(null) // cacheGet
				.mockResolvedValueOnce(null), // sentinel check
			put: vi.fn().mockResolvedValue(undefined),
			delete: vi.fn().mockResolvedValue(undefined),
		};
		const run = vi.fn().mockResolvedValue('result');
		await runWithCache('sentinel:cleanup', run, mockKV as unknown as KVNamespace);
		expect(mockKV.delete).toHaveBeenCalledWith('sentinel:cleanup:computing');
	});

	it('cleans up sentinel on computation failure', async () => {
		const mockKV = {
			get: vi
				.fn()
				.mockResolvedValueOnce(null) // cacheGet
				.mockResolvedValueOnce(null), // sentinel check
			put: vi.fn().mockResolvedValue(undefined),
			delete: vi.fn().mockResolvedValue(undefined),
		};
		const run = vi.fn().mockRejectedValue(new Error('fail'));
		await expect(runWithCache('sentinel:fail', run, mockKV as unknown as KVNamespace)).rejects.toThrow('fail');
		expect(mockKV.delete).toHaveBeenCalledWith('sentinel:fail:computing');
	});

	it('polls and returns result when sentinel exists and result appears', async () => {
		const mockKV = {
			get: vi
				.fn()
				.mockResolvedValueOnce(null) // cacheGet — no cached result
				.mockResolvedValueOnce('12345') // sentinel exists (another isolate computing)
				.mockResolvedValueOnce('polled-result'), // poll attempt 1 succeeds
			put: vi.fn().mockResolvedValue(undefined),
			delete: vi.fn().mockResolvedValue(undefined),
		};
		const run = vi.fn().mockResolvedValue('should-not-run');
		const result = await runWithCache('sentinel:poll', run, mockKV as unknown as KVNamespace);
		expect(result).toBe('polled-result');
		expect(run).not.toHaveBeenCalled();
	});

	it('falls back to execution when polling exhausts without result (3 polls)', async () => {
		const mockKV = {
			get: vi
				.fn()
				.mockResolvedValueOnce(null) // cacheGet — no cached result
				.mockResolvedValueOnce('12345') // sentinel exists
				.mockResolvedValueOnce(null) // poll 1 (250ms) — nothing
				.mockResolvedValueOnce(null) // poll 2 (500ms) — nothing
				.mockResolvedValueOnce(null), // poll 3 (750ms) — nothing
			put: vi.fn().mockResolvedValue(undefined),
			delete: vi.fn().mockResolvedValue(undefined),
		};
		const run = vi.fn().mockResolvedValue('fallback-executed');
		const result = await runWithCache('sentinel:exhaust', run, mockKV as unknown as KVNamespace);
		expect(result).toBe('fallback-executed');
		expect(run).toHaveBeenCalledOnce();
	});

	it('does not delete another isolate sentinel when polling exhausts and run executes', async () => {
		const mockKV = {
			get: vi
				.fn()
				.mockResolvedValueOnce(null) // cacheGet — no cached result
				.mockResolvedValueOnce('12345') // sentinel held by another isolate
				.mockResolvedValue(null), // every poll — nothing
			put: vi.fn().mockResolvedValue(undefined),
			delete: vi.fn().mockResolvedValue(undefined),
		};
		const run = vi.fn().mockResolvedValue('fallback-executed');
		const result = await runWithCache('sentinel:foreign', run, mockKV as unknown as KVNamespace);
		expect(result).toBe('fallback-executed');
		expect(run).toHaveBeenCalledOnce();
		// We never wrote the sentinel, so we must not delete the other isolate's.
		expect(mockKV.delete).not.toHaveBeenCalled();
		expect(mockKV.put.mock.calls.find((c: unknown[]) => c[0] === 'sentinel:foreign:computing')).toBeUndefined();
	});

	it('skips sentinel logic when KV is unavailable', async () => {
		const run = vi.fn().mockResolvedValue('no-kv');
		const result = await runWithCache('sentinel:nokv', run);
		expect(result).toBe('no-kv');
		expect(run).toHaveBeenCalledOnce();
	});

	it('skips sentinel logic when skipCache is true', async () => {
		const mockKV = {
			get: vi.fn().mockResolvedValue(null),
			put: vi.fn().mockResolvedValue(undefined),
			delete: vi.fn().mockResolvedValue(undefined),
		};
		const run = vi.fn().mockResolvedValue('forced');
		const result = await runWithCache('sentinel:skip', run, mockKV as unknown as KVNamespace, undefined, true);
		expect(result).toBe('forced');
		// Sentinel check should NOT have been called (only the result cache put)
		const sentinelCheck = mockKV.get.mock.calls.find((c: unknown[]) => c[0] === 'sentinel:skip:computing');
		expect(sentinelCheck).toBeUndefined();
		// No sentinel was written, so no wasted KV delete either
		expect(mockKV.delete).not.toHaveBeenCalled();
	});

	it('degrades gracefully when KV sentinel operations fail', async () => {
		const mockKV = {
			get: vi
				.fn()
				.mockResolvedValueOnce(null) // cacheGet
				.mockRejectedValueOnce(new Error('KV down')), // sentinel check fails
			put: vi.fn().mockResolvedValue(undefined),
			delete: vi.fn().mockResolvedValue(undefined),
		};
		const run = vi.fn().mockResolvedValue('degraded-ok');
		const result = await runWithCache('sentinel:degrade', run, mockKV as unknown as KVNamespace);
		expect(result).toBe('degraded-ok');
		expect(run).toHaveBeenCalledOnce();
	});
});

describe('runWithCache sentinel lifecycle', () => {
	function makeMockKv() {
		const store = new Map<string, { value: string; expiresAt?: number }>();
		const writeLog: Array<{ key: string; value: string; ttl?: number; op: 'put' | 'delete' }> = [];
		const kv = {
			async get(key: string) {
				const e = store.get(key);
				if (!e) return null;
				if (e.expiresAt && Date.now() > e.expiresAt) {
					store.delete(key);
					return null;
				}
				return e.value;
			},
			async put(key: string, value: string, opts?: { expirationTtl?: number }) {
				const expiresAt = opts?.expirationTtl ? Date.now() + opts.expirationTtl * 1000 : undefined;
				store.set(key, { value, expiresAt });
				writeLog.push({ key, value, ttl: opts?.expirationTtl, op: 'put' });
			},
			async delete(key: string) {
				store.delete(key);
				writeLog.push({ key, value: '', op: 'delete' });
			},
		} as unknown as KVNamespace;
		return { kv, writeLog, store };
	}

	it('sentinel TTL is exactly the KV 60s minimum', async () => {
		// Cloudflare KV rejects expirationTtl < 60, so the sentinel must use
		// exactly 60 — any lower and the put throws, killing cross-isolate
		// stampede dedup; any higher needlessly extends the crash-GC window
		// (explicit deletes remain the real cleanup).
		const { kv, writeLog } = makeMockKv();
		const { runWithCache } = await import('../src/lib/cache');
		await runWithCache('sentinel-ttl-key', async () => ({ ok: true }), kv);
		const sentinelWrite = writeLog.find((e) => e.op === 'put' && e.key === 'sentinel-ttl-key:computing');
		expect(sentinelWrite).toBeDefined();
		expect(sentinelWrite!.ttl).toBe(60);
	});

	it('sentinel is deleted in finally even when run() throws', async () => {
		const { kv, store } = makeMockKv();
		const { runWithCache } = await import('../src/lib/cache');
		await expect(
			runWithCache(
				'sentinel-throw-key',
				async () => {
					throw new Error('boom');
				},
				kv,
			),
		).rejects.toThrow('boom');
		expect(store.get('sentinel-throw-key:computing')).toBeUndefined();
	});

	it('sentinel delete happens AFTER result put (racing poller sees result first)', async () => {
		const { kv, writeLog } = makeMockKv();
		const { runWithCache } = await import('../src/lib/cache');
		await runWithCache('sentinel-order-key', async () => ({ hit: true }), kv);
		const putResultIdx = writeLog.findIndex((e) => e.op === 'put' && e.key === 'sentinel-order-key');
		const deleteSentinelIdx = writeLog.findIndex((e) => e.op === 'delete' && e.key === 'sentinel-order-key:computing');
		expect(putResultIdx).toBeGreaterThanOrEqual(0);
		expect(deleteSentinelIdx).toBeGreaterThanOrEqual(0);
		expect(deleteSentinelIdx).toBeGreaterThan(putResultIdx);
	});
});

describe('runWithCache — skipSentinel flag', () => {
	afterEach(() => {
		IN_MEMORY_CACHE.clear();
		vi.restoreAllMocks();
	});

	it('skipSentinel:true, cold miss: result is returned and cached; no sentinel kv.get/put/delete', async () => {
		const mockKV = {
			get: vi.fn().mockResolvedValue(null), // persistent: main-key lookup returns null (miss)
			put: vi.fn().mockResolvedValue(undefined),
			delete: vi.fn().mockResolvedValue(undefined),
		};
		const { runWithCache } = await import('../src/lib/cache');
		const run = vi.fn().mockResolvedValue('computed-skip-sentinel');
		const result = await runWithCache('ss:miss', run, mockKV as unknown as KVNamespace, 300, false, undefined, true);

		// Result is correct
		expect(result).toBe('computed-skip-sentinel');
		expect(run).toHaveBeenCalledOnce();

		// Main-key cacheGet still fires (exactly 1 kv.get for the main key, no sentinel read)
		expect(mockKV.get).toHaveBeenCalledWith('ss:miss', 'json');
		expect(mockKV.get).toHaveBeenCalledTimes(1);

		// Result is written to KV
		const resultPut = mockKV.put.mock.calls.find((c: unknown[]) => c[0] === 'ss:miss');
		expect(resultPut).toBeDefined();

		// NO sentinel kv.put (`:computing` key must not appear)
		const sentinelPut = mockKV.put.mock.calls.find((c: unknown[]) => (c[0] as string).endsWith(':computing'));
		expect(sentinelPut).toBeUndefined();

		// NO kv.delete at all
		expect(mockKV.delete).not.toHaveBeenCalled();
	});

	it('skipSentinel default (false), cold miss: sentinel IS written and deleted — current behavior preserved', async () => {
		const mockKV = {
			get: vi
				.fn()
				.mockResolvedValueOnce(null) // cacheGet — main key miss
				.mockResolvedValueOnce(null), // sentinel check — nobody else computing
			put: vi.fn().mockResolvedValue(undefined),
			delete: vi.fn().mockResolvedValue(undefined),
		};
		const { runWithCache } = await import('../src/lib/cache');
		const run = vi.fn().mockResolvedValue('computed-default');
		await runWithCache('ss:default', run, mockKV as unknown as KVNamespace, 300, false, undefined);

		// Sentinel was read (2 kv.get calls: main key + sentinel)
		expect(mockKV.get).toHaveBeenCalledTimes(2);
		expect(mockKV.get).toHaveBeenCalledWith('ss:default:computing');

		// Sentinel was written
		const sentinelPut = mockKV.put.mock.calls.find((c: unknown[]) => c[0] === 'ss:default:computing');
		expect(sentinelPut).toBeDefined();

		// Sentinel was cleaned up
		expect(mockKV.delete).toHaveBeenCalledWith('ss:default:computing');
	});

	it('skipSentinel:true, cache HIT: returns cached value; no run(), no puts, no deletes', async () => {
		const mockKV = {
			get: vi.fn().mockResolvedValue({ cached: true }), // main key is a hit
			put: vi.fn().mockResolvedValue(undefined),
			delete: vi.fn().mockResolvedValue(undefined),
		};
		const { runWithCache } = await import('../src/lib/cache');
		const run = vi.fn().mockResolvedValue('should-not-run');
		const result = await runWithCache('ss:hit', run, mockKV as unknown as KVNamespace, 300, false, undefined, true);

		expect(result).toEqual({ cached: true });
		expect(run).not.toHaveBeenCalled();
		expect(mockKV.put).not.toHaveBeenCalled();
		expect(mockKV.delete).not.toHaveBeenCalled();
	});
});

describe('buildScanCheckInflightKey (SQ-561)', () => {
	it('never equals the direct check_* key for the same domain and check', () => {
		// A scan and a direct call compute different results for one check, so they must not share
		// an in-flight promise; scans still share one key with each other.
		for (const check of ['ssl', 'dkim', 'mx', 'ptr']) {
			expect(buildScanCheckInflightKey('example.com', check)).not.toBe(buildCheckCacheKey('example.com', check));
			expect(buildScanCheckInflightKey('example.com', check)).toBe(buildScanCheckInflightKey('example.com', check));
		}
	});
});
