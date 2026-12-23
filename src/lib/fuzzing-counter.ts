// SPDX-License-Identifier: BUSL-1.1

/**
 * KV-backed sliding-window counter for fuzzing-detection events.
 *
 * Key shape: `fuzz:p:<principalId>:e:<bucketEpoch10s>:<kind>` → integer count.
 * Each write coalesces into the 10-second bucket (`floor(epochSec / 10) * 10`)
 * to keep KV op counts bounded under high-volume bursts. The count is a floor,
 * not a total: each write reads the old value and puts back one more, so requests
 * that run in parallel overwrite each other and a whole burst in one bucket may
 * count as about one. Sequential probing counts correctly; a parallel burst can
 * stay under the threshold.
 *
 * TTL is {@link COUNTER_TTL_SECONDS}: long enough that a burst recorded right after one
 * 15-minute cron tick is still readable at the next tick (see handleFuzzingScan).
 */

import type { FuzzKind, FuzzEvent } from './fuzzing-detector';

const BUCKET_SECONDS = 10;

/**
 * Counter-key lifetime AND the maximum look-back handleFuzzingScan applies. The scan is driven by
 * the 15-minute cron (900 s) and scores a 60 s sliding window, so a key must survive one full
 * inter-tick interval plus a window (960 s) or a burst shortly after a tick expires unscored.
 * 1200 s gives that with slack; readers filter by bucket epoch so older entries are inert.
 */
export const COUNTER_TTL_SECONDS = 1200;
const KEY_PREFIX = 'fuzz:p:';

function bucketEpoch(epochSec: number): number {
	return Math.floor(epochSec / BUCKET_SECONDS) * BUCKET_SECONDS;
}

function keyFor(principalId: string, bucket: number, kind: FuzzKind): string {
	return `${KEY_PREFIX}${principalId}:e:${bucket}:${kind}`;
}

function principalPrefix(principalId: string): string {
	return `${KEY_PREFIX}${principalId}:e:`;
}

/**
 * Increment the counter for the given principal+kind in the current 10s bucket.
 * Errors are swallowed — fuzzing detection must never break the request path.
 */
export async function recordEvent(kv: KVNamespace, principalId: string, kind: FuzzKind, epochSec: number): Promise<void> {
	try {
		const bucket = bucketEpoch(epochSec);
		const key = keyFor(principalId, bucket, kind);
		const current = await kv.get(key);
		const next = current === null ? 1 : Number.parseInt(current, 10) + 1;
		await kv.put(key, String(next), { expirationTtl: COUNTER_TTL_SECONDS });
	} catch {
		// Swallow — see chaos test "KV down".
	}
}

/**
 * Read events for `principalId` whose bucket falls within `[nowSec - windowSeconds, nowSec]`.
 * Coalesced counts are expanded into one FuzzEvent per increment so the detector can
 * score uniformly without knowing about bucket aggregation.
 */
export async function readWindow(kv: KVNamespace, principalId: string, nowSec: number, windowSeconds: number): Promise<FuzzEvent[]> {
	try {
		const list = await kv.list({ prefix: principalPrefix(principalId) });
		const cutoff = nowSec - windowSeconds;
		const events: FuzzEvent[] = [];
		for (const k of list.keys) {
			// Key shape: fuzz:p:<principalId>:e:<bucket>:<kind>
			const tail = k.name.slice(principalPrefix(principalId).length); // `<bucket>:<kind>`
			const idx = tail.indexOf(':');
			if (idx < 0) continue;
			const bucket = Number.parseInt(tail.slice(0, idx), 10);
			const kind = tail.slice(idx + 1) as FuzzKind;
			if (Number.isNaN(bucket) || bucket < cutoff) continue;
			const raw = await kv.get(k.name);
			const count = raw === null ? 0 : Number.parseInt(raw, 10);
			for (let i = 0; i < count; i++) {
				events.push({ kind, epochSec: bucket });
			}
		}
		return events;
	} catch {
		return [];
	}
}
