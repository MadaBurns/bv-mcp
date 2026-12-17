// SPDX-License-Identifier: BUSL-1.1
/**
 * Optional lower bounds for a T0 names run. Its Bloom filter can establish that a domain is absent, but a popular
 * domain really is in almost every run. Most of those hits can start beyond the first page. A prefix of the first
 * matching key is a lower bound even when truncated. It never supplies a row or proves that a row is live.
 *
 * Keep the existing run formats readable on rollback. A bounded set of meta slots is shared across generations.
 * A collision just evicts the previous hint: the checksum covers both the payload and the immutable R2 object key.
 */
import { LABEL_SEPARATOR } from '../codec';

const MIN_ROWS = 16;
const MAX_GROUPS = 8;
const MAX_KEY = 96;
const SUFFIX_CHARS = 16;
const CHECKSUM_CHARS = 44; // Base64 SHA-256.
const MAX_VALUE = CHECKSUM_CHARS + MAX_GROUPS * (1 + MAX_KEY); // Newline-delimited ASCII keys.
const encoder = new TextEncoder();

/** Three random hex digits just before .names.run, at most 4096 slots. Use the same expression on both paths. */
function slot(column: 'r2_key' | '?1'): string {
	return `'ct_first_v1:' || substr(${column}, -${'.names.run'.length + 3}, 3)`;
}

async function checksum(r2Key: string, payload: string): Promise<string> {
	const data = encoder.encode(r2Key + '\n' + payload);
	return btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.digest('SHA-256', data))));
}

/** Two-label groups are contiguous in the sorted, deduplicated stream. Only keep the largest useful groups. */
export class FirstKeys {
	private readonly groups: Array<{ first: string; count: number }> = [];
	private prefix = '';
	private first = '';
	private count = 0;

	add(prefix: string, key: string): void {
		if (prefix !== this.prefix) {
			this.close();
			this.prefix = prefix;
			this.first = key.slice(0, Math.min(MAX_KEY, prefix.length + 1 + SUFFIX_CHARS));
		}
		this.count++;
	}

	private close(): void {
		// An exact apex hit must still be consulted before the first result.
		const count = this.count;
		this.count = 0;
		if (count < MIN_ROWS || this.first.length <= this.prefix.length + 1) return;
		this.groups.push({ first: this.first, count });
		this.groups.sort((a, b) => b.count - a.count);
		if (this.groups.length > MAX_GROUPS) this.groups.pop();
	}

	async statement(db: D1Database, r2Key: string): Promise<D1PreparedStatement | null> {
		this.close();
		if (!this.groups.length) return null;
		const payload = this.groups.map((group) => group.first).join('\n');
		const value = (await checksum(r2Key, payload)) + '\n' + payload;
		return db.prepare(`INSERT INTO meta (k, v) VALUES (${slot('?1')}, ?2) ON CONFLICT (k) DO UPDATE SET v = excluded.v`).bind(r2Key, value);
	}
}

/** Only two-label first pages can use these bounds. Don't look up hints for deferred runs, siblings or later pages. */
export function firstKeysColumn(lo: string): string {
	if (lo.split(LABEL_SEPARATOR).length !== 2) return '';
	return `, CASE WHEN tier = 0 AND key_lo < ?2 THEN (
		SELECT v FROM meta WHERE k = ${slot('r2_key')} AND typeof(v) = 'text' AND length(CAST(v AS BLOB)) <= ${MAX_VALUE}
	) END AS first_keys`;
}

/** Newlines cannot occur in codec keys. Unknown, stale or damaged hints leave the original merge bound intact. */
export async function firstKeyBound(value: unknown, r2Key: string, lo: string): Promise<string | null> {
	if (typeof value !== 'string' || value.length > MAX_VALUE || value[CHECKSUM_CHARS] !== '\n') return null;
	const payload = value.slice(CHECKSUM_CHARS + 1);
	const prefix = lo + LABEL_SEPARATOR;
	const key = payload.split('\n').find((candidate) => candidate.startsWith(prefix));
	if (!key || value.slice(0, CHECKSUM_CHARS) !== (await checksum(r2Key, payload))) return null;
	return key;
}
