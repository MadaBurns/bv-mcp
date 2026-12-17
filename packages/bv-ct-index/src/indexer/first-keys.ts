// SPDX-License-Identifier: BUSL-1.1
/**
 * Optional first rows of a T0 names run. Its Bloom filter can establish that a domain is absent, but a popular
 * domain really is in almost every run, and its first names recur: one name re-issued all day is the first row
 * of the domain in a large share of the fresh runs (#1147). A bound alone cannot skip those runs, because the
 * tied row has to be folded from every one of them. So a hint carries the first row of the group whole, and a
 * prefix of the key after it as the lower bound of the rest. The reader folds that row without opening the run
 * and checks it against the block if the run is opened later. The bound never supplies a row or proves that
 * another row exists.
 *
 * Keep the existing run formats readable on rollback. A bounded set of meta slots is shared across generations.
 * A collision just evicts the previous hint: each line's checksum covers the line and the immutable R2 object key.
 */
import { LABEL_SEPARATOR, parseRow } from '../codec';
import type { RunRow } from '../types';

const MIN_ROWS = 16;
const MAX_GROUPS = 8;
const MAX_KEY = 96;
/** A longer first row gets no hint, so one slot stays a few kilobytes at most. */
const MAX_ROW = 640;
const CHECKSUM_CHARS = 44; // Base64 SHA-256.
const MAX_LINE = MAX_ROW + 1 + MAX_KEY + 1 + CHECKSUM_CHARS;
const MAX_VALUE = MAX_GROUPS * (1 + MAX_LINE); // Each line follows a newline: row columns, next key, checksum.
const encoder = new TextEncoder();

/** Three random hex digits just before .names.run, at most 4096 slots. Use the same expression on both paths. */
function slot(column: 'r2_key' | '?1'): string {
	return `'ct_first_v2:' || substr(${column}, -${'.names.run'.length + 3}, 3)`;
}

async function checksum(r2Key: string, payload: string): Promise<string> {
	const data = encoder.encode(r2Key + '\n' + payload);
	return btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.digest('SHA-256', data))));
}

/** Two-label groups are contiguous in the sorted, deduplicated stream. Only keep the largest useful groups. */
export class FirstKeys {
	private readonly groups: Array<{ line: string; count: number }> = [];
	private prefix = '';
	private first = '';
	private next = '';
	private count = 0;

	/** `line` is the row as the run stores it (codec rowLine), newline included. */
	add(prefix: string, key: string, line: string): void {
		if (prefix !== this.prefix) {
			this.close();
			this.prefix = prefix;
			this.first = line.slice(0, -1);
			this.next = '';
		} else if (this.count === 1) {
			this.next = key.slice(0, MAX_KEY);
		}
		this.count++;
	}

	private close(): void {
		const count = this.count;
		this.count = 0;
		if (count < MIN_ROWS || this.first.length > MAX_ROW) return;
		this.groups.push({ line: `${this.first}\t${this.next}`, count });
		this.groups.sort((a, b) => b.count - a.count);
		if (this.groups.length > MAX_GROUPS) this.groups.pop();
	}

	async statement(db: D1Database, r2Key: string): Promise<D1PreparedStatement | null> {
		this.close();
		if (!this.groups.length) return null;
		const lines = await Promise.all(this.groups.map(async ({ line }) => `\n${line}\t${await checksum(r2Key, line)}`));
		return db
			.prepare(`INSERT INTO meta (k, v) VALUES (${slot('?1')}, ?2) ON CONFLICT (k) DO UPDATE SET v = excluded.v`)
			.bind(r2Key, lines.join(''));
	}
}

/**
 * The hint line of the scanned domain, or NULL. Only two-label first pages can use it: no lookup for deferred runs,
 * siblings or later pages. A line starts with its row's key, which is the domain's own key (then a tab) or a name
 * under it (then the label separator), and no field holds a raw newline, so the search cannot match inside a line.
 */
export function firstKeysColumn(lo: string): string {
	if (lo.split(LABEL_SEPARATOR).length !== 2) return '';
	return `, CASE WHEN tier = 0 AND key_lo < ?2 THEN (
		SELECT substr(v, p + 1, instr(substr(v, p + 1) || char(10), char(10)) - 1) FROM (
			SELECT v, max(instr(v, char(10) || ?2 || char(1)), instr(v, char(10) || ?2 || char(9))) AS p
			FROM meta WHERE k = ${slot('r2_key')} AND typeof(v) = 'text' AND length(CAST(v AS BLOB)) <= ${MAX_VALUE}
		) WHERE p > 0
	) END AS first_keys`;
}

export interface FirstRow {
	/** The first row of the run at or under `lo`. */
	row: RunRow;
	/** No later row of the run under `lo` is below this. */
	next: string;
}

/** Newlines cannot occur in a row line. An unknown, stale or damaged hint leaves the run to be read as usual. */
export async function firstRow(line: unknown, r2Key: string, lo: string): Promise<FirstRow | null> {
	if (typeof line !== 'string' || line.length > MAX_LINE || line.includes('\n')) return null;
	const sumAt = line.lastIndexOf('\t');
	const nextAt = line.lastIndexOf('\t', sumAt - 1);
	if (nextAt < 1) return null;
	const next = line.slice(nextAt + 1, sumAt);
	const prefix = lo + LABEL_SEPARATOR;
	if (!next.startsWith(prefix) || line.slice(sumAt + 1) !== (await checksum(r2Key, line.slice(0, sumAt)))) return null;
	try {
		const row = parseRow(line.slice(0, nextAt));
		return row.key === lo || row.key.startsWith(prefix) ? { row, next } : null;
	} catch {
		return null;
	}
}
