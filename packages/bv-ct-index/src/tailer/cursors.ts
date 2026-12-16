// SPDX-License-Identifier: BUSL-1.1
/** Read the shard's current positions and atomically commit sent ranges, errors and provider backoff. */
import type { TailedLog } from './ct';
import { restoreRetry } from './paging';

// Only look up this shard's logs. Start at the requested IDs so a hold applies even to a new log with no cursor.
const RETRY_PREFIX = 'tailer_retry:';
const SELECT_CURSORS = `SELECT l.value AS log_id, c.next_index, CAST(m.v AS INTEGER) AS retry_at
FROM json_each(?1) l LEFT JOIN log_cursors c ON c.log_id = l.value
LEFT JOIN meta m ON m.k = '${RETRY_PREFIX}' || l.value`;
// One deadline per log. An overlapping shard with an earlier deadline cannot shorten the wait.
const SAVE_RETRY = `INSERT INTO meta (k, v) VALUES (?1, ?2)
ON CONFLICT(k) DO UPDATE SET v = excluded.v WHERE CAST(excluded.v AS INTEGER) > CAST(meta.v AS INTEGER)`;
const UPSERT_CURSOR = `INSERT INTO log_cursors (log_id, kind, url, next_index, tree_size, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
ON CONFLICT (log_id) DO UPDATE SET kind = excluded.kind, url = excluded.url, next_index = excluded.next_index,
	tree_size = excluded.tree_size, updated_at = excluded.updated_at
WHERE log_cursors.next_index IS ?7`;
const RECORD_ERROR = `INSERT INTO log_cursors (log_id, kind, url, last_error, last_error_at) VALUES (?1, ?2, ?3, ?4, ?5)
ON CONFLICT (log_id) DO UPDATE SET last_error = excluded.last_error, last_error_at = excluded.last_error_at`;

export interface CursorState {
	log: TailedLog;
	/** Initial next_index, used for compare-and-set so a concurrent shard cannot move this cursor backwards. */
	cursorAt: number | null;
	/** Only entries covered by successful sends may advance the cursor. */
	sentThrough: number | null;
	treeSize: number | null;
	error: string | null;
	/** Latest refusal time or explicit Retry-After deadline this tick, whichever is later. */
	retryAt: number;
}

export function rowsTouched(meta: { rows_read?: number; rows_written?: number } | undefined): number {
	return (meta?.rows_read ?? 0) + (meta?.rows_written ?? 0);
}

export async function readCursors(db: D1Database, logs: TailedLog[], now: number) {
	const cursors = await db
		.prepare(SELECT_CURSORS)
		.bind(JSON.stringify(logs.map((log) => log.logId)))
		.all<{ log_id: string; next_index: number | null; retry_at: number | null }>();
	for (const row of cursors.results) if (row.retry_at !== null) restoreRetry(row.log_id, row.retry_at, now);
	const cursorAt = new Map(cursors.results.map((row) => [row.log_id, row.next_index]));
	return { cursorAt, rows: rowsTouched(cursors.meta) };
}

/** Only pressure writes a backoff timestamp. A healthy tick neither refreshes it nor clears a concurrent hold. */
export async function commitCursors(db: D1Database, states: CursorState[], now: number) {
	let rows = 0;
	const at = new Date(now).toISOString();
	const writable = states.filter((s) => s.treeSize !== null);
	const statements = [
		...writable.map((s) => db.prepare(UPSERT_CURSOR).bind(s.log.logId, s.log.kind, s.log.url, s.sentThrough, s.treeSize, at, s.cursorAt)),
		...states.filter((s) => s.error).map((s) => db.prepare(RECORD_ERROR).bind(s.log.logId, s.log.kind, s.log.url, s.error, at)),
		...states.filter((s) => s.retryAt > 0).map((s) => db.prepare(SAVE_RETRY).bind(RETRY_PREFIX + s.log.logId, String(s.retryAt))),
	];
	const results = statements.length > 0 ? await db.batch(statements) : [];
	for (const result of results) rows += rowsTouched(result.meta);
	// Only the first group of statements updates positions. A lost compare-and-set changes zero rows.
	const written = results.slice(0, writable.length).reduce((count, result) => count + result.meta.changes, 0);
	return { rows, written };
}
