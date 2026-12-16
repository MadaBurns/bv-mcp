// SPDX-License-Identifier: BUSL-1.1
/**
 * Page size and concurrency for each RFC 6962 log. The D1 meta table stores one timestamp per pressured log:
 * when the refusal happened or, if later, when Retry-After permits a request. Other tuning stays in the isolate.
 */

/** get-entries asks for this many entries; logs return fewer (measured 3 to 246 per page, and 32 on Google's logs). */
export const RFC6962_PAGE = 256;
/** Page size an RFC 6962 log steps down to after a timeout (a multiple of 32, which logs that cut pages cut at). */
export const STEPPED_DOWN_PAGE = 32;
/** Pages in a row that must succeed at a stepped-down size before the log is asked for RFC6962_PAGE again. */
export const STEP_UP_AFTER_PAGES = 24;
/** Each step-down that follows a step-up doubles the pages required, up to this. */
export const MAX_STEP_UP_AFTER_PAGES = 384;
/** Maximum number of pages fetched in parallel for one log. */
export const WINDOW = 4;
const MAX_SERIAL_TICKS = 8;

interface Paging {
	/** Entries per page the log has been seen to serve when fewer than RFC6962_PAGE (a short page, then a page with entries). */
	cap: number | null;
	/** What requests ask for: RFC6962_PAGE, or STEPPED_DOWN_PAGE after a timeout. */
	limit: number;
	/** Pages in a row that succeeded while stepped down. */
	good: number;
	/** Good pages needed to step back up. */
	required: number;
	/** The log stepped back up and has not stepped down since. */
	steppedUp: boolean;
	parallelism: number;
	/** Clean single-request ticks before another parallel probe. Repeated refusals back off independently of page size. */
	recoveryTicks: number;
	cleanTicks: number;
	retryAt: number;
}

const paging = new Map<string, Paging>();

export function resetPaging(): void {
	paging.clear();
}

function pagingOf(logId: string): Paging {
	let entry = paging.get(logId);
	if (!entry) {
		entry = {
			cap: null,
			limit: RFC6962_PAGE,
			good: 0,
			required: STEP_UP_AFTER_PAGES,
			steppedUp: false,
			parallelism: WINDOW,
			recoveryTicks: 1,
			cleanTicks: 0,
			retryAt: 0,
		};
		paging.set(logId, entry);
	}
	return entry;
}

export function windowSizeOf(logId: string): number {
	return paging.get(logId)?.parallelism ?? WINDOW;
}

export function retryPending(logId: string, now: number): boolean {
	return (paging.get(logId)?.retryAt ?? 0) > now;
}

/** A cold shard starts serially after recent pressure. An expired timestamp never delays the next request.
 * Do not reset a warm shard's recovery on every read of the same timestamp. */
export function restoreRetry(logId: string, retryAt: number, now: number): void {
	if (!Number.isSafeInteger(retryAt) || retryAt < now - MAX_SERIAL_TICKS * 60_000 || retryAt <= (paging.get(logId)?.retryAt ?? 0)) return;
	const entry = pagingOf(logId);
	entry.retryAt = retryAt;
	entry.parallelism = 1;
	entry.cleanTicks = 0;
}

/** Re-read the gap alone after a timeout. On 429, the caller also stops this tick, even for Retry-After: 0. */
export function reduceWindow(logId: string, now: number, retryAfter: string | null = null): number {
	const entry = pagingOf(logId);
	if (entry.parallelism > 1 && entry.parallelism < WINDOW) entry.recoveryTicks = Math.min(MAX_SERIAL_TICKS, entry.recoveryTicks * 2);
	entry.parallelism = 1;
	entry.cleanTicks = 0;
	entry.good = 0;
	entry.retryAt = Math.max(now, entry.retryAt);
	if (!retryAfter) return entry.retryAt;
	const raw = retryAfter.trim();
	// Do not let Date.parse interpret malformed seconds as a calendar year.
	const retryAt = /^\d+$/.test(raw) ? now + Number(raw) * 1000 : /^[a-z]{3}, /i.test(raw) ? Date.parse(raw) : NaN;
	if (Number.isSafeInteger(retryAt)) entry.retryAt = Math.max(entry.retryAt, retryAt);
	return entry.retryAt;
}

/** Add one slot after a clean tick, not after each page of a long visit. */
export function recoverWindow(logId: string, now: number): void {
	const entry = paging.get(logId);
	if (!entry || entry.retryAt > now || entry.parallelism >= WINDOW) return;
	if (entry.parallelism === 1 && ++entry.cleanTicks < entry.recoveryTicks) return;
	entry.parallelism++;
	if (entry.parallelism === WINDOW) entry.recoveryTicks = 1;
}

/** Entries a get-entries page asks for. */
export function pageSizeOf(logId: string): number {
	const entry = paging.get(logId);
	return entry ? Math.min(entry.cap ?? RFC6962_PAGE, entry.limit) : RFC6962_PAGE;
}

/** Whether requests are aligned to the page size: they are while the log is stepped down. */
export function isAligned(logId: string): boolean {
	return (paging.get(logId)?.limit ?? RFC6962_PAGE) < RFC6962_PAGE;
}

/**
 * Step-down rule: a timeout, or a short page that ends on a 32-entry boundary (the log cuts requests there), drops the
 * log from RFC6962_PAGE to STEPPED_DOWN_PAGE, and its requests are then aligned to that size. STEP_UP_AFTER_PAGES
 * successful pages in a row bring RFC6962_PAGE back; a step-down right after a step-up doubles that number (to
 * MAX_STEP_UP_AFTER_PAGES), so a log that cannot serve the big page is not asked for it every few windows.
 */
export function stepDown(logId: string): void {
	const entry = pagingOf(logId);
	if (entry.steppedUp) entry.required = Math.min(entry.required * 2, MAX_STEP_UP_AFTER_PAGES);
	entry.steppedUp = false;
	entry.limit = STEPPED_DOWN_PAGE;
	entry.good = 0;
}

/** A failed or empty page breaks consecutive success at either size without changing the learned limits. */
export function pageInterrupted(logId: string): void {
	const entry = paging.get(logId);
	if (entry) entry.good = 0;
}

/** A page of the log came back with entries. */
export function pageServed(logId: string): void {
	const entry = paging.get(logId);
	if (!entry) return;
	if (entry.limit >= RFC6962_PAGE) {
		// Back at the full size and holding: after STEP_UP_AFTER_PAGES good pages the doubled requirement is forgotten, so
		// an occasional timeout on a healthy log does not ratchet it towards MAX_STEP_UP_AFTER_PAGES for the isolate's life.
		if (entry.steppedUp && ++entry.good >= STEP_UP_AFTER_PAGES) {
			entry.steppedUp = false;
			entry.required = STEP_UP_AFTER_PAGES;
			entry.good = 0;
		}
		return;
	}
	if (++entry.good >= entry.required) {
		entry.limit = RFC6962_PAGE;
		entry.good = 0;
		entry.steppedUp = true;
	}
}

/** The log serves `entries` per page whatever is asked for. */
export function learnCap(logId: string, entries: number): void {
	pagingOf(logId).cap = entries;
}
