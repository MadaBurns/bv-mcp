// SPDX-License-Identifier: BUSL-1.1
/**
 * Page size for RFC 6962 and concurrency for both log formats. The D1 meta table stores one timestamp per pressured log:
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
/** Tiny replies need more corroboration because a transient cut to one entry can exhaust the fetch budget. */
export const LEARN_CONSECUTIVE = 2;
export const LEARN_CONSECUTIVE_SMALL = 4;
export const MIN_TRUSTED_PAGE = 8;

export function capEvidenceNeeded(length: number): number {
	return length < MIN_TRUSTED_PAGE ? LEARN_CONSECUTIVE_SMALL : LEARN_CONSECUTIVE;
}

/** A larger reply disproves the proposed cap. A clipped final request cannot corroborate it. */
export function corroboratesCap(
	length: number,
	later: PromiseSettledResult<unknown[]>[],
	ranges: Array<[number, number]>,
	largestServed = 0,
): boolean {
	if (largestServed > length) return false;
	let matches = 1;
	for (const [i, page] of later.entries()) {
		if (page.status === 'rejected') continue;
		const [start, end] = ranges[i]!;
		if (page.value.length > length) return false;
		if (end - start + 1 > length && page.value.length === length) matches++;
	}
	return matches >= capEvidenceNeeded(length);
}

interface Paging {
	/** Entries per page corroborated by multiple matching short replies. */
	cap: number | null;
	/** What requests ask for: RFC6962_PAGE, or STEPPED_DOWN_PAGE after a timeout. */
	limit: number;
	/** Consecutive successful pages at the current size. */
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

/** Future deadline shared by tail and backfill. D1's ISO hold column requires a four-digit year. */
export function retryAfterDeadline(now: number, retryAfter: string | null): number {
	if (!retryAfter) return 0;
	const raw = retryAfter.trim();
	// Do not let Date.parse interpret malformed seconds as a calendar year.
	const retryAt = /^\d+$/.test(raw) ? now + Number(raw) * 1000 : /^[a-z]{3}, /i.test(raw) ? Date.parse(raw) : NaN;
	return Number.isSafeInteger(retryAt) && retryAt > now && retryAt < Date.UTC(10_000, 0, 1) ? retryAt : 0;
}

/** Re-read the gap alone after a timeout. On 429, the caller also stops this tick, even for Retry-After: 0. */
export function reduceWindow(logId: string, now: number, retryAfter: string | null = null): number {
	const entry = pagingOf(logId);
	// Count a burst of sibling failures once. A new refusal on the next tick matters
	// even if the log was already serial or had just reopened the full window.
	const sinceHold = now - entry.retryAt;
	const recent = entry.retryAt > 0 && sinceHold >= 30_000 && sinceHold <= MAX_SERIAL_TICKS * 60_000;
	if (recent || (entry.parallelism > 1 && entry.parallelism < WINDOW)) {
		entry.recoveryTicks = Math.min(MAX_SERIAL_TICKS, entry.recoveryTicks * 2);
	}
	entry.parallelism = 1;
	entry.cleanTicks = 0;
	entry.good = 0;
	entry.retryAt = Math.max(now, entry.retryAt, retryAfterDeadline(now, retryAfter));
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

/** Inclusive request ranges up to the exclusive visit end. After step-down the first request
 * ends on the next page boundary so the remaining requests line up with the log's cuts. */
export function pageRanges(
	logId: string,
	start: number,
	visitEnd: number,
	fetchesLeft: number,
	smallAligned = false,
): Array<[number, number]> {
	const size = Math.min(pageSizeOf(logId), smallAligned ? STEPPED_DOWN_PAGE : RFC6962_PAGE);
	const aligned = smallAligned || isAligned(logId);
	// After a step-up, finish the partial block before probing a full aligned page.
	const probe = size === RFC6962_PAGE && paging.get(logId)?.steppedUp;
	const count = Math.min(windowSizeOf(logId), fetchesLeft);
	const ranges: Array<[number, number]> = [];
	while (start < visitEnd && ranges.length < count) {
		const width = probe && start % size !== 0 ? STEPPED_DOWN_PAGE : size;
		const stop = aligned || probe ? start - (start % width) + width : start + width;
		ranges.push([start, Math.min(stop, visitEnd) - 1]);
		start = stop;
	}
	return ranges;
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
		if (entry.cap !== null) {
			entry.good++;
			return;
		}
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

/** Remember a corroborated cap without overriding the timeout step-down. */
export function learnCap(logId: string, entries: number): void {
	const entry = pagingOf(logId);
	entry.cap = entries;
	entry.good = 0;
}

/** Once per tick, give a recovered log a chance to serve a larger page from the actual cursor.
 * This replaces a normal request. It never probes through a hold or adds another request lane. */
export function reconsiderCap(logId: string): void {
	const entry = paging.get(logId);
	if (!entry || entry.cap === null || entry.limit < RFC6962_PAGE || entry.good < STEP_UP_AFTER_PAGES) return;
	entry.cap = null;
	entry.good = 0;
}
