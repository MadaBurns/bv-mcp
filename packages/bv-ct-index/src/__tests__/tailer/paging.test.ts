// SPDX-License-Identifier: BUSL-1.1
import { beforeEach, describe, expect, it } from 'vitest';
import {
	MAX_STEP_UP_AFTER_PAGES,
	RFC6962_PAGE,
	STEPPED_DOWN_PAGE,
	STEP_UP_AFTER_PAGES,
	WINDOW,
	corroboratesCap,
	isAligned,
	learnCap,
	pageRanges,
	pageServed,
	pageSizeOf,
	reconsiderCap,
	recoverWindow,
	reduceWindow,
	resetPaging,
	restoreRetry,
	retryPending,
	stepDown,
	windowSizeOf,
} from '../../tailer/paging';

const serve = (logId: string, pages: number) => {
	for (let i = 0; i < pages; i++) pageServed(logId);
};

/** Good pages a stepped-down log needs before it asks for the full size again. */
const pagesToStepUp = (logId: string) => {
	let pages = 0;
	while (pageSizeOf(logId) < RFC6962_PAGE) {
		pageServed(logId);
		pages++;
		if (pages > MAX_STEP_UP_AFTER_PAGES * 2) throw new Error('never stepped up');
	}
	return pages;
};

describe('paging', () => {
	beforeEach(() => resetPaging());

	it('bounds the next window by the cursor, alignment, visit end, fetch budget and pressure', () => {
		expect(pageRanges('a', 29, 850, 0)).toEqual([]);
		expect(pageRanges('a', 29, 850, 2)).toEqual([[29, 284], [285, 540]]);
		stepDown('a');
		expect(pageRanges('a', 29, 70, 4)).toEqual([[29, 31], [32, 63], [64, 69]]);
		reduceWindow('a', 1000);
		expect(pageRanges('a', 29, 70, 4)).toEqual([[29, 31]]);
	});

	it('requires corroborating cuts, rejecting a clipped tail and a contradictory larger reply', () => {
		const reply = (n: number) => ({ status: 'fulfilled' as const, value: Array<unknown>(n) });
		const later: Array<[number, number]> = [[256, 511], [512, 767], [768, 1023]];
		expect(corroboratesCap(32, [reply(32)], [[256, 287]])).toBe(false);
		expect(corroboratesCap(32, [reply(32)], later)).toBe(true);
		expect(corroboratesCap(32, [reply(32), reply(128)], later)).toBe(false);
		expect(corroboratesCap(32, [reply(32)], later, 256)).toBe(false);
		expect(corroboratesCap(32, [reply(32)], later, 16)).toBe(true);
		expect(corroboratesCap(1, [reply(1), reply(1)], later)).toBe(false);
		expect(corroboratesCap(1, [reply(1), reply(1), reply(1)], later)).toBe(true);
	});

	it('reconsiders a learned cap only after sustained success, without lifting a pressure hold', () => {
		learnCap('a', 8);
		serve('a', STEP_UP_AFTER_PAGES - 1);
		reconsiderCap('a');
		expect(pageSizeOf('a')).toBe(8);
		reduceWindow('a', 1000, '180');
		reconsiderCap('a');
		expect(pageSizeOf('a')).toBe(8);
		expect(retryPending('a', 2000)).toBe(true);
		serve('a', STEP_UP_AFTER_PAGES);
		reconsiderCap('a');
		expect(pageSizeOf('a')).toBe(RFC6962_PAGE);
		expect(windowSizeOf('a')).toBe(1);
		expect(retryPending('a', 2000)).toBe(true);
	});

	it('a step-down asks for aligned small pages, and enough good pages bring the full size back', () => {
		stepDown('a');
		expect(pageSizeOf('a')).toBe(STEPPED_DOWN_PAGE);
		expect(isAligned('a')).toBe(true);
		expect(pagesToStepUp('a')).toBe(STEP_UP_AFTER_PAGES);
		expect(isAligned('a')).toBe(false);
	});

	it('a relapse right after a step-up doubles the pages required, up to the maximum', () => {
		stepDown('a');
		pagesToStepUp('a');
		stepDown('a');
		expect(pagesToStepUp('a')).toBe(STEP_UP_AFTER_PAGES * 2);
		for (let i = 0; i < 10; i++) {
			stepDown('a');
			pagesToStepUp('a');
		}
		stepDown('a');
		expect(pagesToStepUp('a')).toBe(MAX_STEP_UP_AFTER_PAGES);
	});

	it('a log that holds the full size forgets the doubling, so occasional timeouts do not ratchet it', () => {
		stepDown('a');
		pagesToStepUp('a');
		// Holds the full size for a while, then one more timeout.
		serve('a', STEP_UP_AFTER_PAGES);
		stepDown('a');
		expect(pagesToStepUp('a')).toBe(STEP_UP_AFTER_PAGES);
	});

	it('keeps each log apart', () => {
		stepDown('a');
		expect(pageSizeOf('b')).toBe(RFC6962_PAGE);
		expect(isAligned('b')).toBe(false);
	});

	it('counts sibling refusals once and waits longer after a repeated serial refusal', () => {
		const now = Date.UTC(2026, 9, 17);
		reduceWindow('a', now);
		reduceWindow('a', now + 100);
		reduceWindow('a', now + 60_000);
		recoverWindow('a', now + 120_000);
		expect(windowSizeOf('a')).toBe(1);
		recoverWindow('a', now + 180_000);
		expect(windowSizeOf('a')).toBe(2);
	});

	it('respects the latest hold per log and adds only one slot after each clean tick', () => {
		const now = Date.UTC(2026, 9, 17);
		expect(reduceWindow('a', now, '120')).toBe(now + 120_000);
		expect(reduceWindow('a', now, '30')).toBe(now + 120_000);
		expect(retryPending('a', now + 119_999)).toBe(true);
		expect(retryPending('a', now + 120_000)).toBe(false);
		expect(retryPending('b', now)).toBe(false);
		recoverWindow('a', now + 60_000);
		expect(windowSizeOf('a')).toBe(1);
		expect(windowSizeOf('b')).toBe(WINDOW);
		for (let tick = 1; tick <= WINDOW; tick++) {
			recoverWindow('a', now + (1 + tick) * 60_000);
			expect(windowSizeOf('a')).toBe(Math.min(1 + tick, WINDOW));
		}
		reduceWindow('a', now + 360_000);
		expect(windowSizeOf('a')).toBe(1);
	});

	it.each(['0', '-1', '0.5', 'not a date', '9'.repeat(30)])('does not invent a future deadline for %s', (header) => {
		const now = Date.UTC(2026, 9, 17);
		reduceWindow('a', now, header);
		expect(retryPending('a', now)).toBe(false);
		expect(windowSizeOf('a')).toBe(1);
	});

	it('uses recent pressure to start serially on a cold shard without delaying its first request', () => {
		const now = Date.UTC(2026, 9, 17);
		restoreRetry('a', now - 9 * 60_000, now);
		expect(windowSizeOf('a')).toBe(WINDOW);
		restoreRetry('a', now - 60_000, now);
		expect(windowSizeOf('a')).toBe(1);
		expect(retryPending('a', now)).toBe(false);
		recoverWindow('a', now);
		restoreRetry('a', now - 60_000, now);
		expect(windowSizeOf('a')).toBe(2);
		restoreRetry('a', now + 120_000, now);
		restoreRetry('a', now + 30_000, now);
		expect(retryPending('a', now + 60_000)).toBe(true);
	});
});
