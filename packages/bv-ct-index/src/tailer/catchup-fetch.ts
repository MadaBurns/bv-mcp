// SPDX-License-Identifier: BUSL-1.1
/** Backfill requests share a slot budget and a provider hold, including replies from discarded pages. */

import type { Run, Work } from './catchup';
import { isTimeout, USER_AGENT } from './catchup-paging';
import { describeError } from './index';
import { retryAfterDeadline } from './paging';

export class HttpError extends Error {
	constructor(
		readonly status: number,
		url: string,
	) {
		super(`HTTP ${status} from ${url}`);
	}
}
/** Ends a row's read without an error: not served yet, or rate limited. */
export class Deferral extends Error {}
export class RateLimited extends Deferral {}
/** A request that had no slot before the phase ended: the normal end of a run, not a failure. */
export class PhaseEnded extends Error {}

export function readStopped(run: Run, work: Work): boolean {
	return run.sendFailed || run.killed || work.closed || work.halt || work.retryAt > 0 || work.leaseLost || Date.now() >= run.until;
}

/**
 * GETs `url` through a header slot; a 429 is a RateLimited deferral, any other non-2xx an HttpError, a network failure
 * names the URL. The time from the request's start to the end of the body read is the page's latency.
 */
export async function get<T>(run: Run, work: Work, url: string, read: (response: Response) => Promise<T>): Promise<T> {
	const named = (error: unknown) =>
		error instanceof Deferral || error instanceof PhaseEnded ? error : new Error(`${describeError(error)} (${url})`);
	const generation = work.generation;
	let response: Response;
	let started = 0;
	try {
		response = await run.slot(async () => {
			if (readStopped(run, work) || generation !== work.generation) throw new PhaseEnded('read stopped before this request had a slot');
			run.fetches++;
			work.stats.fetches++;
			started = Date.now();
			const pending = run.fetch(url, { headers: { 'user-agent': USER_AGENT }, signal: AbortSignal.timeout(run.timeoutMs) });
			work.headers.add(pending);
			try {
				const reply = await pending;
				// Observe a hold before releasing the header slot, even on a page beyond a gap.
				if (reply.status === 429) {
					work.stats.rateLimited++;
					const now = run.now + (Date.now() - run.startedMs);
					work.retryAt = Math.max(work.retryAt, retryAfterDeadline(now, reply.headers.get('Retry-After')));
				}
				return reply;
			} finally {
				work.headers.delete(pending);
			}
		});
	} catch (error) {
		if (isTimeout(error)) work.stats.timeouts++;
		throw named(error);
	}
	if (!response.ok) {
		await response.body?.cancel();
		if (response.status === 429) throw new RateLimited(`rate limited: HTTP 429 from ${url}`);
		work.stats.httpErrors++;
		throw new HttpError(response.status, url);
	}
	try {
		const value = await read(response);
		work.latencies.push(Date.now() - started);
		return value;
	} catch (error) {
		if (isTimeout(error)) work.stats.timeouts++;
		throw named(error);
	}
}
