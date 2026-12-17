// SPDX-License-Identifier: BUSL-1.1

/**
 * list_certificates_issued: the names on certificates issued for one domain in a date window, paged.
 *
 * Reads the owned CT index's `/enumerate` route (BV_CERTSTREAM) with `since`, `until` and `cursor`; the index does the
 * filtering and paging (packages/bv-ct-index, docs/design/bv-ct-index-query-api.md). No other source is consulted:
 * crt.sh and CertSpotter cannot filter a domain by issuance window, and falling back to them would hand back a
 * different, uncapped-looking answer under the same name. When the index does not answer, the result says so; it is
 * never an empty list.
 *
 * Two facts the answer carries, because a reader acts on them:
 *  - the index is forward-only (the 27 November rulings): a window before `indexStartedAt` is not covered, so an
 *    empty result there means "not looked at", never "none issued" (`window.status`);
 *  - the index keeps one row per NAME, so `names` are distinct names, not certificates, and a renewal shows under
 *    `matchedOn: ['latestCertificate']` when only the newest certificate fell in the window, and under
 *    `matchedOn: ['lastIssued']` when the name matched on its recorded latest issue date. When the index adds a
 *    `window.reissueCaveat` (what a reissue inside the window can hide), it is passed on beside the window note.
 */

import { certstreamHeaders } from '../lib/certstream-headers';
import { readCtIndexFault } from '../lib/ct-index-fault';
import { disposeUnreadResponseBody, readJsonResponseCapped } from '../lib/response-body';
import type { OutputFormat } from '../handlers/tool-args';

const REQUEST_TIMEOUT_MS = 8_000;
const MAX_BODY_BYTES = 4 * 1024 * 1024;

export type WindowCoverageStatus = 'covered' | 'partly-covered' | 'not-covered';

export interface IssuedNameEntry {
	name: string;
	/** Earliest notBefore the index holds for this name. */
	firstSeen: string | null;
	/** notBefore of the newest certificate the index holds for this name, when it recorded it. */
	notBefore: string | null;
	notAfter: string | null;
	issuer: string;
	wildcard: boolean;
	matchedOn: string[];
}

export interface CertificatesIssuedResult {
	/** 'ok' = the index answered; 'unavailable' = it did not (binding absent, refused, timed out, malformed). */
	status: 'ok' | 'unavailable';
	domain: string;
	/** The window as the index read it, with whether the index can answer for it. Absent when unavailable. */
	window?: { since: string | null; until: string | null; status: WindowCoverageStatus; note: string; reissueCaveat?: string };
	/** Distinct names on certificates issued in the window. Not a certificate count. */
	names: IssuedNameEntry[];
	returned: number;
	/** True when this page is not the whole answer: pass `nextCursor` as `cursor` to continue. */
	truncated: boolean;
	nextCursor: string | null;
	/** Earlier pages may already have contained matches even when this last page is empty. */
	continued?: boolean;
	coverage?: {
		source?: string;
		indexStartedAt?: string | null;
		freshThrough?: string | null;
		entriesBehind?: number | null;
		historyWindow?: string;
	};
	/** Why the index did not answer; set only when status is 'unavailable'. */
	reason?: string;
}

export type CertificateLookupFailure =
	'input_error' | 'upstream_rate_limited' | 'upstream_timeout' | 'upstream_unavailable' | 'internal_error';

export interface CertificatesIssuedOptions {
	/** Fixed classifications travel separately from the index's free-form explanation. */
	onFailure?: (reason: CertificateLookupFailure) => void;
	since?: string;
	until?: string;
	cursor?: string;
	signal?: AbortSignal;
}

interface IndexEnumerateBody {
	entries?: Array<Record<string, unknown>>;
	timedOut?: boolean;
	truncated?: boolean;
	cursor?: string | null;
	window?: { since?: string | null; until?: string | null; status?: string; note?: string; reissueCaveat?: string };
	coverage?: CertificatesIssuedResult['coverage'] & { truncated?: boolean };
	error?: string;
}

function indexFailure(status: number): CertificateLookupFailure {
	if (status === 400) return 'input_error';
	if (status === 429) return 'upstream_rate_limited';
	if (status === 408 || status === 504) return 'upstream_timeout';
	return 'upstream_unavailable';
}

const str = (value: unknown): string | null => (typeof value === 'string' && value.length > 0 ? value : null);

function entryOf(raw: Record<string, unknown>): IssuedNameEntry | null {
	if (!raw || typeof raw !== 'object') return null;
	const name = str(raw.name);
	if (name === null || !name.trim()) return null;
	return {
		name,
		firstSeen: str(raw.firstSeen),
		notBefore: str(raw.notBefore),
		notAfter: str(raw.notAfter),
		issuer: typeof raw.issuer === 'string' ? raw.issuer : '',
		wildcard: raw.wildcard === true,
		matchedOn: Array.isArray(raw.matchedOn) ? raw.matchedOn.filter((m): m is string => typeof m === 'string') : [],
	};
}

const COVERAGE_STATUSES: readonly string[] = ['covered', 'partly-covered', 'not-covered'];

export async function listCertificatesIssued(
	domain: string,
	certstream: { fetch: typeof fetch } | undefined,
	certstreamAuthToken: string | undefined,
	options: CertificatesIssuedOptions = {},
): Promise<CertificatesIssuedResult> {
	const unavailable = (failure: CertificateLookupFailure, reason: string): CertificatesIssuedResult => {
		options.onFailure?.(failure);
		return { status: 'unavailable', domain, names: [], returned: 0, truncated: false, nextCursor: null, reason };
	};
	if (!certstream) return unavailable('internal_error', 'The certificate index is not bound to this deployment.');
	if (!options.since && !options.until) return unavailable('input_error', 'A window needs since, until or both.');
	if (options.signal?.aborted) return unavailable('upstream_timeout', 'The certificate lookup was cancelled.');
	const params = new URLSearchParams({ domain });
	if (options.since) params.set('since', options.since);
	if (options.until) params.set('until', options.until);
	if (options.cursor) params.set('cursor', options.cursor);

	const controller = new AbortController();
	const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
	const cancel = () => controller.abort();
	options.signal?.addEventListener('abort', cancel, { once: true });
	try {
		const response = await certstream.fetch(`https://certstream/enumerate?${params.toString()}`, {
			headers: certstreamHeaders(certstreamAuthToken),
			signal: controller.signal,
		});
		if (!response.ok) {
			let detail: string | null = null;
			if (response.status === 400) {
				const refused = await readJsonResponseCapped<IndexEnumerateBody>(response, 4096, controller.signal);
				detail = str(refused?.error);
			} else if (response.status === 503) {
				if ((await readCtIndexFault(response, controller.signal)) === 'ct_index_timeout') {
					return unavailable('upstream_timeout', 'The certificate index timed out (HTTP 503).');
				}
			} else {
				void disposeUnreadResponseBody(response);
			}
			return unavailable(
				indexFailure(response.status),
				detail ? `The certificate index refused the request: ${detail}` : `The certificate index answered HTTP ${response.status}.`,
			);
		}
		const body = await readJsonResponseCapped<IndexEnumerateBody>(response, MAX_BODY_BYTES, controller.signal);
		controller.signal.throwIfAborted();
		const window = body?.window;
		if (
			!body ||
			body.error ||
			body.timedOut ||
			!Array.isArray(body.entries) ||
			!window ||
			!COVERAGE_STATUSES.includes(window.status ?? '')
		) {
			return unavailable('upstream_unavailable', 'The certificate index answered without a window; its response was not trusted.');
		}
		const names = body.entries.map(entryOf).filter((e): e is IssuedNameEntry => e !== null);
		if (names.length !== body.entries.length) {
			return unavailable('upstream_unavailable', 'The certificate index returned an invalid name entry.');
		}
		const nextCursor = str(body.cursor);
		const flags = [body.truncated, body.coverage?.truncated];
		if (
			flags.some((flag) => flag !== undefined && flag !== (nextCursor !== null)) ||
			(body.cursor != null && (!nextCursor || !nextCursor.trim() || nextCursor.length > 512 || nextCursor === options.cursor))
		) {
			return unavailable('upstream_unavailable', 'The certificate index returned an unusable continuation cursor.');
		}
		return {
			status: 'ok',
			domain,
			window: {
				since: window.since ?? null,
				until: window.until ?? null,
				status: window.status as WindowCoverageStatus,
				note: window.note ?? '',
				...(typeof window.reissueCaveat === 'string' && window.reissueCaveat.length > 0 && { reissueCaveat: window.reissueCaveat }),
			},
			names,
			returned: names.length,
			truncated: body.truncated === true || nextCursor !== null,
			nextCursor,
			...(options.cursor && { continued: true }),
			...(body.coverage ? { coverage: body.coverage } : {}),
		};
	} catch {
		return unavailable(
			controller.signal.aborted ? 'upstream_timeout' : 'upstream_unavailable',
			controller.signal.aborted ? 'The certificate index did not answer in time.' : 'The certificate index could not be reached.',
		);
	} finally {
		clearTimeout(timer);
		options.signal?.removeEventListener('abort', cancel);
	}
}

/** What an empty list means, stated by the window's coverage so the two are never read alike. */
function emptyMeaning(status: WindowCoverageStatus): string {
	return status === 'covered'
		? 'No certificate in the index was issued for this domain in the window.'
		: 'Nothing listed, but the index does not cover all of this window, so this is NOT evidence that no certificate was issued.';
}

/** A clock name the index sends, in words a reader can act on; unknown clocks pass through unchanged. */
function matchLabel(clock: string): string {
	return clock === 'lastIssued' ? 'latest recorded issue date' : clock;
}

export function formatCertificatesIssued(result: CertificatesIssuedResult, format: OutputFormat = 'full'): string {
	if (result.status === 'unavailable') {
		return format === 'compact'
			? `Certificates issued: ${result.domain} - index did not answer (${result.reason ?? 'unknown'})`
			: [
					`# Certificates issued: ${result.domain}`,
					'',
					`The certificate index did not answer: ${result.reason ?? 'unknown reason'}`,
					'This is a failed lookup, not an empty window. Nothing can be said about what was issued.',
				].join('\n');
	}
	const window = result.window!;
	const range = `${window.since ?? 'the start of the index'} to ${window.until ?? 'now'}`;
	const more = result.truncated && result.nextCursor ? ` Continue with cursor "${result.nextCursor}".` : '';
	const empty = result.truncated || result.continued ? 'No matching names on this page.' : emptyMeaning(window.status);
	const header = `${result.returned} name${result.returned === 1 ? '' : 's'} on certificates issued ${range} [window ${window.status}]`;
	const caveat = window.reissueCaveat ?? '';
	const behind = result.coverage?.entriesBehind;
	const lagNote =
		typeof behind === 'number' && behind > 0
			? 'The certificate index has unread log entries. Some names may be missing from this window.'
			: behind === 0
				? ''
				: 'The certificate index could not measure log lag. Some names may be missing from this window.';
	const lines = result.names.map(
		(n) =>
			`${n.name}${n.wildcard ? ' (wildcard)' : ''} | ${n.matchedOn.map(matchLabel).join('+') || 'window'} | notBefore ${n.notBefore ?? n.firstSeen ?? 'unknown'} | ${n.issuer || 'unknown issuer'}`,
	);
	if (format === 'compact') {
		return [
			`Certificates issued: ${result.domain} - ${header}.${more}`,
			...(result.returned === 0 ? [empty] : lines),
			window.status === 'covered' ? '' : window.note,
			lagNote,
			caveat,
		]
			.filter(Boolean)
			.join('\n');
	}
	return [
		`# Certificates issued: ${result.domain}`,
		'',
		header + '.' + more,
		'',
		...(result.returned === 0 ? [empty] : ['name | matched on | notBefore | issuer', ...lines]),
		'',
		window.note,
		...(lagNote ? [lagNote] : []),
		...(caveat ? [caveat] : []),
		'Names are distinct names, not certificates: the index keeps one row per name.',
	].join('\n');
}
