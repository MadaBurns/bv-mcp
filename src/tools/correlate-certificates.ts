// SPDX-License-Identifier: BUSL-1.1

/**
 * correlate_certificates: compares one subject domain against up to four candidate domains on three certificate signals.
 *
 * Reads the owned CT index's `/correlate` route (BV_CERTSTREAM) and passes its answer through unchanged: each signal is
 * `observed`, `absent` or `not-assessed` with the index's own reason. Nothing here recomputes or upgrades a status, and
 * no other source is consulted, so a lookup that did not happen can never be read as a measured negative.
 *
 * When the index is unbound or does not answer (refused, timed out, malformed, an unknown status), the result is
 * `status: 'unavailable'` and every signal of every candidate is `not-assessed` with reason `index-unavailable`. That is
 * a labelled non-answer, never `absent`, and never an error.
 *
 * Two facts the text carries because a reader acts on them: `not-assessed` never means unrelated, and shared-certificate
 * evidence exists only for certificates logged after 7 December 2026 (the index began recording certificate serials then).
 */

import { certstreamHeaders } from '../lib/certstream-headers';
import { disposeUnreadResponseBody, readJsonResponseCapped } from '../lib/response-body';
import { isPublicSuffixApex } from '../lib/public-suffix';
import type { OutputFormat } from '../handlers/tool-args';

const REQUEST_TIMEOUT_MS = 8_000;
/** The caller's overall budget for one comparison: the index read plus a margin for the binding. */
export const CORRELATE_CERTIFICATES_BUDGET_MS = 10_000;
const MAX_BODY_BYTES = 1024 * 1024;

/** The most candidates one call compares; the index refuses more. */
export const MAX_CORRELATION_CANDIDATES = 4;

export type SignalStatus = 'observed' | 'absent' | 'not-assessed';

const SIGNAL_STATUSES: readonly string[] = ['observed', 'absent', 'not-assessed'];

/** A signal exactly as the index reported it, plus the one reason this tool adds when the index gave no answer. */
export interface CorrelationSignal {
	status: SignalStatus;
	/** The index's reason for `not-assessed`, or `index-unavailable` when the index did not answer. */
	reason?: string;
	[detail: string]: unknown;
}

export interface CandidateCorrelation {
	domain: string;
	/** Names the index read for this candidate; null when the index did not answer. */
	names: number | null;
	truncated: boolean;
	sharedCertificate: CorrelationSignal;
	siblingLink: CorrelationSignal;
	coIssuance: CorrelationSignal;
	sharedIssuers: string[];
}

export interface CertificateCorrelationResult {
	/** 'ok' = the index answered; 'unavailable' = it did not (binding absent, refused, timed out, malformed). */
	status: 'ok' | 'unavailable';
	domain: string;
	/** Co-issuance tolerance in seconds, as the index applied it; null when it did not answer and none was asked. */
	windowSeconds: number | null;
	subject?: Record<string, unknown>;
	candidates: CandidateCorrelation[];
	truncated: boolean;
	coverage?: Record<string, unknown>;
	/** Why the index did not answer; set only when status is 'unavailable'. */
	reason?: string;
}

export interface CertificateCorrelationOptions {
	/** Co-issuance tolerance in seconds. Omit to let the index use its default. */
	windowSeconds?: number;
	signal?: AbortSignal;
}

interface IndexCorrelateBody {
	timedOut?: boolean;
	window?: number;
	subject?: Record<string, unknown>;
	candidates?: unknown;
	truncated?: boolean;
	coverage?: Record<string, unknown>;
	error?: string;
}

/**
 * The plain refusal for a request the index would refuse, or null when it is fine. Candidates are compared as written
 * after lower-casing, which is how the index reads them.
 */
export function checkCorrelationRequest(subject: string, candidates: readonly string[]): string | null {
	const noApex = (name: string) => isPublicSuffixApex(name.trim().toLowerCase());
	const suffixNote = (name: string) =>
		`${name.trim().toLowerCase()} is a public suffix with no registrable domain of its own; name a domain under it.`;
	if (noApex(subject)) return `Invalid domain: ${suffixNote(subject)}`;
	const bare = candidates.find(noApex);
	if (bare !== undefined) return `Invalid candidate_domains: ${suffixNote(bare)}`;
	if (candidates.length === 0) return 'Invalid candidate_domains: give at least 1 domain to compare against the subject.';
	if (candidates.length > MAX_CORRELATION_CANDIDATES) {
		return `Invalid candidate_domains: give at most ${MAX_CORRELATION_CANDIDATES} domains to compare against the subject.`;
	}
	const seen = new Set<string>();
	for (const candidate of candidates) {
		const name = candidate.trim().toLowerCase();
		if (name === subject.trim().toLowerCase()) return 'Invalid candidate_domains: the subject domain cannot also be a candidate.';
		if (seen.has(name)) return 'Invalid candidate_domains: each candidate may be listed once.';
		seen.add(name);
	}
	return null;
}

function notAssessed(reason: string): CorrelationSignal {
	return { status: 'not-assessed', reason };
}

function unavailable(
	domain: string,
	candidates: readonly string[],
	windowSeconds: number | null,
	reason: string,
): CertificateCorrelationResult {
	return {
		status: 'unavailable',
		domain,
		windowSeconds,
		candidates: candidates.map((candidate) => ({
			domain: candidate,
			names: null,
			truncated: false,
			sharedCertificate: notAssessed('index-unavailable'),
			siblingLink: notAssessed('index-unavailable'),
			coIssuance: notAssessed('index-unavailable'),
			sharedIssuers: [],
		})),
		truncated: false,
		reason,
	};
}

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);

/** A signal is trusted only when it carries one of the three statuses; anything else voids the whole answer. */
function signalOf(raw: unknown): CorrelationSignal | null {
	if (!isRecord(raw) || typeof raw.status !== 'string' || !SIGNAL_STATUSES.includes(raw.status)) return null;
	return raw as CorrelationSignal;
}

function candidateOf(raw: unknown): CandidateCorrelation | null {
	if (!isRecord(raw) || typeof raw.domain !== 'string') return null;
	const sharedCertificate = signalOf(raw.sharedCertificate);
	const siblingLink = signalOf(raw.siblingLink);
	const coIssuance = signalOf(raw.coIssuance);
	if (!sharedCertificate || !siblingLink || !coIssuance) return null;
	return {
		domain: raw.domain,
		names: typeof raw.names === 'number' ? raw.names : null,
		truncated: raw.truncated === true,
		sharedCertificate,
		siblingLink,
		coIssuance,
		sharedIssuers: Array.isArray(raw.sharedIssuers)
			? raw.sharedIssuers.filter((issuer): issuer is string => typeof issuer === 'string')
			: [],
	};
}

export async function correlateCertificates(
	domain: string,
	candidates: readonly string[],
	certstream: { fetch: typeof fetch } | undefined,
	certstreamAuthToken: string | undefined,
	options: CertificateCorrelationOptions = {},
): Promise<CertificateCorrelationResult> {
	const asked = options.windowSeconds ?? null;
	if (!certstream) return unavailable(domain, candidates, asked, 'The certificate index is not bound to this deployment.');
	if (options.signal?.aborted) return unavailable(domain, candidates, asked, 'The certificate lookup was cancelled.');
	const params = new URLSearchParams({ domain, against: candidates.join(',') });
	if (options.windowSeconds !== undefined) params.set('window', String(options.windowSeconds));

	const controller = new AbortController();
	const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
	const cancel = () => controller.abort();
	options.signal?.addEventListener('abort', cancel, { once: true });
	try {
		const response = await certstream.fetch(`https://certstream/correlate?${params.toString()}`, {
			headers: certstreamHeaders(certstreamAuthToken),
			signal: controller.signal,
		});
		if (!response.ok) {
			// A 400 names a bad window or candidate list in its body; every other status carries nothing a caller can use.
			const refused = response.status === 400 ? await readJsonResponseCapped<IndexCorrelateBody>(response, 4096, controller.signal) : null;
			const detail = typeof refused?.error === 'string' ? refused.error : undefined;
			if (response.status !== 400) void disposeUnreadResponseBody(response);
			return unavailable(
				domain,
				candidates,
				asked,
				detail ? `The certificate index refused the request: ${detail}` : `The certificate index answered HTTP ${response.status}.`,
			);
		}
		const body = await readJsonResponseCapped<IndexCorrelateBody>(response, MAX_BODY_BYTES, controller.signal);
		controller.signal.throwIfAborted();
		const reported = Array.isArray(body?.candidates) ? body.candidates.map(candidateOf) : null;
		if (!body || body.error || body.timedOut || !reported || reported.some((candidate) => candidate === null)) {
			return unavailable(domain, candidates, asked, 'The certificate index answered without usable signals; its response was not trusted.');
		}
		const byDomain = new Map((reported as CandidateCorrelation[]).map((candidate) => [candidate.domain.toLowerCase(), candidate]));
		if (byDomain.size !== reported.length) {
			return unavailable(domain, candidates, asked, 'The certificate index returned conflicting candidate records.');
		}
		// Keep the caller's order, and never drop a candidate the index left out: it is unassessed, not unrelated.
		const merged = candidates.map(
			(candidate) =>
				byDomain.get(candidate.toLowerCase()) ?? {
					domain: candidate,
					names: null,
					truncated: false,
					sharedCertificate: notAssessed('not-reported-by-index'),
					siblingLink: notAssessed('not-reported-by-index'),
					coIssuance: notAssessed('not-reported-by-index'),
					sharedIssuers: [],
				},
		);
		return {
			status: 'ok',
			domain,
			windowSeconds: typeof body.window === 'number' ? body.window : asked,
			...(isRecord(body.subject) ? { subject: body.subject } : {}),
			candidates: merged,
			truncated: body.truncated === true,
			...(isRecord(body.coverage) ? { coverage: body.coverage } : {}),
		};
	} catch {
		return unavailable(
			domain,
			candidates,
			asked,
			controller.signal.aborted ? 'The certificate index did not answer in time.' : 'The certificate index could not be reached.',
		);
	} finally {
		clearTimeout(timer);
		options.signal?.removeEventListener('abort', cancel);
	}
}

const READING_NOTES = [
	'not-assessed never means unrelated: it means the evidence could not settle the signal, so nothing can be said either way.',
	'Shared-certificate evidence exists only for certificates logged after 7 December 2026; an absent covers only those.',
];

function describeSignal(signal: CorrelationSignal): string {
	return signal.reason ? `${signal.status} (${signal.reason})` : signal.status;
}

function describeSibling(signal: CorrelationSignal): string {
	// A link through a bulk certificate (100 is Let's Encrypt's SAN limit) bundles unrelated tenants; say so beside the status.
	const span = typeof signal.apexCount === 'number' ? `, on a certificate spanning ${signal.apexCount} apexes` : '';
	return `${describeSignal(signal)}${span}`;
}

function describeCoIssuance(signal: CorrelationSignal): string {
	const gap = typeof signal.nearestSeconds === 'number' ? `, nearest gap ${signal.nearestSeconds}s` : '';
	const basis = typeof signal.basis === 'string' ? ` on ${signal.basis}` : '';
	return `${describeSignal(signal)}${gap}${basis}`;
}

function describeShared(signal: CorrelationSignal): string {
	const serials = Array.isArray(signal.serials) && signal.serials.length > 0 ? `, serial ${signal.serials.join(', ')}` : '';
	return `${describeSignal(signal)}${serials}`;
}

export function formatCertificateCorrelation(result: CertificateCorrelationResult, format: OutputFormat = 'full'): string {
	const lines = result.candidates.map(
		(c) =>
			`${c.domain} | shared certificate: ${describeShared(c.sharedCertificate)} | sibling link: ${describeSibling(c.siblingLink)} | co-issuance: ${describeCoIssuance(c.coIssuance)}`,
	);
	if (result.status === 'unavailable') {
		// The reason already names what happened (not bound, refused, timed out, unreachable), so it is stated once.
		const head = result.reason ?? 'The certificate index did not answer.';
		return format === 'compact'
			? [`Certificate correlation: ${result.domain} - ${head}`, ...lines, READING_NOTES[0]!].join('\n')
			: [
					`# Certificate correlation: ${result.domain}`,
					'',
					head,
					'This is a failed lookup, not a finding: every signal below is not-assessed.',
					'',
					'candidate | signals',
					...lines,
					'',
					...READING_NOTES,
				].join('\n');
	}
	const window = result.windowSeconds === null ? '' : ` (co-issuance window ${result.windowSeconds}s)`;
	const truncated = result.truncated ? 'Some reads hit the index page limit, so a miss on those is not-assessed, not absent.' : '';
	if (format === 'compact') {
		return [`Certificate correlation: ${result.domain}${window}`, ...lines, truncated, ...READING_NOTES].filter(Boolean).join('\n');
	}
	return [
		`# Certificate correlation: ${result.domain}${window}`,
		'',
		'candidate | signals',
		...lines,
		'',
		truncated,
		...READING_NOTES,
		'Signals are as the certificate index reported them: observed, absent (none found among the rows the index holds) or not-assessed (could not be settled).',
	]
		.filter((line, at, all) => line !== '' || all[at - 1] !== '')
		.join('\n');
}
