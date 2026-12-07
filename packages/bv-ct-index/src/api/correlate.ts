// SPDX-License-Identifier: BUSL-1.1
/**
 * /correlate: certificate-infrastructure correlation between one subject domain and up to four candidates,
 * answered from rows the index already holds. The query no public CT service answers in one call.
 *
 * Why it exists. The other three routes answer "what names does this domain have". An attribution question is
 * the other way round: "do these two domains share a certificate operator?" Answering it by hand means reading
 * one certificate at a time out of crt.sh or CertSpotter and comparing serials, issuers and issuance times --
 * which is what an investigation did, with crt.sh answering 502. A bulk index can compare the sets directly.
 *
 * Three independent signals, each from a different part of the data:
 *   sharedCertificate  two names carry the same `details.serial`. One serial is one certificate, so this is
 *                      proof the two domains were on the same certificate request. Needs CERT_DETAILS.
 *   siblingLink        the candidate's apex is in the subject apex's sibling set, i.e. some certificate spanned
 *                      both apexes. Weaker than a shared serial (it names no certificate) but needs no details,
 *                      and the writers add both ordered pairs, so one lookup settles the pair either way.
 *   coIssuance         the smallest gap, in seconds, between a subject name's issuance time and a candidate's.
 *                      `firstSeen` IS the certificate's notBefore (tailer/observations.ts), so issuance time is
 *                      in every row whatever CERT_DETAILS is set to. Certificates requested in the same minute
 *                      by one ACME client sit within a few seconds of each other; `window` sets the tolerance.
 *
 * Fail-closed reporting rule, which is the point of the route. Every signal is a status, never a bare boolean:
 * 'observed', 'absent' or 'not-assessed'. A signal is 'not-assessed' when the evidence could not settle it --
 * no certificate details on one side, or a scan that hit its page limit, so an unseen row could still match.
 * An absent signal that was never measurable must not read as a measured negative: an investigation that takes
 * 'absent' for 'we looked and there is nothing' draws a conclusion the data does not carry.
 *
 * Reads: one scan per domain plus one sibling lookup, all issued together, so a four-candidate call is six
 * reads inside the API's 1500 ms budget. CORRELATE_CANDIDATES caps the fan-out; CORRELATE_PAGE_LIMIT caps each
 * scan, and a scan that truncates turns its domain's serial and co-issuance signals into 'not-assessed'.
 */

import { apexOf } from '../codec';
import type { IndexReader, NameObservation, SiblingObservation } from '../types';

/** Candidates one call compares against the subject. Each adds a scan; the budget, not the logic, sets the cap. */
export const CORRELATE_CANDIDATES = 4;
/** Rows read per domain. Far above a normal estate, and a domain that passes it reports 'not-assessed'. */
export const CORRELATE_PAGE_LIMIT = 200;
/** Default co-issuance tolerance: one minute, the granularity an ACME batch is argued at. */
export const DEFAULT_WINDOW_SECONDS = 60;
/** A day. Above it the signal says nothing: most certificates of any two live domains would fall inside. */
export const MAX_WINDOW_SECONDS = 86_400;

/** 'observed' and 'absent' are measured. 'not-assessed' means the evidence could not settle it -- never read it as 'absent'. */
export type SignalStatus = 'observed' | 'absent' | 'not-assessed';

export interface SharedCertificateSignal {
	status: SignalStatus;
	/** Serials carried by a name of both domains, ascending; empty unless the status is 'observed'. */
	serials: string[];
	/** Why it could not be settled, when the status is 'not-assessed'. */
	reason?: 'no-certificate-details' | 'page-limit-reached';
}

export interface SiblingLinkSignal {
	status: SignalStatus;
	/** The certificate's own validity window, as the sibling row recorded it. */
	firstSeen: string | null;
	notAfter: string | null;
	reason?: 'subject-has-no-apex';
}

export interface CoIssuanceSignal {
	status: SignalStatus;
	/** Smallest gap in seconds between an issuance time of each side; null when it could not be computed. */
	nearestSeconds: number | null;
	/** True only when nearestSeconds <= window. */
	withinWindow: boolean;
	/** The two names that are nearest, so the caller can re-check the pair itself. */
	subjectName: string | null;
	candidateName: string | null;
	reason?: 'no-rows' | 'page-limit-reached';
}

export interface CandidateReport {
	domain: string;
	/** Names read for this candidate, and whether its page limit cut the read short. */
	names: number;
	truncated: boolean;
	sharedCertificate: SharedCertificateSignal;
	siblingLink: SiblingLinkSignal;
	coIssuance: CoIssuanceSignal;
	/** Issuers seen on both sides. Weak on its own -- most of the web is one of three CAs -- so no status. */
	sharedIssuers: string[];
}

export interface SubjectReport {
	domain: string;
	apex: string | null;
	names: number;
	truncated: boolean;
	/** False when no row read for the subject carried certificate details, which disables the serial signal. */
	certificateDetails: boolean;
}

/** One domain's rows as read, with whether the read was cut short. */
export interface DomainRows {
	names: NameObservation[];
	truncated: boolean;
}

function isoOf(epochSeconds: number): string | null {
	const date = new Date(epochSeconds * 1000);
	return Number.isNaN(date.getTime()) ? null : date.toISOString();
}

function serialsOf(rows: readonly NameObservation[]): Set<string> {
	const serials = new Set<string>();
	for (const row of rows) {
		if (row.details?.serial) serials.add(row.details.serial);
	}
	return serials;
}

/**
 * Shared serials, or why the question stays open. A truncated page on either side means an unread row could
 * carry a match, so a miss is 'not-assessed'; a hit found inside a truncated page is still a hit.
 */
function sharedCertificate(subject: DomainRows, candidate: DomainRows): SharedCertificateSignal {
	const mine = serialsOf(subject.names);
	const theirs = serialsOf(candidate.names);
	const shared = [...mine].filter((serial) => theirs.has(serial)).sort();
	if (shared.length > 0) return { status: 'observed', serials: shared };
	if (mine.size === 0 || theirs.size === 0) return { status: 'not-assessed', serials: [], reason: 'no-certificate-details' };
	if (subject.truncated || candidate.truncated) return { status: 'not-assessed', serials: [], reason: 'page-limit-reached' };
	return { status: 'absent', serials: [] };
}

/**
 * Whether a certificate spanned both apexes. The sibling set is read once, for the subject's apex: the writers
 * add a row for each ordered pair, so the subject's set names the candidate exactly when the candidate's names
 * the subject. A certificate spanning more than MAX_SIBLING_APEXES apexes writes no sibling rows at all, so an
 * 'absent' here is a measured absence of a sibling ROW, which the field name says and the module header spells out.
 */
function siblingLink(subjectApex: string | null, siblings: readonly SiblingObservation[], candidate: string): SiblingLinkSignal {
	if (subjectApex === null) return { status: 'not-assessed', firstSeen: null, notAfter: null, reason: 'subject-has-no-apex' };
	const candidateApex = apexOf(candidate);
	const row = siblings.find((sibling) => sibling.sibling === candidateApex || sibling.sibling === candidate);
	if (row === undefined) return { status: 'absent', firstSeen: null, notAfter: null };
	return { status: 'observed', firstSeen: isoOf(row.firstSeen), notAfter: isoOf(row.notAfter) };
}

/**
 * The nearest pair of issuance times across the two domains. O(n log n): both sides are sorted and walked once,
 * so a 200-row page pair costs nothing measurable against the read it came from.
 */
function nearestIssuance(
	subject: readonly NameObservation[],
	candidate: readonly NameObservation[],
): { seconds: number; subjectName: string; candidateName: string } | null {
	if (subject.length === 0 || candidate.length === 0) return null;
	const byTime = (rows: readonly NameObservation[]) => [...rows].sort((a, b) => a.firstSeen - b.firstSeen);
	const mine = byTime(subject);
	const theirs = byTime(candidate);
	let best: { seconds: number; subjectName: string; candidateName: string } | null = null;
	let j = 0;
	for (const row of mine) {
		while (j + 1 < theirs.length && Math.abs(theirs[j + 1]!.firstSeen - row.firstSeen) <= Math.abs(theirs[j]!.firstSeen - row.firstSeen)) j++;
		const seconds = Math.abs(theirs[j]!.firstSeen - row.firstSeen);
		if (best === null || seconds < best.seconds) best = { seconds, subjectName: row.name, candidateName: theirs[j]!.name };
	}
	return best;
}

function coIssuance(subject: DomainRows, candidate: DomainRows, windowSeconds: number): CoIssuanceSignal {
	const nearest = nearestIssuance(subject.names, candidate.names);
	if (nearest === null) {
		return { status: 'not-assessed', nearestSeconds: null, withinWindow: false, subjectName: null, candidateName: null, reason: 'no-rows' };
	}
	const withinWindow = nearest.seconds <= windowSeconds;
	// A truncated page can only bring the pair CLOSER, so a hit stands and only a miss stays open.
	const open = !withinWindow && (subject.truncated || candidate.truncated);
	return {
		status: open ? 'not-assessed' : withinWindow ? 'observed' : 'absent',
		nearestSeconds: nearest.seconds,
		withinWindow,
		subjectName: nearest.subjectName,
		candidateName: nearest.candidateName,
		...(open ? { reason: 'page-limit-reached' as const } : {}),
	};
}

function sharedIssuers(subject: readonly NameObservation[], candidate: readonly NameObservation[]): string[] {
	const mine = new Set(subject.map((row) => row.issuer).filter((issuer) => issuer.length > 0));
	const theirs = new Set(candidate.map((row) => row.issuer).filter((issuer) => issuer.length > 0));
	return [...mine].filter((issuer) => theirs.has(issuer)).sort();
}

/** The comparison, over rows already read. Pure, so the signal rules are tested without a reader or a budget. */
export function correlateRows(
	subjectDomain: string,
	subject: DomainRows,
	siblings: readonly SiblingObservation[],
	candidates: ReadonlyArray<{ domain: string; rows: DomainRows }>,
	windowSeconds: number,
): { subject: SubjectReport; candidates: CandidateReport[] } {
	const subjectApex = apexOf(subjectDomain);
	return {
		subject: {
			domain: subjectDomain,
			apex: subjectApex,
			names: subject.names.length,
			truncated: subject.truncated,
			certificateDetails: serialsOf(subject.names).size > 0,
		},
		candidates: candidates.map(({ domain, rows }) => ({
			domain,
			names: rows.names.length,
			truncated: rows.truncated,
			sharedCertificate: sharedCertificate(subject, rows),
			siblingLink: siblingLink(subjectApex, siblings, domain),
			coIssuance: coIssuance(subject, rows, windowSeconds),
			sharedIssuers: sharedIssuers(subject.names, rows.names),
		})),
	};
}

/** `against`: 1..CORRELATE_CANDIDATES distinct hostnames, comma-separated, none of them the subject. */
export function parseCandidates(raw: string | null, subject: string, parseDomain: (value: string | null) => string | null): string[] {
	if (raw === null) throw new RangeError('against must be a comma-separated list of hostnames');
	const parts = raw.split(',').map((part) => part.trim()).filter((part) => part.length > 0);
	if (parts.length === 0) throw new RangeError('against must name at least one hostname');
	if (parts.length > CORRELATE_CANDIDATES) throw new RangeError(`against takes at most ${CORRELATE_CANDIDATES} hostnames`);
	const domains: string[] = [];
	for (const part of parts) {
		const domain = parseDomain(part);
		if (domain === null) throw new RangeError(`against holds a value that is not a hostname: ${JSON.stringify(part)}`);
		if (domain === subject) throw new RangeError('against must not repeat the subject domain');
		if (!domains.includes(domain)) domains.push(domain);
	}
	return domains;
}

/** `window`: whole seconds, 0..MAX_WINDOW_SECONDS; DEFAULT_WINDOW_SECONDS when absent. */
export function parseWindow(raw: string | null): number {
	if (raw === null) return DEFAULT_WINDOW_SECONDS;
	if (!/^\d{1,7}$/.test(raw.trim())) throw new RangeError('window must be a whole number of seconds');
	const seconds = Number(raw.trim());
	if (seconds > MAX_WINDOW_SECONDS) throw new RangeError(`window must be at most ${MAX_WINDOW_SECONDS} seconds`);
	return seconds;
}

/**
 * Reads what the comparison needs: a scan per domain and the subject's sibling set, all at once. A public
 * suffix has no registrable apex, so it gets no sibling lookup rather than a throw (as /sans does).
 */
export async function readCorrelationInputs(
	reader: IndexReader,
	subjectDomain: string,
	candidates: readonly string[],
): Promise<{ subject: DomainRows; siblings: SiblingObservation[]; candidates: Array<{ domain: string; rows: DomainRows }> }> {
	const apex = apexOf(subjectDomain);
	const scan = async (domain: string): Promise<DomainRows> => {
		const page = await reader.scan(domain, { limit: CORRELATE_PAGE_LIMIT });
		return { names: page.names, truncated: page.truncated };
	};
	const [subject, siblingPage, ...rows] = await Promise.all([
		scan(subjectDomain),
		apex === null ? Promise.resolve({ siblings: [] as SiblingObservation[], truncated: false }) : reader.siblings(apex, { limit: CORRELATE_PAGE_LIMIT }),
		...candidates.map(scan),
	]);
	return {
		subject,
		siblings: siblingPage.siblings,
		candidates: candidates.map((domain, at) => ({ domain, rows: rows[at]! })),
	};
}
