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
 *                      `firstSeen` IS the certificate's notBefore, which each CA backdates differently (an hour,
 *                      a day, midnight UTC), so it is NOT comparable across CAs. The signal therefore names its
 *                      `basis`: the CT log entry time (`loggedAt`) when both sides carry it; else notBefore
 *                      between rows of one identical issuer; else 'not-assessed'. Rows written before `loggedAt`
 *                      existed never carry it. `window` sets the tolerance.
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
import { InvalidRequestError } from '../invalid-request';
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
	/**
	 * Distinct apexes on the linking certificate (minimum across linking certificates). Context, not a status: a high
	 * count (100 is Let's Encrypt's SAN limit) is a bulk certificate bundling unrelated tenants, so discount the link.
	 * Absent when the row predates the field.
	 */
	apexCount?: number;
	reason?: 'subject-has-no-apex' | 'page-limit-reached';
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
	/**
	 * Which clock nearestSeconds was measured on. 'log-entry': the CT log entry time, CA-independent. 'not-before-same-issuer':
	 * notBefore, compared only between rows of one identical issuer. null: nothing was measured.
	 */
	basis: CoIssuanceBasis;
	reason?: 'no-rows' | 'page-limit-reached' | 'issuance-clocks-not-comparable' | 'issuance-population-incomplete';
}

export type CoIssuanceBasis = 'log-entry' | 'not-before-same-issuer' | null;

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
function siblingLink(
	subjectApex: string | null,
	siblings: readonly SiblingObservation[],
	candidate: string,
	truncated: boolean,
): SiblingLinkSignal {
	if (subjectApex === null) return { status: 'not-assessed', firstSeen: null, notAfter: null, reason: 'subject-has-no-apex' };
	const candidateApex = apexOf(candidate);
	const row = siblings.find((sibling) => sibling.sibling === candidateApex || sibling.sibling === candidate);
	if (row === undefined && truncated) return { status: 'not-assessed', firstSeen: null, notAfter: null, reason: 'page-limit-reached' };
	if (row === undefined) return { status: 'absent', firstSeen: null, notAfter: null };
	return {
		status: 'observed',
		firstSeen: isoOf(row.firstSeen),
		notAfter: isoOf(row.notAfter),
		...(row.apexCount !== undefined ? { apexCount: row.apexCount } : {}),
	};
}

/**
 * The nearest pair of issuance times across the two domains. O(n log n): both sides are sorted and walked once,
 * so a 200-row page pair costs nothing measurable against the read it came from.
 */
function nearestIssuance(
	subject: readonly NameObservation[],
	candidate: readonly NameObservation[],
	timeOf: (row: NameObservation) => number,
): { seconds: number; subjectName: string; candidateName: string } | null {
	if (subject.length === 0 || candidate.length === 0) return null;
	const byTime = (rows: readonly NameObservation[]) => [...rows].sort((a, b) => timeOf(a) - timeOf(b));
	const mine = byTime(subject);
	const theirs = byTime(candidate);
	let best: { seconds: number; subjectName: string; candidateName: string } | null = null;
	let j = 0;
	for (const row of mine) {
		while (j + 1 < theirs.length && Math.abs(timeOf(theirs[j + 1]!) - timeOf(row)) <= Math.abs(timeOf(theirs[j]!) - timeOf(row))) j++;
		const seconds = Math.abs(timeOf(theirs[j]!) - timeOf(row));
		if (best === null || seconds < best.seconds) best = { seconds, subjectName: row.name, candidateName: theirs[j]!.name };
	}
	return best;
}

type Nearest = { seconds: number; subjectName: string; candidateName: string };
/**
 * `complete` is true when EVERY row on both sides was eligible for the basis used. When it is false the basis
 * compared a subset, so a miss says nothing about the rows it skipped and must not be reported as 'absent' --
 * the same rule as a truncated page, for the same reason.
 */
type Measurement = { basis: CoIssuanceBasis; nearest: Nearest | null; complete: boolean };

const loggedOnly = (rows: readonly NameObservation[]) => rows.filter((row) => row.loggedAt !== undefined);

function closer(a: Nearest | null, b: Nearest | null): Nearest | null {
	return a === null || (b !== null && b.seconds < a.seconds) ? b : a;
}

/** The nearest pair among rows sharing one non-empty issuer; one CA's notBefore is one clock, one offset. */
function nearestWithinIssuers(subject: readonly NameObservation[], candidate: readonly NameObservation[]): Nearest | null {
	const issuers = new Set(subject.map((row) => row.issuer).filter((issuer) => issuer.length > 0));
	let best: Nearest | null = null;
	for (const issuer of [...issuers].sort()) {
		const pair = [subject, candidate].map((rows) => rows.filter((row) => row.issuer === issuer));
		best = closer(best, nearestIssuance(pair[0]!, pair[1]!, (row) => row.firstSeen));
	}
	return best;
}

/**
 * True when one identical non-empty issuer covers every row on both sides, so the notBefore basis compared the
 * whole population on one clock. With a second issuer in play some rows could not be compared at all.
 */
function shareOneIssuer(subject: readonly NameObservation[], candidate: readonly NameObservation[]): boolean {
	const issuers = new Set([...subject, ...candidate].map((row) => row.issuer));
	return issuers.size === 1 && !issuers.has('');
}

/**
 * Which clock the two sides' issuance times are compared on. notBefore is set by each CA with its own backdating,
 * so across two CAs it reads two clocks. Order: the CT log entry time (CA-independent) when both sides have rows
 * carrying it; else notBefore, but only between rows of one identical non-empty issuer; else no basis, and the
 * caller reports 'not-assessed'. Two empty issuers are not an identical issuer.
 */
function measureIssuance(subject: readonly NameObservation[], candidate: readonly NameObservation[]): Measurement {
	const loggedSubject = loggedOnly(subject);
	const loggedCandidate = loggedOnly(candidate);
	if (loggedSubject.length > 0 && loggedCandidate.length > 0) {
		return {
			basis: 'log-entry',
			nearest: nearestIssuance(loggedSubject, loggedCandidate, (row) => row.loggedAt ?? row.firstSeen),
			// Rows written before loggedAt existed are never backfilled, so a mixed estate is the common case.
			complete: loggedSubject.length === subject.length && loggedCandidate.length === candidate.length,
		};
	}
	const sameIssuer = nearestWithinIssuers(subject, candidate);
	if (sameIssuer !== null) return { basis: 'not-before-same-issuer', nearest: sameIssuer, complete: shareOneIssuer(subject, candidate) };
	return { basis: null, nearest: null, complete: false };
}

function coIssuance(subject: DomainRows, candidate: DomainRows, windowSeconds: number): CoIssuanceSignal {
	const none = { nearestSeconds: null, withinWindow: false, subjectName: null, candidateName: null, basis: null } as const;
	if (subject.names.length === 0 || candidate.names.length === 0) return { status: 'not-assessed', ...none, reason: 'no-rows' };
	const { basis, nearest, complete } = measureIssuance(subject.names, candidate.names);
	if (nearest === null) return { status: 'not-assessed', ...none, reason: 'issuance-clocks-not-comparable' };
	const withinWindow = nearest.seconds <= windowSeconds;
	// Unread or unexamined rows can only bring the pair CLOSER, so a hit stands on what we did read and only a
	// miss stays open: a miss over part of the population is not evidence about the whole of it.
	const truncated = subject.truncated || candidate.truncated;
	const open = !withinWindow && (truncated || !complete);
	return {
		status: open ? 'not-assessed' : withinWindow ? 'observed' : 'absent',
		basis,
		nearestSeconds: nearest.seconds,
		withinWindow,
		subjectName: nearest.subjectName,
		candidateName: nearest.candidateName,
		...(open ? { reason: truncated ? ('page-limit-reached' as const) : ('issuance-population-incomplete' as const) } : {}),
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
	siblingsTruncated = false,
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
			siblingLink: siblingLink(subjectApex, siblings, domain, siblingsTruncated),
			coIssuance: coIssuance(subject, rows, windowSeconds),
			sharedIssuers: sharedIssuers(subject.names, rows.names),
		})),
	};
}

/** `against`: 1..CORRELATE_CANDIDATES distinct hostnames, comma-separated, none of them the subject. */
export function parseCandidates(raw: string | null, subject: string, parseDomain: (value: string | null) => string | null): string[] {
	if (raw === null) throw new InvalidRequestError('against must be a comma-separated list of hostnames');
	const parts = raw
		.split(',')
		.map((part) => part.trim())
		.filter((part) => part.length > 0);
	if (parts.length === 0) throw new InvalidRequestError('against must name at least one hostname');
	if (parts.length > CORRELATE_CANDIDATES) throw new InvalidRequestError(`against takes at most ${CORRELATE_CANDIDATES} hostnames`);
	const domains: string[] = [];
	for (const part of parts) {
		const domain = parseDomain(part);
		if (domain === null) throw new InvalidRequestError('against must contain only hostnames');
		if (domain === subject) throw new InvalidRequestError('against must not repeat the subject domain');
		if (!domains.includes(domain)) domains.push(domain);
	}
	return domains;
}

/** `window`: whole seconds, 0..MAX_WINDOW_SECONDS; DEFAULT_WINDOW_SECONDS when absent. */
export function parseWindow(raw: string | null): number {
	if (raw === null) return DEFAULT_WINDOW_SECONDS;
	if (!/^\d{1,7}$/.test(raw.trim())) throw new InvalidRequestError('window must be a whole number of seconds');
	const seconds = Number(raw.trim());
	if (seconds > MAX_WINDOW_SECONDS) throw new InvalidRequestError(`window must be at most ${MAX_WINDOW_SECONDS} seconds`);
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
	signal?: AbortSignal,
): Promise<{
	subject: DomainRows;
	siblings: SiblingObservation[];
	siblingsTruncated: boolean;
	candidates: Array<{ domain: string; rows: DomainRows }>;
}> {
	const apex = apexOf(subjectDomain);
	const scan = async (domain: string): Promise<DomainRows> => {
		const page = await reader.scan(domain, { limit: CORRELATE_PAGE_LIMIT, signal });
		return { names: page.names, truncated: page.truncated };
	};
	const [subject, siblingPage, ...rows] = await Promise.all([
		scan(subjectDomain),
		apex === null
			? Promise.resolve({ siblings: [] as SiblingObservation[], truncated: false })
			: reader.siblings(apex, { limit: CORRELATE_PAGE_LIMIT, signal }),
		...candidates.map(scan),
	]);
	return {
		subject,
		siblings: siblingPage.siblings,
		siblingsTruncated: siblingPage.truncated,
		candidates: candidates.map((domain, at) => ({ domain, rows: rows[at]! })),
	};
}
