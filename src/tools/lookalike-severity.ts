// SPDX-License-Identifier: BUSL-1.1

/**
 * Lookalike severity calibration — issue #264.
 *
 * Pure function: classifies a registered lookalike domain into a severity
 * tier based on its detection signals. Designed so the matrix can be
 * unit-tested without DNS/HTTP plumbing.
 *
 * Matrix (issue #264):
 *   - mail-infra alone                       → MEDIUM
 *   - mail-infra + recent registration (<90d) → HIGH
 *   - mail-infra + disposable MX provider     → HIGH
 *   - mail-infra + no web content             → HIGH
 *   - mail-infra + parked web reading (#1202) → HIGH
 *   - mail-infra + over two years old + a likeness that could be chance,
 *     with none of the corroborators above → LOW
 *   - web only                                → LOW
 *   - web only + recent registration (<90d)   → MEDIUM
 *
 * `webPresence === 'parked'` corroborates exactly as "no web content" does: a
 * parked lookalike carries no legitimate operator content, which is what the
 * no-content leg approximates. `'unmeasured'` is NEVER a corroborator (#264).
 *
 * `registrationDays === null` means "unknown" (RDAP failed or returned no
 * event); treated as not-recent so the fallback never elevates severity
 * on a single absent signal. It is not long-registered either: an age that was
 * not read never lowers a rating.
 */

import { extractBrandName } from '../lib/public-suffix';
import type { Severity } from '../lib/scoring';
import type { ParkingSignal, RegistrationLookupOutcome, WebPresenceReading } from './lookalike-enrichment';
import type { WildcardProbeOutcome } from './lookalike-dns';

/** Severity assigned to lookalikes that should not surface as a finding at all. */
export type LookalikeSeverity = Extract<Severity, 'low' | 'medium' | 'high'>;

/** Threshold (days) below which a registration is considered "recent" per #264. */
export const RECENT_REGISTRATION_DAYS = 90;

/**
 * Two years. A registration must be OLDER than this to count in a candidate's
 * favour. Same threshold as the certificate alerts.
 */
export const LONG_REGISTRATION_DAYS = 2 * 365;

/**
 * Finite list of disposable / throwaway MX provider hostnames. MX exchanges
 * suffixed with any of these are treated as a HIGH corroborator under the
 * #264 matrix. Easy to extend later as new providers surface in the wild.
 *
 * Match is performed as an exact-equality OR endsWith('.' + suffix) check, so
 * `mx.mailinator.com` matches `mailinator.com` but `legit-mailinator.com` does not.
 *
 * MEMBERSHIP BAR (#1198): a genuinely throwaway inbox service, or a sandbox
 * that never delivers (`mailtrap.io`). A mainstream sending provider is NOT
 * disposable however often it fronts a lookalike: `mailgun.org` sat here while
 * `generate-records.ts` recommended `include:mailgun.org` to customers, and on
 * a 4.5-year-old candidate it was the sole HIGH corroborator. The list must
 * stay disjoint from the providers the product recommends — pinned by
 * `test/audits/disposable-mx-providers.audit.test.ts`.
 */
export const DISPOSABLE_MX_PROVIDERS: readonly string[] = [
	'mailtrap.io',
	'inbox.eu',
	'temp-mail.org',
	'guerrillamail.com',
	'mailinator.com',
	'10minutemail.com',
];

/**
 * Mail servers a registrar publishes as the default for its domains. A
 * candidate carrying exactly this set shows that nobody changed its mail setup,
 * not that mail is off: forwarding at the registrar needs no DNS change.
 *
 * Porkbun: https://kb.porkbun.com/article/183-how-to-reset-dns-and-park-your-domain
 */
const REGISTRAR_DEFAULT_MAIL: ReadonlyArray<{ registrar: string; hosts: readonly string[] }> = [
	{ registrar: 'Porkbun', hosts: ['fwd1.porkbun.com', 'fwd2.porkbun.com'] },
];

/** The registrar whose published default mail servers are exactly these MX hosts, or `null`. */
export function registrarDefaultMailOf(mxExchanges: readonly string[]): string | null {
	const seen = new Set(mxExchanges.map((host) => host.trim().toLowerCase().replace(/\.$/, '')));
	const match = REGISTRAR_DEFAULT_MAIL.find(({ hosts }) => hosts.length === seen.size && hosts.every((host) => seen.has(host)));
	return match?.registrar ?? null;
}

/** Signals harvested per lookalike candidate; fed verbatim into the calibrator. */
export interface LookalikeSignals {
	/** A record present (web infrastructure registered). */
	hasA: boolean;
	/** Real (non-null) MX record present (mail infrastructure registered). */
	hasMX: boolean;
	/**
	 * Domain age in days since RDAP `registration` event. `null` when RDAP
	 * lookup failed, returned no event, or the TLD has no RDAP server in our
	 * fallback map. Per design: null is "unknown" and never elevates severity.
	 */
	registrationDays: number | null;
	/**
	 * Why {@link registrationDays} is or is not populated (#867). Optional so
	 * callers that only need the calibration matrix can omit it; the finding
	 * builders default an absent value to `not_attempted`. Never read by the
	 * calibrator — an unknown age is "not recent" whatever the reason.
	 */
	registrationLookup?: RegistrationLookupOutcome;
	/** MX exchange host suffix matches one of {@link DISPOSABLE_MX_PROVIDERS}. */
	mxOnDisposable: boolean;
	/**
	 * HEAD probe of the candidate domain returned a 2xx/3xx response. Fail-soft:
	 * any probe failure (connect refused, timeout, DNS lookup miss) MUST be
	 * recorded as `true` here so a flaky probe doesn't synthesise a HIGH
	 * "no-content corroborator" out of nothing.
	 */
	hasWebContent: boolean;
	/**
	 * #1202 — the tri-state web reading carried beside {@link hasWebContent}
	 * (`false` there iff `none` here). Optional so callers that never measured
	 * it (hand-built fixtures) keep today's
	 * matrix exactly; absent is read as "not parked".
	 */
	webPresence?: WebPresenceReading;
	/**
	 * {@link likenessCouldBeChance} for this candidate and the scanned
	 * domain. Absent = not judged, which never lowers a rating.
	 */
	likenessCouldBeChance?: boolean;
	/** True when the candidate's own A or MX lookup failed. Evidence that was not read never lowers a rating. */
	recordsUnread?: boolean;
	/** Days since the latest RDAP `transfer` event; `null` or absent when none was published or read. */
	daysSinceTransfer?: number | null;
	/** {@link registrarDefaultMailOf}; prose and metadata only, never read by the calibrator. */
	registrarDefaultMail?: string | null;
	/** #1202 — the parking signals observed; feeds the finding prose and metadata only, never the calibrator. */
	parkingSignals?: ParkingSignal[];
	/** #1202 — the phase-2 wildcard probe's outcome; metadata only, never read by the calibrator. */
	wildcardProbe?: WildcardProbeOutcome;
}

/**
 * Check whether an MX exchange host belongs to a disposable / throwaway
 * mail provider in {@link DISPOSABLE_MX_PROVIDERS}.
 */
export function isDisposableMxHost(exchange: string): boolean {
	const host = exchange.trim().toLowerCase().replace(/\.$/, '');
	if (host.length === 0) return false;
	for (const suffix of DISPOSABLE_MX_PROVIDERS) {
		if (host === suffix || host.endsWith('.' + suffix)) return true;
	}
	return false;
}

/** True when the supplied registration age signals a "recent" (<90d) registration. */
export function isRecentRegistration(registrationDays: number | null): boolean {
	return registrationDays !== null && registrationDays < RECENT_REGISTRATION_DAYS;
}

/** True when one insertion, deletion or substitution turns `a` into `b`. */
function isOneEditApart(a: string, b: string): boolean {
	const [short, long] = a.length <= b.length ? [a, b] : [b, a];
	if (long.length - short.length > 1 || a === b) return false;
	let i = 0;
	while (i < short.length && short[i] === long[i]) i++;
	return short.slice(short.length === long.length ? i + 1 : i) === long.slice(i + 1);
}

/** True when a letter in one label stands where the other, of equal length, has a digit. */
function swapsLetterForDigit(a: string, b: string): boolean {
	const isDigit = (char: string): boolean => char >= '0' && char <= '9';
	return a.length === b.length && [...a].some((char, i) => char !== b[i] && isDigit(char) !== isDigit(b[i]));
}

/**
 * Whether the likeness could be chance: the same word under another
 * ending, or one letter off. Never for a name that adds a word to the brand
 * (`acme-login`), swaps a letter for a digit (`acm3`), or is further away than
 * one letter (`acrne`), because those do not happen by chance. Two neighbouring
 * letters swapped round count as two, so age does not lower those either.
 */
export function likenessCouldBeChance(candidateDomain: string, seedDomain: string): boolean {
	const candidate = extractBrandName(candidateDomain);
	const seed = extractBrandName(seedDomain);
	if (!candidate || !seed) return false;
	return candidate === seed || (isOneEditApart(candidate, seed) && !swapsLetterForDigit(candidate, seed));
}

/** Any signal that lifts a mail-capable candidate to HIGH. */
function hasHighCorroborator(signals: LookalikeSignals): boolean {
	return (
		isRecentRegistration(signals.registrationDays) || signals.mxOnDisposable || !signals.hasWebContent || signals.webPresence === 'parked'
	);
}

/**
 * True when a long registration lowers this mail-capable candidate:
 * over two years old, a likeness that could be chance, and no HIGH corroborator.
 * Not when its own records were only partly read, and not within
 * {@link RECENT_REGISTRATION_DAYS} of a transfer: an old name that has just moved
 * can be in new hands.
 */
export function isLoweredByAge(signals: LookalikeSignals): boolean {
	if (!signals.hasMX || signals.likenessCouldBeChance !== true || hasHighCorroborator(signals)) return false;
	if (signals.recordsUnread || isRecentRegistration(signals.daysSinceTransfer ?? null)) return false;
	return signals.registrationDays !== null && signals.registrationDays > LONG_REGISTRATION_DAYS;
}

/**
 * Pure calibrator: map detection signals onto the issue #264 severity matrix.
 *
 * Implementation notes:
 *   - Mail-infra is the primary axis; web-only is the fallback axis.
 *   - HIGH requires mail-infra AND at least one corroborator
 *     (recent registration, disposable MX, no web content, or a parked web
 *     reading — #1202).
 *   - MEDIUM is the mail-infra default (no corroborator), OR web-only +
 *     recent registration.
 *   - A long registration lowers the mail-infra default to LOW
 *     ({@link isLoweredByAge}); it never lowers a HIGH.
 *   - LOW is also web-only with no corroborator. A parked reading does not move
 *     the web-only tier.
 */
export function calibrateLookalikeSeverity(signals: LookalikeSignals): LookalikeSeverity {
	// Web-only path: A record but no MX.
	if (!signals.hasMX) return isRecentRegistration(signals.registrationDays) ? 'medium' : 'low';
	if (hasHighCorroborator(signals)) return 'high';
	return isLoweredByAge(signals) ? 'low' : 'medium';
}
