// SPDX-License-Identifier: BUSL-1.1

/**
 * DANE-HTTPS check.
 * Validates TLSA records specifically for the HTTPS endpoint (_443._tcp.{domain}).
 *
 * Copyright (c) 2023-2026 BLACKVEIL Security
 * Licensed under BUSL-1.1
 */

import type { CheckResult, DNSQueryFunction, Finding, RawDNSQueryFunction, RawDNSResponse } from '../types';
import { buildCheckResult, buildNotAssessedResult, createFinding } from '../check-utils';
import {
	buildRcodeAbstentionResult,
	isConclusiveRcode,
	isInconclusiveRcode,
	queryWithRcode,
	rawQueryWithRetry,
} from '../dns-rcode';
import { analyzeTlsaRecords, DANE_PIN_NOT_ASSESSED_REASONS, isTransientDanePinReason } from './dane-analysis';
import type { TlsaVerificationContext } from './dane-analysis';

/** Options for {@link checkDANEHTTPS}. */
export interface CheckDaneHttpsOptions extends TlsaVerificationContext {
	timeout?: number;
	rawQueryDNS?: RawDNSQueryFunction;
	/**
	 * Lazy certificate source (#841). Called ONLY when the TLSA lookup returned records —
	 * DANE-for-HTTPS adoption is ~0%, so an eager probe would spend a Browser Rendering
	 * session on every scan to verify nothing. A throwing resolver is a `failed` probe
	 * (`probe_unavailable`, unverified at 95, re-tried), never a verdict. Takes precedence over the static `servedCertificate` /
	 * `certificateProbe` fields when both are supplied.
	 */
	resolveServedCertificate?: () => Promise<TlsaVerificationContext>;
}

/**
 * Check DANE TLSA records for a domain's HTTPS endpoint (_443._tcp.{domain}).
 *
 * With a served certificate (or a `resolveServedCertificate` source) the pinned data is
 * VERIFIED against it — see `analyzeTlsaRecords` for the verdict ladder. Without one
 * (every BSL self-host) the result is the 1.18.0 "present, not verified" posture.
 *
 * A domain whose A and AAAA lookups both concluded with no address gets the completed "not
 * applicable" result and no TLSA lookup (dns-checks 2.8.0). This needs `rawQueryDNS` with a
 * response code; without it the TLSA lookup runs as before.
 */
export async function checkDANEHTTPS(domain: string, queryDNS: DNSQueryFunction, options?: CheckDaneHttpsOptions): Promise<CheckResult> {
	const timeout = options?.timeout ?? 5000;
	const rawQueryDNS = options?.rawQueryDNS;
	const findings: Finding[] = [];
	let hasDnssec = false;
	// True when the AD lookup threw or was not answered: DNSSEC status was never measured.
	let dnssecLookupFailed = false;
	// The answered raw A lookup, kept to decide whether the domain has any web address.
	let aResponse: RawDNSResponse | undefined;

	// Step 1: Check DNSSEC status for the domain
	if (rawQueryDNS) {
		try {
			aResponse = await rawQueryWithRetry(rawQueryDNS, domain, 'A', true, timeout);
			hasDnssec = aResponse.AD === true;
			// SERVFAIL and the like say nothing about signing, the same as a thrown lookup below.
			dnssecLookupFailed = isInconclusiveRcode(aResponse.Status);
		} catch {
			// A THROWN AD lookup never got a resolver's answer, so DNSSEC status is UNKNOWN — not
			// "unsigned". It must not reach `analyzeTlsaRecords` as `hasDnssec: false`, which would
			// score a "DANE without DNSSEC" (high) from a cut probe (SQ-207). An answered AD=false
			// does not throw and keeps that finding: it is a measured absence.
			dnssecLookupFailed = true;
		}
	}

	const tlsaName = `_443._tcp.${domain}`;

	// Step 1b: a domain with no A and no AAAA record has no HTTPS endpoint to pin, so the TLSA
	// lookup is not sent (some parked-domain nameservers never answer it, which held the check
	// until the scan deadline). Only a concluded answer counts as "no address": see `hasNoWebAddress`.
	if (rawQueryDNS && aResponse && (await hasNoWebAddress(domain, aResponse, rawQueryDNS, timeout))) {
		return noWebAddressResult(domain, tlsaName);
	}

	// Step 2: Query TLSA records at _443._tcp.{domain}
	const lookup = await lookupTlsaOrAbstain(domain, tlsaName, queryDNS, timeout);
	if ('abstain' in lookup) return lookup.abstain;
	const tlsaRecords = lookup.records;

	const hasHttpsTlsa = tlsaRecords.length > 0;
	if (hasHttpsTlsa) {
		// An unmeasured DNSSEC status is passed as `true` ONLY to suppress the unsigned verdict
		// (`hasDnssec` gates nothing else in the analyzer); the facet is reported honestly below.
		findings.push(...analyzeTlsaRecords(tlsaRecords, tlsaName, hasDnssec || dnssecLookupFailed, await resolveVerification(options)));
		if (dnssecLookupFailed) {
			findings.push(
				createFinding(
					'dane_https',
					'DNSSEC status not determined',
					'info',
					`The DNSSEC (AD) lookup for ${domain} got no answer, so whether the TLSA record at ${tlsaName} is DNSSEC-validated could not be determined. This is not evidence that ${domain} is unsigned — no DNSSEC penalty is applied. Re-run the check once name resolution is working.`,
					{ inconclusive: true, errorKind: 'dns_error' },
				),
			);
		}
	}

	// Step 3: If no TLSA records found, classify absence
	if (!hasHttpsTlsa) {
		findings.push(
			createFinding(
				'dane_https',
				'No DANE TLSA for HTTPS',
				'low',
				`No TLSA record found at ${tlsaName}. DANE can pin web server certificates to DNS, providing an additional layer of trust beyond the CA system. Implement DANE-EE (usage 3) with DNSSEC enabled for maximum security.`,
			),
		);
	}

	// Step 4: Handle case where all DNS queries failed and findings is empty
	if (findings.length === 0) {
		findings.push(
			createFinding(
				'dane_https',
				'DANE HTTPS check inconclusive',
				'medium',
				`DNS queries for DANE HTTPS TLSA records failed for ${domain}. Unable to determine DANE HTTPS status.`,
			),
		);
	}

	// Remap any finding categories to 'dane_https' (analyzeTlsaRecords produces 'dane' category)
	const remapped = findings.map((f) => ({ ...f, category: 'dane_https' as const }));

	// `recordPresent` = a TLSA record was observed at _443._tcp. The category remap above is
	// cosmetic (finding provenance) and does not bear on publication. A failed lookup returned
	// the not-assessed result above, so every result reaching here answered.
	const result = buildCheckResult('dane_https', remapped, undefined, hasHttpsTlsa);
	// An ATTEMPTED-but-unanswered pin verification with a TRANSIENT reason (cold-cache
	// pending, host unreachable, probe 5xx/throw, capture hiccup) gets `partial: true`,
	// which keeps it out of the scan-TTL cache so the next scan re-tries (mirrors the
	// MTA-STS not-assessed shape, #889). Permanent reasons (off-host redirect, host
	// mismatch, truncated chain) cache normally — no retry-forever. `checkStatus` is
	// deliberately NOT set — the TLSA measurement itself is real, so the category stays
	// completed and scored (at the unverified 95).
	const retryable = remapped.some(
		(f) =>
			(f.metadata?.certificateProbe === 'pending' || f.metadata?.certificateProbe === 'failed') &&
			isTransientDanePinReason(f.metadata?.notAssessedReason),
	);
	// A failed AD lookup likewise keeps the half-measured result out of the cache so it is re-tried.
	return retryable || (dnssecLookupFailed && hasHttpsTlsa) ? { ...result, partial: true } : result;
}

const DNS_TYPE_A = 1;
const DNS_TYPE_AAAA = 28;

/**
 * `true` when a resolver CONCLUDED (NOERROR or NXDOMAIN) and returned no record of `type`.
 * A missing `Status` (an adapter with no rcode channel) or any other rcode (SERVFAIL, REFUSED)
 * concluded nothing, and an empty answer set under it is not evidence of absence.
 */
function concludedWithoutRecord(resp: RawDNSResponse, type: number): boolean {
	return isConclusiveRcode(resp.Status) && !(resp.Answer ?? []).some((answer) => answer.type === type);
}

/**
 * Whether the domain has neither an A nor an AAAA record, read from the answered A lookup and
 * confirmed by one AAAA lookup (sent only when the A lookup concluded empty). A thrown or
 * unconcluded AAAA lookup is NOT "no address": the TLSA lookup then runs as before.
 */
async function hasNoWebAddress(domain: string, aResponse: RawDNSResponse, rawQueryDNS: RawDNSQueryFunction, timeout: number): Promise<boolean> {
	if (!concludedWithoutRecord(aResponse, DNS_TYPE_A)) return false;
	try {
		return concludedWithoutRecord(await rawQueryDNS(domain, 'AAAA', false, { timeout }), DNS_TYPE_AAAA);
	} catch {
		return false;
	}
}

/**
 * NOT APPLICABLE — the domain has no web address, so there is no HTTPS endpoint for DANE to pin.
 * Same shape as check-dane's "SMTP DANE not applicable (no inbound mail)": a completed result with
 * one `info` finding (score 100). The TLSA lookup was not made, so `recordPresent` stays undefined
 * ("not determined") and the "No DANE TLSA for HTTPS" absence finding is never filed.
 */
function noWebAddressResult(domain: string, tlsaName: string): CheckResult {
	return buildCheckResult(
		'dane_https',
		[
			createFinding(
				'dane_https',
				'DANE for HTTPS not applicable (no web address)',
				'info',
				`${domain} has no A or AAAA record, so it serves no HTTPS endpoint for DANE to pin. The TLSA lookup at ${tlsaName} was not made, so nothing is reported about DANE for this domain.`,
			),
		],
		undefined,
		undefined,
	);
}

/**
 * Look up the TLSA RRset at `_443._tcp.{domain}`, or return the abstention result when the
 * lookup never concluded. Two shapes are NOT an absence:
 *
 * - A THROWN lookup (transport error / timeout) never got a resolver's answer, so nothing was
 *   measured: abstain in the not-assessed shape (checkStatus 'error', score 0, partial) so scoring
 *   excludes the category. This used to return a COMPLETED `low` finding scored 95 — a cut probe
 *   counted as measured evidence (SQ-201).
 * - A SERVFAIL / REFUSED answer arrives as an EMPTY record set, byte-identical to a name that
 *   publishes no TLSA, because DoH answers HTTP 200 for both. It abstains through the shared rcode
 *   channel rather than filing "No DANE TLSA for HTTPS".
 *
 * A NOERROR-empty or NXDOMAIN answer is a measured absence and falls through to the caller's
 * "No DANE TLSA" branch. `recordPresent` stays undefined ("not determined") on both abstentions.
 */
async function lookupTlsaOrAbstain(
	domain: string,
	tlsaName: string,
	queryDNS: DNSQueryFunction,
	timeout: number,
): Promise<{ records: string[] } | { abstain: CheckResult }> {
	try {
		const outcome = await queryWithRcode(queryDNS, tlsaName, 'TLSA', timeout);
		if (outcome.records.length === 0 && isInconclusiveRcode(outcome.rcode)) {
			return { abstain: buildRcodeAbstentionResult('dane_https', 'DANE HTTPS', domain, 'TLSA', outcome.rcode) };
		}
		return { records: outcome.records };
	} catch {
		return {
			abstain: buildNotAssessedResult(
				'dane_https',
				createFinding(
					'dane_https',
					'DANE HTTPS not assessed — TLSA query failed',
					'info',
					`DNS query for TLSA records at ${tlsaName} failed before any resolver answered. This is not evidence either way about DANE for ${domain} — the category is excluded from scoring rather than passed. Re-run the check once name resolution is working.`,
					{ inconclusive: true, errorKind: 'dns_error' },
				),
				'error',
			),
		};
	}
}

/**
 * Resolve the verification context: the lazy source wins; a throw is a `failed` probe.
 * Absent everything → `{}` → the analyzer's default `unavailable` posture.
 */
async function resolveVerification(options: CheckDaneHttpsOptions | undefined): Promise<TlsaVerificationContext> {
	if (!options) return {};
	if (options.resolveServedCertificate) {
		try {
			return await options.resolveServedCertificate();
		} catch {
			return { certificateProbe: 'failed', certificateProbeReason: DANE_PIN_NOT_ASSESSED_REASONS.probeUnavailable };
		}
	}
	return {
		servedCertificate: options.servedCertificate,
		certificateProbe: options.certificateProbe,
		certificateProbeReason: options.certificateProbeReason,
	};
}
