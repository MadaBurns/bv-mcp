// SPDX-License-Identifier: BUSL-1.1

/**
 * DANE (DNS-Based Authentication of Named Entities) check — EMAIL ONLY.
 * Validates TLSA records for MX servers (_25._tcp.{mx-host}).
 * HTTPS DANE (_443._tcp) is handled by the dedicated check-dane-https.ts.
 *
 * Copyright (c) 2023-2026 BLACKVEIL Security
 * Licensed under BUSL-1.1
 */

import { capMxHosts, getMxHostsCutFinding } from './mx-analysis';
import type { CheckResult, DNSQueryFunction, Finding, RawDNSQueryFunction, RawDNSResponse } from '../types';
import { buildCheckResult, createFinding } from '../check-utils';
import { describeRcode, isInconclusiveRcode, queryWithRcode, rawQueryWithRetry } from '../dns-rcode';
import { analyzeTlsaRecords } from './dane-analysis';

/**
 * Corroborate an EMPTY MX answer before claiming SMTP DANE is not applicable (#639).
 *
 * Returns normally when the empty answer is a MEASUREMENT (the domain genuinely
 * publishes no usable MX). THROWS when it is a measurement FAILURE, so the caller
 * files the check INCONCLUSIVE instead of awarding a perfect score for a control it
 * never actually evaluated.
 *
 * Costs one extra DNS query, and only on the branch that was already about to make a
 * not-applicable claim — the happy path (a domain with real MX hosts) never reaches
 * here, so no cleanly-resolving mail domain pays for it.
 *
 * Degrades honestly: a consumer that supplies no `rawQueryDNS` has no rcode channel at
 * all, so there is nothing to corroborate against and the prior behaviour stands. The
 * Worker wrapper (`src/tools/check-dane.ts`) always supplies one.
 */
async function assertEmptyMxIsAMeasurement(domain: string, rawQueryDNS: RawDNSQueryFunction | undefined, timeout: number): Promise<void> {
	if (!rawQueryDNS) return;

	let response: RawDNSResponse;
	try {
		response = await rawQueryDNS(domain, 'MX', false, { timeout });
	} catch {
		// The primary lookup returned an ambiguous empty set and the corroborating probe
		// failed outright — we still cannot tell "no mail" from "could not resolve".
		// Prefix per sanitizeErrorMessage/buildDnsErrorResult's allowlist.
		throw new Error(`DNS query for MX records of ${domain} failed; SMTP DANE applicability could not be determined`);
	}

	// `isInconclusiveRcode` is the shared rule (see ../dns-rcode): NOERROR and NXDOMAIN are
	// conclusions — and a name that does not exist accepts no mail — while every other rcode
	// means the resolver declined or failed to answer, so the empty MX set measured nothing.
	if (isInconclusiveRcode(response.Status)) {
		throw new Error(
			`DNS query for MX records of ${domain} returned ${describeRcode(response.Status)}; the zone could not be resolved, so SMTP DANE applicability is undetermined`,
		);
	}
}

/**
 * Parse MX records from raw DNS response strings.
 */
function parseMxFromRaw(answers: string[]): Array<{ priority: number; exchange: string }> {
	return answers.map((answer) => {
		const parts = answer.split(' ');
		const exchange = (parts.slice(1).join(' ') || '').replace(/\.$/, '').toLowerCase();
		return { priority: Number.parseInt(parts[0], 10) || 0, exchange };
	});
}

/**
 * Check DANE TLSA records for a domain's MX servers (email DANE only).
 *
 * Emits exactly one of THREE states, which this check previously collapsed (#639):
 *
 * - **NOT APPLICABLE** — the MX lookup succeeded and the domain publishes no usable MX
 *   (none, or an RFC 7505 null MX), so there is no SMTP endpoint to DANE-pin. An `info`
 *   finding; `scan_domain` reports the category `n/a` via `notApplicableCategories`.
 * - **INCONCLUSIVE** — the MX lookup could not be made (it threw, or the resolver
 *   answered SERVFAIL/REFUSED). This function THROWS; the caller — the Worker wrapper's
 *   `buildDnsErrorResult`, or `scan_domain`'s `safeCheck` — converts it to a
 *   `checkStatus: 'error'` result that scoring EXCLUDES as a transient failure.
 *   Previously this was swallowed into a `low` finding scoring 95, i.e. a failed
 *   measurement presented as a near-perfect one.
 * - **MISSING** — the domain accepts mail but publishes no TLSA. A `medium` finding.
 *
 * @throws when the domain's MX records could not be resolved (the INCONCLUSIVE state).
 */
export async function checkDANE(
	domain: string,
	queryDNS: DNSQueryFunction,
	options?: { timeout?: number; rawQueryDNS?: RawDNSQueryFunction },
): Promise<CheckResult> {
	const timeout = options?.timeout ?? 5000;
	const rawQueryDNS = options?.rawQueryDNS;
	const findings: Finding[] = [];
	let hasMxTlsa = false;
	let realMxHosts = 0;
	// MX hosts whose _25._tcp TLSA lookup errored. Read ONLY by `recordPresent` below, to tell
	// "we looked and found no TLSA" from "we never got a look"; never scored, never a finding.
	let tlsaLookupFailures = 0;
	// MX hosts whose DNSSEC (AD) lookup threw or was not answered AND that publish a TLSA
	// RRset: for those, DNSSEC status was never measured (SQ-264, sibling of SQ-207).
	const dnssecUnmeasuredHosts: string[] = [];

	// Query MX records and check TLSA for each MX host.
	// Per RFC 7672 §3.1.3, SMTP DANE security requires DNSSEC on the MX host's zone —
	// not the sending domain. We check the AD flag per MX host, not the main domain.
	//
	// A throw from THIS query is deliberately not caught: it is a measurement failure,
	// and the only honest thing to report is that we could not measure. The per-host
	// TLSA/AD queries below keep their own `catch` — those are genuinely best-effort
	// enrichment of a lookup that already succeeded.
	const mxAnswers = await queryDNS(domain, 'MX', { timeout });
	// Empty exchange or RFC 7505 null MX ("0 .") = the domain explicitly does
	// not accept inbound mail. Such hosts carry no SMTP endpoint to DANE-pin.
	const mxHosts = parseMxFromRaw(mxAnswers).filter((mx) => mx.exchange && mx.exchange !== '.');
	const probedHosts = capMxHosts(mxHosts);
	const hostsCut = probedHosts.length < mxHosts.length;
	if (hostsCut) findings.push(getMxHostsCutFinding('dane', mxHosts.length));

	for (const { exchange: mxHost } of probedHosts) {
		realMxHosts++;

		// Check DNSSEC on the MX host's zone (RFC 7672 §3.1.3)
		let mxHasDnssec = false;
		let dnssecLookupFailed = false;
		if (rawQueryDNS) {
			try {
				const resp = await rawQueryWithRetry(rawQueryDNS, mxHost, 'A', true, timeout);
				mxHasDnssec = resp.AD === true;
				// SERVFAIL and the like say nothing about signing, the same as a thrown lookup below.
				dnssecLookupFailed = isInconclusiveRcode(resp.Status);
			} catch {
				// A THROWN AD lookup never got a resolver's answer, so DNSSEC status is UNKNOWN — not
				// "unsigned". It must not reach `analyzeTlsaRecords` as `hasDnssec: false`, which would
				// score "DANE without DNSSEC" (high) from a cut probe (SQ-264; same defect SQ-207 fixed
				// in check-dane-https). An answered AD=false does not throw and keeps that finding: it
				// is a measured absence.
				dnssecLookupFailed = true;
			}
		}

		const tlsaName = `_25._tcp.${mxHost}`;
		try {
			const tlsaOutcome = await queryWithRcode(queryDNS, tlsaName, 'TLSA', timeout);
			const tlsaRecords = tlsaOutcome.records;
			if (isInconclusiveRcode(tlsaOutcome.rcode)) {
				// SERVFAIL/REFUSED is an empty answer that measured nothing — count it with the
				// thrown lookups so "every lookup failed" below is recognised (SQ-279).
				tlsaLookupFailures++;
			} else if (tlsaRecords.length > 0) {
				hasMxTlsa = true;
				// An unmeasured DNSSEC status is passed as `true` ONLY to suppress the unsigned verdict
				// (`hasDnssec` gates nothing else in the analyzer); the facet is reported honestly below.
				findings.push(...analyzeTlsaRecords(tlsaRecords, tlsaName, mxHasDnssec || dnssecLookupFailed));
				if (dnssecLookupFailed) dnssecUnmeasuredHosts.push(mxHost);
			}
		} catch {
			// Individual MX TLSA query failed — skip this host
			tlsaLookupFailures++;
		}
	}

	if (dnssecUnmeasuredHosts.length > 0) {
		findings.push(
			createFinding(
				'dane',
				'DNSSEC status not determined',
				'info',
				`The DNSSEC (AD) lookup got no answer for MX host(s) ${dnssecUnmeasuredHosts.join(', ')}, so whether their TLSA records are DNSSEC-validated could not be determined. This is not evidence that the MX host zone is unsigned — no DNSSEC penalty is applied. Re-run the check once name resolution is working.`,
				{ inconclusive: true, errorKind: 'dns_error' },
			),
		);
	}

	// The TLSA record of some hosts was not read, so what follows covers only the others.
	const someTlsaUnread = tlsaLookupFailures > 0 && tlsaLookupFailures < realMxHosts;
	if (someTlsaUnread) {
		findings.push(
			createFinding(
				'dane',
				'Some mail servers could not be checked for DANE',
				'info',
				`The TLSA lookup failed for ${tlsaLookupFailures} of the ${realMxHosts} mail servers checked for ${domain}. This result covers only the others. Re-run the check once name resolution is working.`,
				{ inconclusive: true, errorKind: 'dns_error' },
			),
		);
	}

	// Step 3: classify absence. Branch on whether the domain actually accepts mail
	// (DANE-email-1): a domain with no MX (or only a null MX) does not receive email,
	// so SMTP DANE is not applicable — that is an INFO note (score 100), NOT a medium
	// deficiency. Only a mail-accepting domain that omits TLSA is a real gap (medium →
	// 85). This mirrors the MTA-STS no-inbound-mail fork and prevents parked/web-only
	// domains from being dinged for an email control they don't need.
	if (!hasMxTlsa && findings.every((f) => f.severity !== 'medium' || !f.title.includes('Malformed'))) {
		if (realMxHosts === 0) {
			// An EMPTY MX answer is not self-evidently a measurement — SERVFAIL and REFUSED
			// both arrive here looking identical to NODATA. Corroborate before claiming
			// not-applicable; this throws (→ INCONCLUSIVE) when it cannot be corroborated.
			await assertEmptyMxIsAMeasurement(domain, rawQueryDNS, timeout);
			findings.push(
				createFinding(
					'dane',
					'SMTP DANE not applicable (no inbound mail)',
					'info',
					`${domain} publishes no usable MX records (none, or an RFC 7505 null MX), so it does not accept inbound email. SMTP DANE (TLSA at _25._tcp) is therefore not applicable.`,
				),
			);
		} else if (tlsaLookupFailures === realMxHosts) {
			// Every `_25._tcp` lookup threw or was SERVFAIL/REFUSED: no host was ever observed
			// to lack a TLSA, so "No DANE TLSA for MX servers" would certify an absence nobody
			// measured. THROW, like the unresolvable-MX case above, so the caller files the
			// category INCONCLUSIVE (SQ-279). Prefix per sanitizeErrorMessage/buildDnsErrorResult.
			throw new Error(`DNS query for TLSA records of the MX hosts of ${domain} failed; SMTP DANE status could not be determined`);
		} else {
			findings.push(
				createFinding(
					'dane',
					'No DANE TLSA for MX servers',
					'medium',
					'No TLSA records found for MX server SMTP ports (_25._tcp). DANE pins TLS certificates to DNS, preventing CA misissuance attacks on email delivery.',
				),
			);
		}
	}

	// Step 5: Handle case where all DNS queries failed
	if (findings.length === 0) {
		findings.push(
			createFinding(
				'dane',
				'DANE check inconclusive',
				'medium',
				`DNS queries for DANE TLSA records failed for ${domain}. Unable to determine DANE status.`,
			),
		);
	}

	// `recordPresent` answers only "was a TLSA record published for this domain's SMTP
	// endpoints". UNDEFINED where nothing was actually observed: no usable MX host means no
	// _25._tcp name was ever queried (SMTP DANE not applicable), and an all-errored per-host
	// sweep is a failed measurement — neither is "we looked and there was nothing".
	const recordPresent = hasMxTlsa ? true : realMxHosts > 0 && tlsaLookupFailures < realMxHosts ? false : undefined;

	const result = buildCheckResult('dane', findings, undefined, recordPresent);
	// A failed AD lookup keeps the half-measured result out of the cache so it is re-tried; a capped host list is half-measured too.
	return dnssecUnmeasuredHosts.length > 0 || someTlsaUnread || hostsCut ? { ...result, partial: true } : result;
}
