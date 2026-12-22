// SPDX-License-Identifier: BUSL-1.1

/**
 * PTR / forward-confirmed reverse DNS (FCrDNS) check for a domain's mail servers.
 *
 * For each MX host, resolves its A records, performs a PTR lookup on each IP, then
 * forward-confirms: the PTR hostname's A records must contain the original IP (canonical
 * FCrDNS). Hardening-tier, bonus-only — absence never penalizes (`info`); a present but
 * unconfirmed PTR is `low`. Mirrors `check-mx`'s provider-options signature so managed
 * mail (Google/M365) is credited rather than flagged.
 *
 * The resolution phase is scheduled through a bounded pool — see `PTR_LOOKUP_CONCURRENCY`.
 */

import { capMxHosts, getMxHostsCutFinding } from '@blackveil/dns-checks';
import { buildCheckResult, createFinding, type CheckResult, type Finding } from '../lib/scoring';
import { buildDnsErrorResult } from '../lib/dns-error-result';
import { queryDnsRecordsWithRcode, queryMxRecordsWithRcode } from '../lib/dns';
import type { QueryDnsOptions } from '../lib/dns-types';
import { mapConcurrent } from '../lib/map-concurrent';
import { detectProviderMatches, loadProviderSignatures } from '../lib/provider-signatures';

export interface CheckPtrOptions {
	providerSignaturesUrl?: string;
	providerSignaturesAllowedHosts?: string[];
	providerSignaturesSha256?: string;
}

/**
 * Max DNS lookups this check keeps in flight during the mail-host / FCrDNS resolution phases.
 *
 * PTR is intrinsically serial *per IP* (PTR lookup, then a forward-confirming A lookup on the
 * PTR hostname), and the total query count is `1 (MX) + |mxHosts| (A) + 2 x |IPs|`. Resolving
 * that entirely serially made the check's latency scale with the size of the mail estate:
 * fastmail.com publishes 2 MX hosts resolving to 12 IPs = 27 serial round-trips, ~8.1s at a
 * ~300ms cold RTT, which exceeds the 8s per-check budget and surfaced as a `ptr` timeout in
 * `scan_domain` (#641). Scheduling those same queries through a bounded pool collapses them
 * into ~8 rounds (~2.4s cold) for that shape.
 *
 * **Why bounded rather than an unbounded `Promise.all` over the IP list.** Cloudflare caps
 * subrequests per invocation at 50 on the Free plan (10k+ on Paid, which BlackVeil production
 * runs), and a cold `scan_domain` already fans out ~20 subrequests across its 19 categories.
 * An unbounded burst over an arbitrary-length IP list would raise the PEAK in-flight subrequest
 * count without limit and tighten that Free-plan ceiling for BSL self-hosters. 4 is deliberately
 * conservative: it is a ~3.4x round-trip reduction on the fastmail shape while adding at most 3
 * to the instantaneous in-flight count. The TOTAL number of queries is identical either way —
 * only their scheduling changes, so the measurement (findings, severities, score) is unchanged.
 *
 * Inside `scan_domain` this composes with (and stays well under) the scan-wide
 * `Semaphore(SCAN_DNS_CONCURRENCY = 12)` that already caps outbound DoH fetches for the whole
 * fan-out, so the scan's peak subrequest pressure is unchanged. On a DIRECT `check_ptr` call
 * there is no such semaphore, which is why this bound lives here rather than being left to the
 * caller.
 */
const PTR_LOOKUP_CONCURRENCY = 4;

/** One mail-host IP awaiting PTR / forward-confirmation, carrying its originating MX host. */
interface MailHostIp {
	host: string;
	ip: string;
}

/** One mail host's A lookup: the addresses plus whether the resolver failed to answer (SERVFAIL/REFUSED). */
interface HostIpLookup {
	records: string[];
	inconclusive: boolean;
}

/** Per-IP FCrDNS outcome. `detail` is the human-readable fragment for this IP. */
interface PtrOutcome {
	status: 'confirmed' | 'mismatched' | 'missing' | 'inconclusive';
	detail: string;
}

/** Max PTR names forward-confirmed per IP (one forward A lookup each, serial, early exit on a match). */
const MAX_PTR_NAMES_PER_IP = 4;

/** Max mail-host addresses checked per domain. The scanned zone decides how many exist, and each costs up to five lookups. */
const MAX_MAIL_HOST_IPS = 60;

/**
 * Result for a domain whose MX lookup produced no usable mail host. A SERVFAIL/REFUSED lookup is the
 * resolver failing to answer, NOT a domain without inbound mail, so it abstains in the shared
 * not-assessed shape; only a conclusive empty answer (or an RFC 7505 null MX) is "not applicable".
 */
function noMailHostsResult(domain: string, nullMx: boolean, lookupInconclusive: boolean): CheckResult {
	if (lookupInconclusive) {
		return buildDnsErrorResult('ptr', 'PTR', new Error(`DNS query failed: the MX lookup for ${domain} was not answered`));
	}
	// Mirrors check_dane's no-inbound-mail fork: the domain does not accept email,
	// so PTR/FCrDNS is NOT APPLICABLE — not a measurement that failed.
	return buildCheckResult('ptr', [
		createFinding(
			'ptr',
			'PTR not applicable (no inbound mail)',
			'info',
			`${domain} publishes no usable MX records (${nullMx ? 'an RFC 7505 null MX' : 'none'}), so it does not accept inbound email. Reverse DNS (PTR / forward-confirmed reverse DNS) for mail servers is therefore not applicable.`,
			{ applicable: false, nullMx, mailHostCount: 0 },
		),
	]);
}

/**
 * Result when mail hosts EXIST but none yielded an address, so FCrDNS could not be evaluated.
 * If any host's A lookup was a SERVFAIL/REFUSED the emptiness is not a measurement, so abstain
 * rather than file "Mail server IPs unresolved".
 */
function unresolvedMailHostsResult(mxHosts: string[], lookupInconclusive: boolean): CheckResult {
	if (lookupInconclusive) {
		return buildDnsErrorResult(
			'ptr',
			'PTR',
			new Error(`DNS query failed: A lookups for ${mxHosts.length} mail server host(s) were not answered`),
		);
	}
	return buildCheckResult('ptr', [
		createFinding(
			'ptr',
			'Mail server IPs unresolved',
			'info',
			`Could not resolve A records for ${mxHosts.length} mail server host(s) (${mxHosts.join(', ')}); reverse DNS could not be evaluated.`,
			{ controlPresent: false, mailHostCount: mxHosts.length },
		),
	]);
}

export async function checkPtr(domain: string, options?: CheckPtrOptions, dnsOptions?: QueryDnsOptions): Promise<CheckResult> {
	try {
		// The rcode is kept: an MX lookup that SERVFAILed returns the same empty list as a domain
		// that publishes no MX, and "no inbound mail" must never be concluded from a failed lookup.
		const { records: mx, inconclusive: mxLookupInconclusive } = await queryMxRecordsWithRcode(domain, dnsOptions);

		// An RFC 7505 null MX ("0 .") parses to an EMPTY exchange, so a null-MX domain
		// still yields `mx.length === 1` while carrying no mail host at all. Filter those
		// (and any empty/root exchange) out first and branch on the usable-host count, so
		// "no MX at all" and "null MX" both land in the same not-applicable fork. Branching
		// on `mx.length` alone let a null-MX domain fall through to the resolution loop and
		// emit the degenerate "could not resolve A records for 0 mail server host(s)".
		const mailHosts = mx
			.map((r) => ({ priority: r.priority, exchange: r.exchange.replace(/\.$/, '').toLowerCase() }))
			.filter(({ exchange }) => exchange.length > 0 && exchange !== '.');
		const mxHosts = capMxHosts(mailHosts).map(({ exchange }) => exchange);

		if (mxHosts.length === 0) return noMailHostsResult(domain, mx.length > 0, mxLookupInconclusive);

		// Managed-provider credit: the provider controls PTR; treat the control as present.
		const signatures = await loadProviderSignatures({
			sourceUrl: options?.providerSignaturesUrl,
			allowedHosts: options?.providerSignaturesAllowedHosts,
			expectedSha256: options?.providerSignaturesSha256,
		});
		const providerMatches = detectProviderMatches(mxHosts, signatures.inbound);
		if (providerMatches.length > 0) {
			const names = providerMatches.map((m) => m.provider).join(', ');
			return buildCheckResult(
				'ptr',
				[
					createFinding(
						'ptr',
						'PTR managed by mail provider',
						'info',
						`Mail is handled by managed provider(s) (${names}); reverse DNS (PTR) is provider-controlled and not configurable by the domain owner.`,
						{ providers: providerMatches.map((m) => m.provider), signatureSource: signatures.source },
					),
				],
				true,
			);
		}

		// Resolution is issued through a BOUNDED pool (PTR_LOOKUP_CONCURRENCY) rather than
		// serially. The queries themselves are unchanged — same hosts, same IPs, same order of
		// results — so the findings/severities/score for a given DNS state are identical; only
		// the round-trip count drops. `mapConcurrent` writes results back by INDEX, so the
		// per-IP detail fragments stay in MX-record order regardless of which lookup finishes
		// first (the sole order-dependent output in this check).
		//
		// Error handling mirrors the old serial loop: the first failure aborts the check and
		// propagates to the top-level catch (transient-error result). The `firstError` latch
		// makes queued items no-op instead of rejecting, so in-flight siblings settle quietly
		// rather than surfacing as unhandled rejections, and no NEW work is dispatched after
		// a failure.
		let firstError: unknown;

		const ipsPerHost = await mapConcurrent(mxHosts, PTR_LOOKUP_CONCURRENCY, async (host): Promise<HostIpLookup> => {
			if (firstError !== undefined) return { records: [], inconclusive: false };
			try {
				return await queryDnsRecordsWithRcode(host, 'A', dnsOptions);
			} catch (err) {
				firstError ??= err;
				return { records: [], inconclusive: false };
			}
		});
		if (firstError !== undefined) throw firstError;

		const allMailHostIps: MailHostIp[] = mxHosts.flatMap((host, index) => ipsPerHost[index].records.map((ip) => ({ host, ip })));
		const mailHostIps = allMailHostIps.slice(0, MAX_MAIL_HOST_IPS);
		const cutFindings: Finding[] = [];
		if (mxHosts.length < mailHosts.length) cutFindings.push(getMxHostsCutFinding('ptr', mailHosts.length));
		if (mailHostIps.length < allMailHostIps.length) {
			cutFindings.push(
				createFinding(
					'ptr',
					'Mail server addresses only partly checked',
					'info',
					`The mail hosts resolve to ${allMailHostIps.length} addresses. Reverse DNS was checked for the first ${MAX_MAIL_HOST_IPS}, so nothing is concluded about the rest.`,
					{ addressCount: allMailHostIps.length, addressesProbed: MAX_MAIL_HOST_IPS },
				),
			);
		}
		// A capped list is a half-measured result: disclose the cut and keep it out of the cache.
		const withCut = (result: CheckResult, controlPresent: boolean): CheckResult =>
			cutFindings.length === 0
				? result
				: { ...buildCheckResult('ptr', [...result.findings, ...cutFindings], controlPresent), partial: true };
		const hostLookupInconclusive = ipsPerHost.some((lookup) => lookup.inconclusive);

		const outcomes = await mapConcurrent(mailHostIps, PTR_LOOKUP_CONCURRENCY, async ({ host, ip }): Promise<PtrOutcome | null> => {
			if (firstError !== undefined) return null;
			try {
				// SERVFAIL/REFUSED on either lookup is the resolver failing to answer, not the
				// zone publishing nothing: file it as `inconclusive`, never as a missing or
				// mismatched PTR (the string-only `queryPtrRecords`/`queryDnsRecords` cannot tell).
				const reverseName = ip.split('.').reverse().join('.') + '.in-addr.arpa';
				const ptrOutcome = await queryDnsRecordsWithRcode(reverseName, 'PTR', dnsOptions);
				const ptrHosts = [...new Set(ptrOutcome.records.map((h) => h.replace(/\.$/, '').toLowerCase()))];
				if (ptrHosts.length === 0) {
					if (ptrOutcome.inconclusive) return { status: 'inconclusive', detail: `${host} (${ip}): PTR lookup did not complete` };
					return { status: 'missing', detail: `${host} (${ip}): no PTR record` };
				}
				// FCrDNS holds if ANY PTR name forward-resolves back to the IP (an IP may
				// legitimately carry several PTR names), so check them in order and stop at the
				// first confirmation. Bounded: a hostile or sloppy zone can publish arbitrarily many.
				const checked = ptrHosts.slice(0, MAX_PTR_NAMES_PER_IP);
				let unmeasured = false;
				for (const ptrHost of checked) {
					const forward = await queryDnsRecordsWithRcode(ptrHost, 'A', dnsOptions);
					if (forward.records.includes(ip)) {
						return { status: 'confirmed', detail: `${host} (${ip}): FCrDNS OK -> ${ptrHost}` };
					}
					if (forward.inconclusive) unmeasured = true;
				}
				// An unmeasured name could have been the confirming one, so a mismatch cannot be claimed.
				if (unmeasured) {
					return { status: 'inconclusive', detail: `${host} (${ip}): forward lookup of PTR ${checked.join(', ')} did not complete` };
				}
				return {
					status: 'mismatched',
					detail:
						checked.length === 1
							? `${host} (${ip}): PTR ${checked[0]} does not forward-resolve back to ${ip}`
							: `${host} (${ip}): none of the PTR names (${checked.join(', ')}) forward-resolve back to ${ip}`,
				};
			} catch (err) {
				firstError ??= err;
				return null;
			}
		});
		if (firstError !== undefined) throw firstError;

		const totalIps = mailHostIps.length;
		let confirmed = 0;
		let mismatched = 0;
		let missing = 0;
		let inconclusive = 0;
		const detailParts: string[] = [];

		for (const outcome of outcomes) {
			/* c8 ignore next -- unreachable: a null outcome implies firstError, which threw above */
			if (!outcome) continue;
			if (outcome.status === 'confirmed') confirmed++;
			else if (outcome.status === 'mismatched') mismatched++;
			else if (outcome.status === 'inconclusive') inconclusive++;
			else missing++;
			detailParts.push(outcome.detail);
		}

		// Every IP's lookups were answered SERVFAIL/REFUSED: nothing was measured, so abstain in
		// the shared not-assessed shape (checkStatus 'error' -> excluded from the score and never
		// cached) rather than file the failure as a missing or mismatched PTR.
		if (totalIps > 0 && inconclusive === totalIps) {
			return buildDnsErrorResult(
				'ptr',
				'PTR',
				new Error(`DNS query failed: reverse DNS lookups for all ${totalIps} mail-server IP(s) were not answered`),
			);
		}

		if (totalIps === 0) {
			const unresolved = unresolvedMailHostsResult(mxHosts, hostLookupInconclusive);
			return hostLookupInconclusive ? unresolved : withCut(unresolved, false);
		}

		const detail = detailParts.join('; ');

		if (confirmed === totalIps) {
			return withCut(
				buildCheckResult(
					'ptr',
					[
						createFinding(
							'ptr',
							'Forward-confirmed reverse DNS present',
							'info',
							`All ${totalIps} mail-server IP(s) have forward-confirmed reverse DNS (PTR). ${detail}`,
							{ confirmed, totalIps },
						),
					],
					true,
				),
				true,
			);
		}

		const findings = [] as ReturnType<typeof createFinding>[];
		if (mismatched > 0) {
			findings.push(
				createFinding(
					'ptr',
					'Reverse DNS (PTR) misconfigured',
					'low',
					`${mismatched} of ${totalIps} mail-server IP(s) have a PTR record that fails forward-confirmation. ${detail}`,
					{ confirmed, mismatched, missing, totalIps },
				),
			);
		}
		if (confirmed === 0 && mismatched === 0 && missing > 0) {
			// PTR absent entirely — bonus simply not earned, no penalty.
			findings.push(
				createFinding(
					'ptr',
					'No reverse DNS (PTR) for mail servers',
					'info',
					inconclusive > 0
						? `None of the ${totalIps - inconclusive} mail-server IP(s) that could be checked have a PTR record. ${detail}`
						: `None of the ${totalIps} mail-server IP(s) have a PTR record. ${detail}`,
					{ missing, totalIps, controlPresent: false },
				),
			);
		} else if (confirmed > 0 && mismatched === 0 && missing > 0) {
			// Partial coverage: some IPs confirmed, others missing.
			findings.push(
				createFinding(
					'ptr',
					'Partial reverse DNS (PTR) coverage',
					'low',
					`${confirmed} of ${totalIps} mail-server IP(s) have forward-confirmed reverse DNS; the rest are missing. ${detail}`,
					{ confirmed, missing, totalIps },
				),
			);
		}

		if (inconclusive > 0) {
			// Some IPs were never measured (SERVFAIL/REFUSED). Say so instead of letting the
			// findings above read as a verdict on all of them; `partial` keeps it out of the cache.
			findings.push(
				createFinding(
					'ptr',
					'Reverse DNS (PTR) not fully assessed',
					'info',
					`${inconclusive} of ${totalIps} mail-server IP(s) could not be assessed because a reverse or forward DNS lookup was not answered. No conclusion is drawn for them. ${detail}`,
					{ inconclusive: true, errorKind: 'dns_error', unassessed: inconclusive, totalIps },
				),
			);
			return { ...withCut(buildCheckResult('ptr', findings, confirmed > 0), confirmed > 0), partial: true };
		}

		return withCut(buildCheckResult('ptr', findings, confirmed > 0), confirmed > 0);
	} catch (err) {
		// Transient top-level DNS failure → structured transient-error result (see
		// buildDnsErrorResult). The `checkStatus: 'error'` shape lets scan_domain's
		// transient-zero retry fire; PTR is Hardening/bonus-only so this never penalizes.
		return buildDnsErrorResult('ptr', 'PTR', err);
	}
}
