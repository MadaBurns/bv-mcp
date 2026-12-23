// SPDX-License-Identifier: BUSL-1.1

/**
 * Real-time Blocklist (RBL) check tool.
 * Resolves MX IPs for a domain and checks against 6 DNS-based blocklists.
 *
 * Spamhaus ZEN is intentionally NOT in the provider set. bv-mcp queries via
 * shared public resolvers, where ZEN returns rate-limit/refused codes
 * (127.255.255.x) indistinguishable from a real verdict — and bv-mcp has no
 * reliable ZEN query path (its secondary-resolver token only drives
 * empty-result confirmation, it does not reroute the ZEN lookup). ZEN is
 * therefore dropped unconditionally: neither queried nor counted.
 *
 * SORBS is also excluded — the entire sorbs.net domain NXDOMAINs (SORBS shut
 * down mid-2024, confirmed cross-resolver). A dead zone NXDOMAINs every
 * query, so "not listed" is indistinguishable from "the list is gone" and
 * cannot support a deterministic clean verdict (#814). Do not re-add it
 * without a liveness sentinel (e.g. querying its 127.0.0.2 test point) to
 * confirm the zone actually answers.
 */

import { queryDnsRecordsWithRcode, queryMxRecordsWithRcode } from '../lib/dns';
import type { QueryDnsOptions } from '../lib/dns-types';
import { reverseIPv4, isPrivateIP, isValidIPv4 } from '../lib/ip-utils';
import { buildCheckResult, createFinding, withVerdict } from '../lib/scoring';
import { buildDnsErrorResult } from '../lib/dns-error-result';
import type { CheckResult, CheckCategory } from '../lib/scoring';

interface RblZone {
	name: string;
	zone: string;
}

const RBL_ZONES: RblZone[] = [
	{ name: 'SpamCop', zone: 'bl.spamcop.net' },
	{ name: 'UCEProtect L1', zone: 'dnsbl-1.uceprotect.net' },
	{ name: 'UCEProtect L2', zone: 'dnsbl-2.uceprotect.net' },
	{ name: 'Mailspike', zone: 'bl.mailspike.net' },
	{ name: 'Barracuda', zone: 'b.barracudacentral.org' },
	{ name: 'PSBL', zone: 'psbl.surriel.com' },
	// SORBS (dnsbl.sorbs.net) removed: SORBS shut down mid-2024 and the whole
	// sorbs.net domain NXDOMAINs cross-resolver, so "not listed" there is
	// unfalsifiable, not a measurement (#814). See module header — do not
	// re-add without a liveness sentinel.
];

const CATEGORY = 'rbl' as CheckCategory;
const MAX_MX_IPS = 4;

/** Mailspike positive reputation codes: 127.0.0.10 through 127.0.0.14. */
function isMailspikePositive(ip: string): boolean {
	const last = parseInt(ip.split('.').pop() ?? '0', 10);
	return last >= 10 && last <= 14;
}

/**
 * A DNSBL answers with an A record when it refuses the querier, not only when an IP is listed:
 * Spamhaus-style 127.255.255.x (typo / public resolver / excess volume) and 127.0.0.1 (URIBL/SURBL
 * style "querier blocked", Barracuda's unregistered-resolver denial). None of these is a verdict on
 * the IP, so none may be reported as a listing. Real listings start at 127.0.0.2.
 */
function isRefusalCode(ip: string): boolean {
	return ip === '127.0.0.1' || /^127\.255\.255\.\d{1,3}$/.test(ip);
}

/**
 * Check MX server IPs against 6 DNS-based Real-time Blocklists.
 * Falls back to domain A records only if the MX lookup answered with no mail server.
 *
 * Spamhaus ZEN and SORBS are excluded from the provider set — see the module header.
 */
export async function checkRbl(domain: string, dnsOptions?: QueryDnsOptions): Promise<CheckResult> {
	const findings: ReturnType<typeof createFinding>[] = [];

	// Step 1: Resolve MX → hosts → IPs. Fall back to domain A records only when the MX lookup
	// answered and named no mail server. A failed lookup is never read as "no records".
	let mxHosts: string[];
	try {
		const mx = await queryMxRecordsWithRcode(domain, dnsOptions);
		if (mx.inconclusive) throw new Error('resolver could not answer');
		mxHosts = mx.records.map((r) => r.exchange).filter(Boolean);
	} catch {
		return buildDnsErrorResult(CATEGORY, 'RBL', new Error(`DNS query failed: MX lookup for ${domain}, so no mail server was checked`));
	}

	const resolveA = async (host: string): Promise<string[] | null> => {
		try {
			const answer = await queryDnsRecordsWithRcode(host, 'A', dnsOptions);
			return answer.inconclusive ? null : answer.records;
		} catch {
			return null;
		}
	};

	const hostIps = await Promise.all(mxHosts.slice(0, MAX_MX_IPS).map(async (host) => ({ host, ips: await resolveA(host) })));
	let ips = hostIps.flatMap((h) => h.ips ?? []);
	const addressLookupFailed = hostIps.some((h) => h.ips === null);
	let usedFallback = false;

	if (mxHosts.length === 0) {
		const apexIps = await resolveA(domain);
		if (apexIps === null) {
			return buildDnsErrorResult(CATEGORY, 'RBL', new Error(`DNS query failed: A lookup for ${domain}`));
		}
		ips = apexIps;
		usedFallback = ips.length > 0;
	}

	if (usedFallback) {
		findings.push(
			createFinding(
				CATEGORY,
				'No MX records — using A record fallback',
				'info',
				`${domain} has no MX records. Using A record IP(s) for RBL checks.`,
				{
					domain,
					fallback: true,
				},
			),
		);
	}

	// Deduplicate, validate, and limit. Malformed resolver data should not be
	// used to construct DNSBL query names or reported as clean.
	const allIps = [...new Set(ips)];
	const invalidIps = allIps.filter((ip) => !isValidIPv4(ip));
	// Private addresses are reported, never looked up, so they take none of the limit.
	const validIps = allIps.filter(isValidIPv4);
	const publicIps = validIps.filter((ip) => !isPrivateIP(ip));
	ips = [...validIps.filter(isPrivateIP).slice(0, MAX_MX_IPS), ...publicIps.slice(0, MAX_MX_IPS)];

	// Name every mail server that was not (fully) checked, and why.
	const unchecked = hostIps.flatMap(({ host, ips: resolved }) => {
		if (resolved === null) return [{ host, reason: 'address lookup failed' }];
		const valid = resolved.filter(isValidIPv4);
		if (valid.length === 0) return [{ host, reason: 'no usable IPv4 address' }];
		if (valid.every(isPrivateIP)) return [{ host, reason: 'private address only' }];
		if (!valid.some((ip) => !isPrivateIP(ip) && ips.includes(ip))) return [{ host, reason: `beyond the ${MAX_MX_IPS}-address limit` }];
		return [];
	});
	unchecked.push(...mxHosts.slice(MAX_MX_IPS).map((host) => ({ host, reason: `beyond the ${MAX_MX_IPS}-server limit` })));
	const partlyChecked = (usedFallback ? [{ host: domain, ips: publicIps }] : hostIps).flatMap(({ host, ips: resolved }) => {
		const addresses = [...new Set((resolved ?? []).filter((ip) => isValidIPv4(ip) && !isPrivateIP(ip)))];
		const checked = addresses.filter((ip) => ips.includes(ip)).length;
		return checked > 0 && checked < addresses.length ? [{ host, checked, addresses: addresses.length }] : [];
	});
	if (partlyChecked.length > 0) {
		findings.push(
			createFinding(
				CATEGORY,
				usedFallback ? 'Addresses partly checked' : 'Mail servers partly checked',
				'info',
				`Only some addresses were checked, because one run checks at most ${MAX_MX_IPS}: ${partlyChecked
					.map((p) => `${p.host} (${p.checked} of ${p.addresses})`)
					.join(', ')}.`,
				{ domain, partlyChecked },
			),
		);
	}
	if (unchecked.length > 0) {
		findings.push(
			createFinding(
				CATEGORY,
				'Mail servers not checked',
				'info',
				`Not checked against any blocklist: ${unchecked.map((u) => `${u.host} (${u.reason})`).join(', ')}.`,
				{ domain, unchecked },
			),
		);
	}

	/** Nothing was checked, so there is no verdict to pass or fail. */
	const notAssessed = (): CheckResult => {
		findings.push(
			createFinding(
				CATEGORY,
				'RBL not assessed — no address was checked',
				'info',
				`No mail server address for ${domain} was checked against a blocklist. This is not evidence that the domain is clean or listed.`,
				{ domain, inconclusive: true, zonesChecked: 0, ...(addressLookupFailed ? { errorKind: 'dns_error' } : {}) },
			),
		);
		return withVerdict({
			...buildCheckResult(CATEGORY, findings),
			score: 0,
			passed: false,
			checkStatus: 'error',
			partial: true,
		} as CheckResult);
	};

	if (ips.length === 0) {
		if (allIps.length === 0) {
			findings.push(
				createFinding(CATEGORY, 'No IP addresses found', 'info', `Could not resolve any IP addresses for ${domain} (no MX or A records).`, {
					domain,
				}),
			);
		} else {
			findings.push(
				createFinding(
					CATEGORY,
					'No valid public IPv4 addresses found',
					'info',
					`Resolved records for ${domain} did not contain any valid IPv4 addresses that can be checked against RBLs.`,
					{ domain, invalidIps },
				),
			);
		}
		return notAssessed();
	}

	if (invalidIps.length > 0) {
		findings.push(
			createFinding(
				CATEGORY,
				'Malformed IP addresses ignored',
				'info',
				`Ignored malformed IP address value(s): ${invalidIps.join(', ')}.`,
				{
					domain,
					invalidIps,
				},
			),
		);
	}

	// Step 2: Check each IP against all RBL zones
	let totalListings = 0;
	let checkedPublicIps = 0;
	// A zone that errored reports `listed: false`, so without this counter an outage on every
	// zone produced the "IP reputation clean" finding below — a passing grade derived from
	// zero measurements.
	let zoneQueries = 0;
	let zoneQueryErrors = 0;
	/** Zones that answered with a refusal code: a response, but not a verdict. */
	let zoneRefusals = 0;

	for (const ip of ips) {
		if (isPrivateIP(ip)) {
			findings.push(
				createFinding(
					CATEGORY,
					`Private IP detected: ${ip}`,
					'info',
					`MX resolves to private IP ${ip} — RBL checks skipped for this address.`,
					{
						ip,
						private: true,
					},
				),
			);
			continue;
		}

		checkedPublicIps++;
		const reversed = reverseIPv4(ip);
		let ipListingCount = 0;
		const ipListingIndices: number[] = [];

		const rblResults = await Promise.allSettled(
			RBL_ZONES.map(async (rbl) => {
				const queryName = `${reversed}.${rbl.zone}`;
				try {
					const { records: answers, inconclusive } = await queryDnsRecordsWithRcode(queryName, 'A', dnsOptions);
					if (inconclusive) return { rbl, listed: false, error: true };
					if (answers.length === 0) return { rbl, listed: false };

					const returnIp = answers[0];

					// Refusal of the querier: not a listing and not a verdict. An answer that came from the
					// secondary resolver confirmation arrives here too, so it is classified the same way.
					if (isRefusalCode(returnIp)) return { rbl, listed: false, refused: true, returnIp };

					// Mailspike positive reputation
					if (rbl.zone === 'bl.mailspike.net' && isMailspikePositive(returnIp)) {
						return { rbl, listed: false, positiveRep: true };
					}

					return { rbl, listed: true, returnIp };
				} catch {
					return { rbl, listed: false, error: true };
				}
			}),
		);

		for (const settled of rblResults) {
			zoneQueries++;
			if (settled.status === 'rejected') {
				zoneQueryErrors++;
				continue;
			}
			const result = settled.value;

			if (result.positiveRep) {
				findings.push(
					createFinding(CATEGORY, `Positive Mailspike reputation for ${ip}`, 'info', `${ip} has positive reputation on Mailspike.`, {
						ip,
						zone: result.rbl.zone,
						positiveReputation: true,
					}),
				);
				continue;
			}

			if (result.error) {
				zoneQueryErrors++;
				continue;
			}
			if (result.refused) {
				zoneRefusals++;
				findings.push(
					createFinding(
						CATEGORY,
						`${result.rbl.name} query refused`,
						// info: a refusal is not a verdict on the IP, so it costs no points
						'info',
						`${result.rbl.name} returned ${result.returnIp} for ${ip}, refusing the query (rate limit, public-resolver or unregistered-resolver denial). This is not a listing. Results from this zone are unavailable.`,
						{ ip, zone: result.rbl.zone, returnCode: result.returnIp, quotaError: true },
					),
				);
				continue;
			}
			if (!result.listed) continue;

			ipListingCount++;
			totalListings++;

			ipListingIndices.push(findings.length);
			findings.push(
				createFinding(CATEGORY, `Listed on ${result.rbl.name}`, 'low', `${ip} is listed on ${result.rbl.name}.`, {
					ip,
					zone: result.rbl.zone,
					returnCode: result.returnIp,
				}),
			);
		}

		// Elevate severity if 2+ RBLs list the same IP
		if (ipListingCount >= 2) {
			const firstLowIdx = ipListingIndices.find((idx) => findings[idx]?.severity === 'low');
			if (firstLowIdx !== undefined) {
				const f = findings[firstLowIdx];
				findings[firstLowIdx] = createFinding(
					CATEGORY,
					f.title,
					'medium',
					f.detail + ` (elevated: listed on ${ipListingCount} RBLs)`,
					f.metadata,
				);
			}
		}
	}

	if (checkedPublicIps === 0) {
		findings.push(
			createFinding(
				CATEGORY,
				'No public IPv4 addresses checked',
				'info',
				`No public IPv4 addresses were available for ${domain}; RBL checks were skipped.`,
				{
					domain,
					ips,
				},
			),
		);
		return notAssessed();
	} else if (zoneQueries > 0 && zoneQueryErrors === zoneQueries) {
		// Every zone lookup for every checked IP failed: nothing was measured, so nothing passed.
		return buildDnsErrorResult(
			CATEGORY,
			'RBL',
			new Error(`DNS query failed: all ${zoneQueries} blocklist lookups for ${domain} errored`),
		) as CheckResult;
	} else if (zoneQueries > 0 && zoneQueryErrors + zoneRefusals === zoneQueries && totalListings === 0) {
		// Every zone either errored or refused: nothing was measured, so abstain: the
		// per-zone findings stay to say why, and `partial` keeps the non-answer out of the cache.
		findings.push(
			createFinding(
				CATEGORY,
				'RBL not assessed — no blocklist returned a usable verdict',
				'info',
				`All ${zoneQueries} blocklist lookups for ${domain} either failed or were refused (${zoneRefusals} refused, ${zoneQueryErrors} errored), so no zone gave a verdict. This is not evidence that the IPs are clean or listed.`,
				{ inconclusive: true, errorKind: 'dns_error', zonesChecked: 0, unansweredZones: zoneQueryErrors, quotaLimited: zoneRefusals },
			),
		);
		return withVerdict({
			...buildCheckResult(CATEGORY, findings),
			score: 0,
			passed: false,
			checkStatus: 'error',
			partial: true,
		} as CheckResult);
	} else if (totalListings === 0 && !findings.some((f) => f.title.includes('Listed'))) {
		const unanswered = zoneQueryErrors + zoneRefusals;
		if (unanswered > 0) {
			findings.push(
				createFinding(
					CATEGORY,
					'No RBL listings on the zones that answered',
					// low only when a lookup errored. A zone that refused gave no verdict and costs no points.
					zoneQueryErrors > 0 ? 'low' : 'info',
					`${unanswered} of ${zoneQueries} blocklist lookups for ${domain} failed or were refused, so clean reputation could not be established on every zone. No listings were returned by the ${zoneQueries - unanswered} zones that did answer.`,
					{ ips, unansweredZones: unanswered, answeredZones: zoneQueries - unanswered },
				),
			);
		} else {
			findings.push(
				createFinding(
					CATEGORY,
					unchecked.length + partlyChecked.length > 0 || validIps.some(isPrivateIP)
						? 'No RBL listings on the addresses checked'
						: 'IP reputation clean — not listed on any RBL',
					'info',
					`All checked IPs for ${domain} are clean on ${RBL_ZONES.length} RBLs.`,
					{
						ips,
						zones: RBL_ZONES.map((z) => z.zone),
					},
				),
			);
		}
	}

	const result = buildCheckResult(CATEGORY, findings) as CheckResult;
	// An incomplete run is not cached.
	return addressLookupFailed ? { ...result, partial: true } : result;
}
