// SPDX-License-Identifier: BUSL-1.1

/**
 * SPF (Sender Policy Framework) check.
 * Queries TXT records for SPF and validates the policy.
 * Implements recursive include expansion per RFC 7208 §4.6.4.
 *
 * Copyright (c) 2023-2026 BLACKVEIL Security
 * Licensed under BUSL-1.1
 */

import type { CheckResult, DNSQueryFunction, Finding } from '../types';
import { buildCheckResult, createFinding } from '../check-utils';
import { buildRcodeAbstentionResult, isInconclusiveRcode, queryWithRcode } from '../dns-rcode';
import { dmarcTreeWalk, isDmarcRecord } from './check-dmarc';
import { parseDmarcTags } from './dmarc-utils';
import {
	DNS_UDP_LIMIT_BYTES,
	DNS_UDP_WARN_BYTES,
	RISKY_MECHANISMS,
	checkBroadIpRanges,
	countRecursiveLookups,
	estimateTxtRrsetBytes,
	extractSpfSignalDomains,
	findOpenSpf,
	findSpfDefects,
	isNoSendPolicy,
	observeSpfRecord,
	openHostTerms,
	type OpenSpf,
	type RecursiveState,
	unreadableSpfTargets,
} from './spf-analysis';
import { type AddressFamily, addressRange, hostTermKey, readHostTerms } from './spf-address-coverage';
import { analyzeTrustSurface } from './spf-trust-surface';

/**
 * Flag a TXT RRset large enough to truncate over UDP (forcing TCP fallback).
 * DoH always returns the full response, so this wire-size estimate is the only
 * signal available to a passive scanner (RFC 7208 §3.4).
 */
function checkUdpTruncation(domain: string, txtRecords: string[]): Finding | undefined {
	const rrsetBytes = estimateTxtRrsetBytes(txtRecords);
	if (rrsetBytes > DNS_UDP_LIMIT_BYTES) {
		return createFinding(
			'spf',
			'TXT RRset exceeds UDP limit',
			'medium',
			`The combined TXT RRset for ${domain} is ~${rrsetBytes} bytes, which exceeds the 512-byte UDP limit and requires TCP fallback. Legacy resolvers and restrictive middleboxes that do not retry over TCP may only see the first ~512 bytes, silently breaking SPF for some receiving MTAs. RFC 7208 §3.4 advises keeping the SPF record and surrounding TXT RRset small enough to fit a single UDP packet.`,
			{ findingCode: 'SPF_RRSET_LARGE', rrsetBytes },
		);
	}
	if (rrsetBytes > DNS_UDP_WARN_BYTES) {
		return createFinding(
			'spf',
			'TXT RRset approaching UDP limit',
			'low',
			`The combined TXT RRset for ${domain} is ~${rrsetBytes} bytes, approaching the 512-byte UDP limit. Once it exceeds 512 bytes, responses require TCP fallback and legacy resolvers that do not retry over TCP may silently break SPF. RFC 7208 §3.4 advises keeping the SPF record and surrounding TXT RRset small enough to fit a single UDP packet.`,
			{ findingCode: 'SPF_RRSET_LARGE', rrsetBytes },
		);
	}
	return undefined;
}

interface TrustSurfaceDmarcContext {
	corroboratedByWeakDmarc: boolean;
	dmarcPolicy?: string;
	dmarcAlignmentMode?: string;
}

/** The DMARC lookup concluded and no record governs the name: a measured absence. */
const MISSING_DMARC_CONTEXT: TrustSurfaceDmarcContext = {
	corroboratedByWeakDmarc: true,
	dmarcPolicy: 'missing',
	dmarcAlignmentMode: 'missing',
};

/**
 * The DMARC lookup never concluded (transport failure, or SERVFAIL/REFUSED at any step of the
 * walk), so DMARC was UNMEASURED: nothing corroborates, and nothing may be claimed missing —
 * the same claim discipline `checkDMARC` applies when it abstains. `unknown` is the value the
 * thrown-lookup path has always carried; one value, one meaning.
 */
const UNMEASURED_DMARC_CONTEXT: TrustSurfaceDmarcContext = {
	corroboratedByWeakDmarc: false,
	dmarcPolicy: 'unknown',
	dmarcAlignmentMode: 'unknown',
};

/**
 * RFC 9989 §4.10: a record inherited from the organisational domain applies its `sp=`
 * (falling back to `p=`) to the subdomain — exactly what `checkDMARC` reads as the policy.
 */
function effectiveDmarcPolicy(tags: Map<string, string>, inheritedFromParent: boolean): string {
	const policy = inheritedFromParent ? tags.get('sp') || tags.get('p') : tags.get('p');
	return policy ?? 'none';
}

/** Both identifier alignments strict (`aspf=s` and `adkim=s`); an omitted tag defaults to relaxed. */
function hasStrictAlignment(tags: Map<string, string>): boolean {
	return tags.get('aspf') === 's' && tags.get('adkim') === 's';
}

/** Anything short of `p=reject` applied to 100% of mail. */
function isEnforcementWeak(policy: string, pct: string): boolean {
	return policy !== 'reject' || pct !== '100';
}

/** The `dmarcPolicy` label: the policy token, with a partial `pct=` appended. */
function dmarcPolicyLabel(policy: string, pct: string): string {
	return pct === '100' ? policy : `${policy}; pct=${pct}`;
}

function contextFromDmarcRecord(record: string, inheritedFromParent: boolean): TrustSurfaceDmarcContext {
	const tags = parseDmarcTags(record);
	const policy = effectiveDmarcPolicy(tags, inheritedFromParent);
	const pct = tags.get('pct') ?? '100';
	const strictAlignment = hasStrictAlignment(tags);

	return {
		corroboratedByWeakDmarc: isEnforcementWeak(policy, pct) && !strictAlignment,
		dmarcPolicy: dmarcPolicyLabel(policy, pct),
		dmarcAlignmentMode: strictAlignment ? 'strict' : 'relaxed',
	};
}

/**
 * Resolve the DMARC policy that GOVERNS `domain` — through `checkDMARC`'s own RFC 9989
 * §4.10 tree walk, never a second one — so a subdomain inheriting its organisational
 * domain's policy is not reported as having no DMARC (SQ-556).
 */
async function getTrustSurfaceDmarcContext(domain: string, queryDNS: DNSQueryFunction, timeout: number): Promise<TrustSurfaceDmarcContext> {
	let walk: Awaited<ReturnType<typeof dmarcTreeWalk>>;
	try {
		walk = await dmarcTreeWalk(domain, queryDNS, timeout);
	} catch {
		return UNMEASURED_DMARC_CONTEXT;
	}
	if (walk.inconclusive) return UNMEASURED_DMARC_CONTEXT;

	// As in checkDMARC, multiple records at the selected name leave no valid policy.
	// Neither a missing record nor a failed lookup describes this measured conflict.
	const records = walk.txtRecords.filter(isDmarcRecord);
	if (records.length === 0) return MISSING_DMARC_CONTEXT;
	if (records.length > 1) return { corroboratedByWeakDmarc: true, dmarcPolicy: 'multiple', dmarcAlignmentMode: 'unknown' };
	return contextFromDmarcRecord(records[0], walk.foundAt !== domain.toLowerCase());
}

const FAMILY_NAMES: Record<AddressFamily, string> = { '4': 'IPv4', '6': 'IPv6' };

/** The finding for a domain that every server can send as, when its own record does not end in `+all`. */
function openSpfFinding(domain: string, { path, by }: OpenSpf, metadata: Record<string, unknown>): Finding {
	const via = path.slice(1);
	const last = via[via.length - 1];
	if (by === 'all') {
		return createFinding(
			'spf',
			'Permissive SPF: +all',
			'critical',
			`The SPF record of ${domain} leads to ${via.join(', then ')}, whose record uses "+all". That allows any server to send email as ${domain}. Remove the include or redirect, or have the owner of ${last} end that record with "-all" or "~all".`,
			metadata,
		);
	}
	const family = FAMILY_NAMES[by];
	if (last === undefined) {
		return createFinding(
			'spf',
			`Permissive SPF: every ${family} address`,
			'critical',
			`The SPF record of ${domain}, with any record it includes or redirects to, allows every ${family} address. That allows any server to send email as ${domain}, whatever "all" term ends the record. Replace the address range with the addresses of your own mail servers.`,
			metadata,
		);
	}
	return createFinding(
		'spf',
		`Permissive SPF: every ${family} address`,
		'critical',
		`The SPF record of ${domain} leads to ${via.join(', then ')}, whose record allows every ${family} address. That allows any server to send email as ${domain}. Remove the include or redirect, or have the owner of ${last} replace the address range with the addresses of their mail servers.`,
		metadata,
	);
}

/** The record without the ranges that the open finding already reports, so that one fault costs marks once. */
function withoutOpenRanges(spf: string, { path, by }: OpenSpf): string {
	if (path.length > 1) return spf;
	return spf
		.split(/\s+/)
		.filter((term) => /^[?~-]/.test(term) || addressRange(term)?.family !== by)
		.join(' ');
}

/**
 * Check SPF records for a domain.
 * Looks for v=spf1 TXT records and validates their configuration.
 * Recursively expands include chains to compute true DNS lookup count.
 */
export async function checkSPF(domain: string, queryDNS: DNSQueryFunction, options?: { timeout?: number }): Promise<CheckResult> {
	const timeout = options?.timeout ?? 5000;
	const findings: Finding[] = [];
	const apexTxt = await queryWithRcode(queryDNS, domain, 'TXT', timeout);

	// The apex TXT lookup never concluded, so the `critical` "No SPF record found" verdict
	// below would zero a Core category for a domain whose TXT RRset was never read.
	if (isInconclusiveRcode(apexTxt.rcode)) {
		return buildRcodeAbstentionResult('spf', 'SPF', domain, 'TXT', apexTxt.rcode);
	}

	const txtRecords = apexTxt.records;

	// A TXT record is an SPF record only if it BEGINS with the version token "v=spf1"
	// followed by a space or end-of-record (RFC 7208 §4.5 / ABNF: version *( SP terms )).
	// Records that merely contain "v=spf1" mid-string (e.g. a "Value: v=spf1 ..." paste
	// artefact) or run it together with mechanisms ("v=spf1include:...") are NOT valid SPF
	// records — receivers ignore them, so the domain is effectively unprotected.
	// Each element of txtRecords is one complete RR (multi-string chunks are pre-joined by
	// the DNS layer per RFC 7208 §3.3), so anchoring per-record is safe.
	const spfRecords = txtRecords.filter((record) => /^v=spf1(\s|$)/i.test(record.trim()));

	if (spfRecords.length === 0) {
		findings.push(
			createFinding(
				'spf',
				'No SPF record found',
				'critical',
				`No SPF (v=spf1) TXT record found for ${domain}. Without SPF, any server can send email claiming to be from your domain.`,
				// SQ-74: zero TXT records begin with v=spf1, so no receiver can evaluate SPF at
				// all — a genuinely absent control, declared structurally so a reword cannot
				// silently un-zero `spf`, matching the DMARC/DNSSEC precedent from SQ-68.
				{ missingControl: true },
			),
		);
		return buildCheckResult('spf', findings);
	}

	// Pre-fetch DMARC context once — reused by both ~all severity and trust surface analysis
	const trustSurfaceContext = await getTrustSurfaceDmarcContext(domain, queryDNS, timeout);
	const dmarcPolicyToken = trustSurfaceContext.dmarcPolicy?.split(';')[0].trim();
	const dmarcEnforcing = dmarcPolicyToken === 'reject' || dmarcPolicyToken === 'quarantine';

	// RFC 7208 §4.5: a domain MUST publish exactly one SPF record. More than one is a permerror.
	if (spfRecords.length > 1) {
		findings.push(
			createFinding(
				'spf',
				'Multiple SPF records',
				'high',
				`Found ${spfRecords.length} SPF records in TXT data. RFC 7208 requires exactly one SPF record per domain. Multiple records cause unpredictable behavior.`,
			),
		);
	}

	// UDP truncation risk: estimate the full TXT RRset wire size (RFC 7208 §3.4).
	const truncationFinding = checkUdpTruncation(domain, txtRecords);
	if (truncationFinding) {
		findings.push(truncationFinding);
	}

	const spf = spfRecords[0];
	const spfSignals = extractSpfSignalDomains(spf);
	const spfMetadata: Record<string, unknown> = {
		signalType: 'spf',
		includeDomains: spfSignals.includeDomains,
		...(spfSignals.redirectDomain ? { redirectDomain: spfSignals.redirectDomain } : {}),
	};

	// Detect no-send policy (e.g., v=spf1 -all with no authorizing mechanisms)
	if (isNoSendPolicy(spf)) {
		spfMetadata.noSendPolicy = true;
	}

	// Check for redirect= — determines whether missing 'all' is an issue
	const hasRedirect = /\bredirect=/i.test(spf);

	// THE `all` MECHANISM — ONE extraction, both consumers (bv-mcp #988).
	//
	// The record is split into SPF terms (RFC 7208 §4.6.1, whitespace-separated) and
	// the first whole term that IS an `all` mechanism wins — `all` always matches
	// (§5.1), so evaluation never reaches a later one. A bare `all` carries the
	// implicit `+` qualifier (§4.6.2) and normalises to `+all`: it is the MOST
	// permissive disposition, not an unspecified one. `undefined` means the record
	// genuinely has no `all` term (a `redirect=` record, say); a domain with no SPF
	// record at all returns earlier and reports nothing.
	//
	// ⚠️ Never reintroduce an unanchored `spf.match(/[+?~-]all/i)` here. That scan is
	// won by any HOSTNAME containing the text — `send-all.`, `mail-all.`, `smtp-all.`
	// are ordinary names — so `v=spf1 include:send-all.example.net ~all` read as
	// `-all` and suppressed the soft-fail finding entirely, while a `+all`-containing
	// hostname raised a critical "Permissive SPF" against a domain publishing `-all`.
	// #987 fixed the metadata signal this way and deliberately left the finding path
	// on the old scan because its severities are score-bearing; #988 is the other
	// half, and both paths now read this one expression so they cannot diverge again.
	const allTerm = spf
		.split(/\s+/)
		.find((term) => /^[+?~-]?all$/i.test(term))
		?.toLowerCase();
	/** The qualifier as an evaluator sees it, with §4.6.2's implicit `+` made explicit. */
	const allQualifier = allTerm === undefined ? undefined : allTerm === 'all' ? '+all' : allTerm;

	// POLICY STRENGTH, for compliance consumers (NZ SGE requires `-all`; several
	// frameworks distinguish hard fail from soft fail). Recorded on the CheckResult
	// rather than a finding because the COMPLIANT state, `-all`, emits no finding —
	// so a finding-attached signal could never affirm it.
	const spfAll = allQualifier ?? 'no-all-mechanism';

	// Recursive DNS lookup budget (RFC 7208 §4.6.4)
	const state: RecursiveState = {
		totalQueries: 0,
		visited: new Set([domain]),
		cache: new Map(),
		findings: [],
		circularDetected: false,
		// The domain's own record: where the evaluation starts, and where a loop leads back to.
		targets: new Map([[domain.toLowerCase(), observeSpfRecord(txtRecords)]]),
	};
	const recursiveLookupCount = await countRecursiveLookups(spf, 0, state, queryDNS, timeout);

	// An include or redirect that lets every server send leaves the domain as open as its own
	// `+all`, which is reported below. So do addresses that cover every server.
	const openTerms = openHostTerms(state.targets!);
	const hosts = await readHostTerms(openTerms, queryDNS, timeout);
	const open = findOpenSpf(domain, state.targets!, hosts);

	// Read through `spfAllowsAnySender()`. Only a record that passes everyone carries it: never `?all`,
	// nor a `+all` that receivers do not reach, such as one beside a second SPF record.
	const openMetadata = open ? { ...spfMetadata, allowsAnySender: true } : spfMetadata;
	const openFinding = open && allQualifier !== '+all' ? openSpfFinding(domain, open, openMetadata) : undefined;

	if (openFinding) {
		findings.push(openFinding);
	}

	if (allQualifier !== undefined) {
		const qualifier = allQualifier;
		if (RISKY_MECHANISMS.includes(qualifier.toLowerCase()) && !openFinding) {
			findings.push(
				createFinding(
					'spf',
					`Permissive SPF: ${qualifier}`,
					'critical',
					`SPF record uses "${qualifier}" which allows any server to send email as ${domain}. Use "-all" (hard fail) or "~all" (soft fail) instead.`,
					openMetadata,
				),
			);
		} else if (qualifier.toLowerCase() === '~all') {
			if (dmarcEnforcing) {
				findings.push(
					createFinding(
						'spf',
						'SPF soft fail (~all) with DMARC enforcement',
						'low',
						`SPF uses "~all" while DMARC is enforcing. After validating legitimate senders and forwarding paths, use "-all" for the recommended hard-fail posture. DMARC quarantine and reject policies guide receiver handling; they do not guarantee rejection of every unauthorized message.`,
						spfMetadata,
					),
				);
			} else if (dmarcPolicyToken === 'none') {
				findings.push(
					createFinding(
						'spf',
						'SPF soft fail (~all) during DMARC monitoring',
						'info',
						`SPF uses "~all" while DMARC is in monitoring mode (p=none). Keep soft fail while discovering legitimate senders and reviewing aggregate reports; plan "-all" as part of the move to enforcement after validating forwarding paths.`,
						spfMetadata,
					),
				);
			} else {
				findings.push(
					createFinding(
						'spf',
						'SPF soft fail (~all)',
						'low',
						`SPF uses "~all" and no enforcing or monitoring DMARC policy was established. Deploy DMARC monitoring to inventory legitimate senders, then move to enforcement and "-all" after validating delivery paths.`,
						spfMetadata,
					),
				);
			}
		}
		// -all is the recommended setting, no finding needed
	} else if (!hasRedirect) {
		// RFC 7208 §6.1: redirect= replaces the entire record, making 'all' irrelevant
		findings.push(
			createFinding(
				'spf',
				"No 'all' mechanism",
				'medium',
				`SPF record does not end with an "all" mechanism. Without it, the default behavior is neutral, which provides weak protection.`,
				spfMetadata,
			),
		);
	}

	// Check for overly broad IP ranges
	findings.push(...checkBroadIpRanges(openFinding ? withoutOpenRanges(spf, open!) : spf, spfMetadata));

	// Add any circular-include findings from recursive expansion
	findings.push(...state.findings);

	if (recursiveLookupCount > 10) {
		findings.push(
			createFinding(
				'spf',
				'Too many DNS lookups',
				'high',
				`SPF record requires ${recursiveLookupCount} DNS lookups (limit: 10). Receivers may return PermError and reject legitimate mail.`,
				{ ...spfMetadata, lookupCount: recursiveLookupCount },
			),
		);
	} else if (recursiveLookupCount >= 9) {
		findings.push(
			createFinding(
				'spf',
				'SPF lookup budget near limit',
				'high',
				`SPF record requires ${recursiveLookupCount}/10 DNS lookups. Any future sender additions may push this domain into permanent SPF failures.`,
				{ ...spfMetadata, lookupCount: recursiveLookupCount },
			),
		);
	}

	// Check for deprecated ptr mechanism
	if (spf.split(/\s+/).some((term) => /^[+\-~?]?ptr(?::.*)?$/i.test(term))) {
		findings.push(
			createFinding(
				'spf',
				'Deprecated ptr mechanism',
				'medium',
				`SPF record uses the "ptr" mechanism which is deprecated in RFC 7208 due to performance and reliability issues.`,
				spfMetadata,
			),
		);
	}

	// Trust surface analysis — flag multi-tenant SaaS platform includes
	const trustSurfaceFindings = analyzeTrustSurface(spf, { ...trustSurfaceContext, domain });
	findings.push(...trustSurfaceFindings);

	// Informational trust-surface findings should not suppress the clean SPF status.
	const issueFindings = findings.filter((f) => !(f.metadata?.trustSurface && f.severity === 'info'));
	const defects = findSpfDefects(spf, state.targets!, spfMetadata, openFinding !== undefined);
	const unreadHosts = openTerms.filter((term) => hosts.get(hostTermKey(term)) === 'unread').map(({ host }) => host);
	const unread = [...new Set([...unreadableSpfTargets(state.targets!), ...unreadHosts])];
	if (issueFindings.length === 0 && defects.length > 0) {
		// These take the place of the clean status; applicability reads that from the marker.
		findings.push(...defects.map((f) => ({ ...f, metadata: { ...f.metadata, spfRecordOtherwiseClean: true } })));
	} else if (defects.length > 0) {
		findings.push(...defects);
	} else if (issueFindings.length === 0) {
		const shown = `${spf.substring(0, 100)}${spf.length > 100 ? '...' : ''}`;
		findings.push(
			unread.length === 0
				? createFinding('spf', 'SPF record configured', 'info', `SPF record found and properly configured: ${shown}`, spfMetadata)
				: createFinding(
						'spf',
						'SPF record configured',
						'info',
						`SPF record found: ${shown}. What it authorizes was only partly checked, because the DNS lookup did not complete for ${unread.join(', ')}.`,
						{ ...spfMetadata, unreadableTargets: unread },
					),
		);
	}

	// controlPresent/recordPresent stay deliberately unset for spf — adding them here
	// would change what `isUnrebuttedAbsence` and the control-satisfaction predicates
	// conclude, which is a behaviour change, not a new signal. Only metadata is added.
	if (unread.length === 0) return buildCheckResult('spf', findings, undefined, undefined, { spfAll });

	// The domain's own record was read, so what it shows still counts and the score stands. What an
	// unread name authorizes is unknown: `partial` says so and keeps a passing fault out of the cache.
	return { ...buildCheckResult('spf', findings, undefined, undefined, { spfAll, unreadableTargets: unread }), partial: true };
}
