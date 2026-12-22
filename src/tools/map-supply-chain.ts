// SPDX-License-Identifier: BUSL-1.1

/**
 * Supply Chain Mapper tool.
 * Maps third-party service dependencies from DNS data by querying SPF (TXT),
 * NS, CAA, and SRV records in parallel, extracting provider relationships,
 * classifying trust levels, correlating across sources, and flagging risk signals.
 */

import type { OutputFormat } from '../handlers/tool-args';
import type { QueryDnsOptions } from '../lib/dns-types';
import { queryDnsRecordsWithRcode, querySrvRecords, queryMxRecords } from '../lib/dns';
import {
	isNullMxRecord,
	isLoopbackMxRecord,
	parseCaaRecord,
	parseCaaParameters,
	MAX_CAA_ISSUERS,
	MAX_CAA_TOKEN_LENGTH,
	TRUNCATION_MARKER,
} from '@blackveil/dns-checks';
import { sanitizeDnsData, sanitizeOutputText } from '../lib/output-sanitize';
import { getIcannRegistrableDomain } from '../lib/public-suffix';
import { logEvent } from '../lib/log';
import { detectProviders, matchProviderForNsHost, matchProviderForSpfInclude, matchProviderForMxHost, matchBounceRouteForMxHost } from './provider-guides';
import { withAsnDnsBudget, type AsnDns } from '../lib/asn-dns-budget';
import { detectSupplyChainAsn } from '../lib/cdn-asn-detection';
import { VERIFICATION_PATTERNS, SERVICE_SPF_DOMAINS } from './txt-hygiene-analysis';
import { SRV_PREFIXES } from './srv-analysis';
import type { SrvProbeResult } from './srv-analysis';

/** Trust classification for a dependency. */
export type TrustLevel = 'critical' | 'high' | 'medium' | 'low';

/** A single third-party dependency detected from DNS. */
export interface Dependency {
	provider: string;
	roles: string[];
	trustLevel: TrustLevel;
	sources: string[];
}

/** A risk signal detected in the supply chain. */
export interface Signal {
	type:
		| 'concentration'
		| 'excessive_includes'
		| 'single_ns_provider'
		| 'stale_integration'
		| 'shadow_service'
		| 'insecure_service'
		| 'security_tooling_exposed'
		| 'shared_hosting'
		| 'null_mx'
		| 'loopback_mx'
		| 'caa_no_issuance';
	/**
	 * `info` is a note, not a risk: it records a DNS directive that deliberately
	 * REMOVES a dependency (RFC 7505 null MX, RFC 8659 `issue ";"`) so the absence
	 * of a provider row is legible rather than silent.
	 */
	severity: 'info' | 'low' | 'medium' | 'high';
	detail: string;
}

/** Full supply chain map result. */
export interface SupplyChainMap {
	domain: string;
	dependencies: Dependency[];
	signals: Signal[];
	summary: {
		totalProviders: number;
		critical: number;
		high: number;
		medium: number;
		low: number;
	};
	/**
	 * Lookups that never concluded (transport failure, or SERVFAIL/REFUSED), SQ-291. Present only
	 * when at least one source was not measured: an empty `dependencies` list then means "not
	 * observed", never "no third-party dependencies".
	 */
	unmeasured?: Array<{ source: 'txt' | 'ns' | 'caa' | 'mx' | 'a' | 'srv' | 'asn'; reason: 'rejected' | 'inconclusive' }>;
}

/** Extract include: and redirect= domains from an SPF record string. */
function extractSpfIncludesFromRecord(spfRecord: string): string[] {
	const domains: string[] = [];
	const includeRegex = /\binclude:([^\s]+)/gi;
	const redirectRegex = /\bredirect=([^\s]+)/gi;

	for (const match of spfRecord.matchAll(includeRegex)) {
		const domain = match[1].toLowerCase();
		if (domain && !domains.includes(domain)) {
			domains.push(domain);
		}
	}
	for (const match of spfRecord.matchAll(redirectRegex)) {
		const domain = match[1].toLowerCase();
		if (domain && !domains.includes(domain)) {
			domains.push(domain);
		}
	}
	return domains;
}

/**
 * Classify one CAA record for supply-chain purposes via the shared dns-checks
 * parsers (`parseCaaRecord` + `parseCaaParameters`) rather than a local regex.
 *
 * Returns the issuer domain for an `issue` / `issuewild` grant (RFC 8657
 * parameters stripped — `letsencrypt.org; validationmethods=dns-01` is a
 * dependency on letsencrypt.org, not on that whole string), `noIssuance` for
 * the RFC 8659 §4.2 deny-all form (`issue ";"`), which names NO provider, and
 * `null` for every other tag or an empty value. Closes #932: the previous regex
 * captured `;` as an issuer and rendered a CA called `;`.
 */
function classifyCaaRecord(data: string): { issuer: string; tag: string } | { noIssuance: true; tag: string } | null {
	const record = parseCaaRecord(data);
	if (record === null) return null;
	if (record.tag !== 'issue' && record.tag !== 'issuewild') return null;
	const params = parseCaaParameters(record.value);
	if (params.noIssuance) return { noIssuance: true, tag: record.tag };
	const issuer = params.issuerDomain.replace(/\.$/, '');
	return issuer.length > 0 ? { issuer, tag: record.tag } : null;
}

/**
 * Whether a string can stand as a provider row name. Rejects empty, whitespace-only
 * and punctuation-only strings (`''`, `';'`, `'.'`) — every degenerate name that
 * has reached a row so far came from a DNS directive whose *value* is a symbol
 * (RFC 7505 `0 .`, RFC 8659 `issue ";"`), and each source-specific classifier
 * above should catch its own; this is the generic backstop so the next cousin of
 * #286 / #932 cannot surface as a provider named `""`. Requires at least one
 * letter or digit — the weakest test that still admits every legitimate name
 * (hostnames, catalog names, `<domain> (self-hosted MX)` labels).
 */
export function isRenderableProviderName(name: string): boolean {
	return /[\p{L}\p{N}]/u.test(name);
}

/** Determine the highest trust level for a dependency based on its sources. */
function determineTrustLevel(sources: string[]): TrustLevel {
	// SPF includes = critical (they can send email as you)
	if (sources.some((s) => s === 'spf')) return 'critical';
	// MX = critical (they receive all your inbound mail)
	if (sources.some((s) => s === 'mx')) return 'critical';
	// CDN = critical (they front and can see/serve all your web traffic)
	if (sources.some((s) => s === 'cdn')) return 'critical';
	// NS = high (they control your DNS)
	if (sources.some((s) => s === 'ns')) return 'high';
	// Cloud hosting = low (shared infrastructure, inferred from origin ASN — see caveat signal)
	if (sources.some((s) => s === 'hosting')) return 'low';
	// SRV = medium (advertised service)
	if (sources.some((s) => s === 'srv')) return 'medium';
	// TXT verification = low (SaaS integration)
	if (sources.some((s) => s === 'txt-verification')) return 'low';
	// CAA = low (advisory control)
	if (sources.some((s) => s === 'caa')) return 'low';
	return 'medium';
}

/** Build a role label from the source type. */
function sourceToRole(source: string): string {
	switch (source) {
		case 'spf':
			return 'email-sending';
		case 'mx':
			return 'email-receiving';
		case 'mx-bounce':
			return 'email-bounce-route';
		case 'cdn':
			return 'cdn';
		case 'hosting':
			return 'cloud-hosting';
		case 'ns':
			return 'dns-hosting';
		case 'caa':
			return 'certificate-authority';
		case 'txt-verification':
			return 'saas-integration';
		case 'srv':
			return 'advertised-service';
		default:
			return source;
	}
}

/**
 * Resolve a hostname to its registrable parent domain. Used to group NS and
 * MX hostnames by the operator's zone.
 *
 * Uses the ICANN section of the Public Suffix List, so a host under any
 * registry suffix resolves to the operator's own name: `ns4.ntc.net.pk` →
 * `ntc.net.pk`, not `net.pk` (#1423). A hand-kept list of second-level
 * suffixes did this before and missed every suffix nobody had added.
 * Private suffixes stay off, so a cloud host keeps its company's domain.
 *
 * Examples:
 *   ns1.akam.net      → akam.net
 *   ns1.anz.co.nz     → anz.co.nz   (not co.nz — co.nz is a registry suffix)
 *   ns4.ntc.net.pk    → ntc.net.pk  (not net.pk)
 *   ns1               → ns1         (degenerate; returned as-is)
 *
 * IP literals have no registrable parent. Preserve the whole address so
 * unrelated NS or MX targets cannot collapse into one row (#1434). For a
 * bare suffix or a single label, keep the existing fallback.
 */
export function getEffectiveParentDomain(host: string): string {
	const registrable = getIcannRegistrableDomain(host);
	if (registrable) return registrable;
	const target = host.replace(/\.$/, '');
	if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(target) && URL.canParse(`http://${target}`)) return target;
	if (target.includes(':') && /^[\da-f:.]+$/i.test(target) && URL.canParse(`http://[${target}]`)) return target;
	const parts = host.split('.');
	if (parts.length < 2) return host;
	return parts.slice(-2).join('.');
}

/** Map SRV target hostnames to known provider names. */
const SRV_TARGET_PROVIDERS: Array<{ pattern: RegExp; provider: string }> = [
	{ pattern: /\.outlook\.com$/i, provider: 'Microsoft 365' },
	{ pattern: /\.google\.com$/i, provider: 'Google Workspace' },
	{ pattern: /\.messagingengine\.com$/i, provider: 'Fastmail' },
	{ pattern: /\.mimecast\.com$/i, provider: 'Mimecast' },
];

/**
 * Map the third-party supply chain for a domain from DNS data.
 *
 * Queries SPF (TXT), NS, and CAA records in parallel, extracts provider
 * relationships, classifies trust levels, and detects risk signals.
 *
 * @param domain - Validated, sanitized domain
 * @param dnsOptions - Optional DNS query options
 * @returns Supply chain map with dependencies, signals, and summary
 */
export interface MapSupplyChainOptions {
	/** DNS query options (timeout, resolver) threaded into every lookup. */
	dnsOptions?: QueryDnsOptions;
	/**
	 * CDN provider already attributed by the scan's HTTP/header path. When set,
	 * the supply-chain map uses it directly and skips its own ASN lookup. When
	 * omitted (standalone calls), the ASN tier resolves the apex A-records.
	 */
	precomputedCdn?: string;
}

export async function mapSupplyChain(domain: string, options: MapSupplyChainOptions = {}): Promise<SupplyChainMap> {
	// The first round and subsequent attribution share a single deadline. A shared
	// DNS request can outlive it, without holding this caller or its other evidence.
	return withAsnDnsBudget(options.dnsOptions, (dns) => mapDependencies(domain, dns, options.precomputedCdn));
}

async function mapDependencies(domain: string, dns: AsnDns, precomputedCdn?: string): Promise<SupplyChainMap> {
	// Query all record types in parallel — allSettled so one failure doesn't block others
	const [txtSettled, nsSettled, caaSettled, mxSettled, aSettled, srvBatchSettled] = await Promise.allSettled([
		dns.txt(domain),
		dns.query((opts) => queryDnsRecordsWithRcode(domain, 'NS', opts)),
		dns.query((opts) => queryDnsRecordsWithRcode(domain, 'CAA', opts)),
		dns.query((opts) => queryMxRecords(domain, opts)),
		dns.addresses(domain),
		Promise.allSettled(
			SRV_PREFIXES.map(async (prefix) => {
				const name = `${prefix}.${domain}`;
				const records = await dns.query((opts) => querySrvRecords(name, opts));
				return { prefix, records } as SrvProbeResult;
			}),
		),
	]);

	// A rejected lookup, or a SERVFAIL/REFUSED one, never concluded: record it so an empty
	// source is not read as "no such dependency" (SQ-291).
	const unmeasured: NonNullable<SupplyChainMap['unmeasured']> = [];
	const noteOutcome = (
		source: 'txt' | 'ns' | 'caa' | 'a',
		settled: PromiseSettledResult<{ records: string[]; inconclusive: boolean }>,
	): string[] => {
		if (settled.status === 'rejected') {
			unmeasured.push({ source, reason: 'rejected' });
			return [];
		}
		if (settled.value.inconclusive) unmeasured.push({ source, reason: 'inconclusive' });
		return settled.value.records;
	};
	const txtRecords = noteOutcome('txt', txtSettled);
	const nsRecordsMeasured = noteOutcome('ns', nsSettled);
	const caaRecordsMeasured = noteOutcome('caa', caaSettled);
	const aRecordsMeasured = noteOutcome('a', aSettled);
	if (mxSettled.status === 'rejected') unmeasured.push({ source: 'mx', reason: 'rejected' });
	if (srvBatchSettled.status === 'rejected' || srvBatchSettled.value.some((r) => r.status === 'rejected')) {
		unmeasured.push({ source: 'srv', reason: 'rejected' });
	}

	// Extract SPF includes from TXT records
	const spfRecord = txtRecords.find((r) => r.toLowerCase().startsWith('v=spf1'));
	const spfIncludes = spfRecord ? extractSpfIncludesFromRecord(spfRecord) : [];

	// Match TXT records against verification patterns (skip SPF and DMARC)
	const verifiedServices: Array<{ service: string; category: string }> = [];
	for (const txt of txtRecords) {
		if (txt.toLowerCase().startsWith('v=spf1') || txt.toLowerCase().startsWith('v=dmarc1')) continue;
		for (const pattern of VERIFICATION_PATTERNS) {
			if (txt.startsWith(pattern.prefix)) {
				verifiedServices.push({ service: pattern.service, category: pattern.category });
				break; // One match per TXT record
			}
		}
	}

	// Extract NS hostnames
	const rawNsRecords = nsRecordsMeasured;
	const nsHosts = rawNsRecords.map((r) => r.replace(/\.$/, '').toLowerCase());

	// Extract MX exchange hosts (email-receiving providers). An RFC 7505 null MX
	// (`0 .`) is a directive that the domain accepts NO mail — it names no
	// provider, so it is split out here (shared `isNullMxRecord` classification
	// from check_mx) and surfaced as a `null_mx` note below instead of a critical
	// email-receiving row with an empty provider name (#932).
	// Deliberate divergence from check_mx, which treats ANY null MX as "non-mail"
	// and stops: the supply-chain map follows MTA behaviour (RFC 7505 §3 — skip
	// the `.` exchange, try the next MX), so real exchanges published beside a
	// null MX are still mapped as dependencies and the conflict is noted.
	// A loopback exchange (`0 localhost.`) is split out for a RELATED but distinct
	// reason (#944): it names no third party either — mapping it produced a bogus
	// `{ provider: 'localhost', roles: ['email-receiving'], trustLevel: 'critical' }`
	// row on the measured control — but unlike a null MX it is a misconfiguration,
	// not a directive, so it is noted at `low` rather than `info` below.
	const rawMxRecords = mxSettled.status === 'fulfilled' ? mxSettled.value : [];
	const hasNullMx = rawMxRecords.some(isNullMxRecord);
	const hasLoopbackMx = rawMxRecords.some(isLoopbackMxRecord);
	const mxHosts = rawMxRecords
		.filter((r) => !isNullMxRecord(r) && !isLoopbackMxRecord(r))
		.map((r) => r.exchange.replace(/\.$/, '').toLowerCase());

	// Apex A-records for the ASN-based CDN tier (resolved to origin ASN below)
	const aRecords = aRecordsMeasured;

	// Extract CAA issuers (only issue and issuewild tags). The deny-all form
	// (`issue ";"` / `issuewild ";"`) authorises NO CA and so yields no
	// certificate-authority row; it is noted as `caa_no_issuance` below.
	// CAA values are attacker-authored DNS data: issuer names are clipped to
	// MAX_CAA_TOKEN_LENGTH and the distinct set to MAX_CAA_ISSUERS (the same caps
	// check_caa applies) so a hostile RRset cannot bloat `structuredContent`.
	// Grants are counted per tag so a `;` entry beside a grant of the SAME tag is
	// reported as a conflict, not as a denial (RFC 8659: a CA is authorised if it
	// matches ANY `issue` record, so the empty entry simply matches no CA).
	const rawCaaRecords = caaRecordsMeasured;
	const caaIssuers = new Set<string>();
	const caaGrantsByTag = new Map<string, number>();
	const caaNoIssuanceTags = new Set<string>();
	for (const record of rawCaaRecords) {
		const classified = classifyCaaRecord(record);
		if (classified === null) continue;
		if ('noIssuance' in classified) {
			caaNoIssuanceTags.add(classified.tag);
			continue;
		}
		caaGrantsByTag.set(classified.tag, (caaGrantsByTag.get(classified.tag) ?? 0) + 1);
		if (caaIssuers.size >= MAX_CAA_ISSUERS) continue;
		// Backstop on the PRE-clip value: TRUNCATION_MARKER contains letters, so a
		// clipped punctuation-only issuer would otherwise pass isRenderableProviderName.
		// Routing it through addDependency unclipped keeps the drop logged.
		if (!isRenderableProviderName(classified.issuer)) {
			addDependency(classified.issuer, 'caa');
			continue;
		}
		const issuer =
			classified.issuer.length > MAX_CAA_TOKEN_LENGTH
				? `${classified.issuer.slice(0, MAX_CAA_TOKEN_LENGTH)}${TRUNCATION_MARKER}`
				: classified.issuer;
		caaIssuers.add(issuer);
	}

	// Extract SRV services
	const srvResults: SrvProbeResult[] = [];
	if (srvBatchSettled.status === 'fulfilled') {
		for (const settled of srvBatchSettled.value) {
			if (settled.status === 'fulfilled' && settled.value.records.length > 0) {
				// Filter out explicitly disabled services (target "." or port 0)
				const activeRecords = settled.value.records.filter((r) => r.target !== '.' && r.port !== 0);
				if (activeRecords.length > 0) {
					srvResults.push({ prefix: settled.value.prefix, records: activeRecords });
				}
			}
		}
	}

	// Use provider detection to resolve known provider names
	const detectedProviders = detectProviders({
		mxHosts: [], // We don't run MX check here
		spfIncludes,
		nsHosts,
	});

	// Build a map of provider name -> { roles, sources }
	const providerMap = new Map<string, { roles: Set<string>; sources: Set<string> }>();

	function addDependency(providerName: string, source: string): void {
		// Generic backstop (see isRenderableProviderName): a name with no letter or
		// digit is a parsing artefact, never a vendor. Drop it rather than count it,
		// and say so in the tail log so the next cousin of #286 is visible instead
		// of a quietly shorter provider list.
		if (!isRenderableProviderName(providerName)) {
			logEvent({
				timestamp: new Date().toISOString(),
				severity: 'warn',
				category: 'supply-chain',
				tool: 'map_supply_chain',
				domain,
				result: 'non_renderable_provider_dropped',
				details: { source, name: providerName.slice(0, 32) },
			});
			return;
		}
		const existing = providerMap.get(providerName);
		if (existing) {
			existing.roles.add(sourceToRole(source));
			existing.sources.add(source);
		} else {
			providerMap.set(providerName, {
				roles: new Set([sourceToRole(source)]),
				sources: new Set([source]),
			});
		}
	}

	// Map detected providers (known names) and track which raw entries matched
	const detectedSpfDomains = new Set<string>();
	const detectedNsHosts = new Set<string>();

	const detectedMailSendingNames = new Set(detectedProviders.filter((p) => p.role === 'mail' || p.role === 'sending').map((p) => p.name));

	// Resolve each raw SPF include against DETECTION_RULES (shared SSOT with
	// detectProviders) so dedup can't drift from the detection patterns. This
	// also closes the gap where a provider rule's static `signal` referenced
	// MX (e.g. Microsoft 365 — `mx:mail.protection.outlook.com`) but the rule
	// actually matched via its `spf` pattern (`spf.protection.outlook.com`),
	// causing the substring-based dedup to miss and emit a duplicate raw row.
	for (const inc of spfIncludes) {
		const matchedName = matchProviderForSpfInclude(inc);
		if (matchedName && detectedMailSendingNames.has(matchedName)) {
			detectedSpfDomains.add(inc);
		}
	}

	for (const provider of detectedProviders) {
		const source = provider.role === 'mail' || provider.role === 'sending' ? 'spf' : 'ns';
		addDependency(provider.name, source);
	}

	// Mark every NS host that resolves to a known provider as "detected" so the
	// downstream "unrecognized NS host → parent-domain row" loop skips it.
	// Uses the shared DETECTION_RULES regex (via matchProviderForNsHost) instead
	// of a `provider.signal` substring heuristic; the substring approach silently
	// broke for multi-TLD vendors whose two TLDs share no common substring
	// (eg. NS1: `*.ns1.com` + `*.nsone.net`). Mirrors the SPF dedup path's use
	// of matchProviderForSpfInclude so the two paths can't drift.
	for (const host of nsHosts) {
		if (matchProviderForNsHost(host) !== null) {
			detectedNsHosts.add(host);
		}
	}

	// Add unrecognized SPF includes as raw entries.
	// Self-delegated SPF includes — where the effective parent of the include
	// equals the scan domain — collapse into ONE self-hosted row, not N
	// critical third-party rows. Surfaced 2026-05-28: large orgs commonly
	// publish multiple self-owned SPF wrapper subdomains (eg. `pp._spf.<own>`
	// + several `3ph*._spf.<own>` siblings, or `spf1.<own>` plus a vendor-
	// rewrite host like `<vendor>-outbound-mail.<own>`). These are the org's
	// own SPF infrastructure, not external dependencies.
	const scanDomainLower = domain.toLowerCase();
	let selfDelegatedCount = 0;
	for (const inc of spfIncludes) {
		if (detectedSpfDomains.has(inc)) continue;
		if (getEffectiveParentDomain(inc) === scanDomainLower) {
			selfDelegatedCount++;
			continue;
		}
		addDependency(inc, 'spf');
	}
	if (selfDelegatedCount > 0) {
		addDependency(`${scanDomainLower} (self-hosted SPF)`, 'spf');
	}

	// Group unrecognized infra hosts (NS, MX) by registrable parent domain,
	// skipping detected providers and labelling self-hosted hosts. `getEffectiveParentDomain`
	// accounts for ccTLD-2LD suffixes (co.nz, co.uk, com.au, …) so `ns1.anz.co.nz`
	// collapses to `anz.co.nz`, not `co.nz`. When the parent matches the scan
	// domain itself, collapse its hosts into one explicitly self-hosted row.
	const scanDomain = domain.toLowerCase();
	const addUnrecognizedHostsByParent = (hosts: string[], detected: Set<string>, source: string): void => {
		let selfHosted = false;
		for (const host of hosts) {
			if (detected.has(host)) continue;
			const parentDomain = getEffectiveParentDomain(host);
			if (parentDomain === scanDomain) {
				selfHosted = true;
				continue;
			}
			addDependency(parentDomain, source);
		}
		if (selfHosted) addDependency(`${scanDomain} (self-hosted ${source.toUpperCase()})`, source);
	};

	// Add unrecognized NS hosts.
	addUnrecognizedHostsByParent(nsHosts, detectedNsHosts, 'ns');

	// Add MX (email-receiving) providers. Independent of the SPF email-sending
	// path — a domain can receive via one provider (eg. Mimecast/Proofpoint
	// inbound) and send via another (eg. M365). Match each exchange against
	// DETECTION_RULES (shared SSOT, via matchProviderForMxHost); unrecognized
	// hosts collapse to their registrable parent with a labelled self-hosted MX row,
	// mirroring the NS path so the two can't drift.
	const detectedMxHosts = new Set<string>();
	const mxProviderNames = new Set<string>();
	for (const host of mxHosts) {
		// A bounce (MAIL FROM) route belongs to the service that sends the domain's
		// mail, not to whoever receives it: record it under its own role.
		const bounceFor = matchBounceRouteForMxHost(host);
		if (bounceFor !== null) {
			addDependency(bounceFor, 'mx-bounce');
			detectedMxHosts.add(host);
			continue;
		}
		const matched = matchProviderForMxHost(host);
		if (matched !== null) {
			addDependency(matched, 'mx');
			detectedMxHosts.add(host);
			mxProviderNames.add(matched);
		}
	}
	addUnrecognizedHostsByParent(mxHosts, detectedMxHosts, 'mx');

	// Attribute the web CDN as a (critical) dependency. The CDN fronting the
	// primary web property is one of the most material third-party dependencies
	// a domain has, yet it derives from a different signal than DNS records.
	// Use the scan's precomputed header-derived value when available; otherwise
	// resolve the apex A-records to their origin ASN via the shared, fail-soft,
	// bounded ASN tier (DoH-only — keeps this standalone tool probe-light, no
	// HTTP fetch). Header-based attribution stays exclusively in the scan path.
	let cdnProvider: string | null = precomputedCdn ?? null;
	// Cloud-hosting fallback (noise-guarded). Only attributed when NO CDN fronts
	// the origin — "hosted on AWS/GCP/Azure" is near-ubiquitous and signal-less
	// without corroboration, and when a CDN is present the CDN is the meaningful
	// edge dependency, not the shared origin host. Emitted at LOW trust with a
	// caveat signal (see below).
	let hostingProvider: string | null = null;
	if (cdnProvider === null && aRecords.length > 0) {
		const attribution = await detectSupplyChainAsn(aRecords, {
			signal: dns.signal,
			queryTxt: async (name) => {
				const answer = await dns.txt(name);
				return answer.inconclusive ? [] : answer.records;
			},
		});
		cdnProvider = attribution.cdn;
		hostingProvider = attribution.hosting;
		if (attribution.unmeasured) unmeasured.push({ source: 'asn', reason: attribution.unmeasured });
	}
	if (cdnProvider !== null) {
		addDependency(cdnProvider, 'cdn');
	} else if (hostingProvider !== null) {
		addDependency(hostingProvider, 'hosting');
	}

	// Add CAA issuers
	for (const issuer of caaIssuers) {
		addDependency(issuer, 'caa');
	}

	// Add TXT-verified services
	for (const vs of verifiedServices) {
		addDependency(vs.service, 'txt-verification');
	}

	// Add SRV-discovered services — resolve targets to known providers.
	// Keep each provider's originating SRV target so the shadow_service check can
	// tell a self-hosted SRV (target on the scan domain) from a real third party.
	const srvDiscovered: Array<{ name: string; target: string }> = [];
	for (const srv of srvResults) {
		const target = srv.records[0].target.replace(/\.$/, '').toLowerCase();
		let providerName: string | null = null;
		for (const mapping of SRV_TARGET_PROVIDERS) {
			if (mapping.pattern.test(target)) {
				providerName = mapping.provider;
				break;
			}
		}
		const name = providerName ?? target;
		addDependency(name, 'srv');
		srvDiscovered.push({ name, target });
	}

	// Build final dependency list
	const dependencies: Dependency[] = [];
	for (const [provider, data] of providerMap) {
		const sources = Array.from(data.sources);
		dependencies.push({
			provider,
			roles: Array.from(data.roles),
			trustLevel: determineTrustLevel(sources),
			sources,
		});
	}

	// Sort by trust level (critical first)
	const trustOrder: Record<TrustLevel, number> = { critical: 0, high: 1, medium: 2, low: 3 };
	dependencies.sort((a, b) => trustOrder[a.trustLevel] - trustOrder[b.trustLevel]);

	// Detect signals
	const signals: Signal[] = [];

	// Cloud-hosting caveat — keep the inferred-from-ASN hosting row honest.
	if (hostingProvider !== null) {
		signals.push({
			type: 'shared_hosting',
			severity: 'low',
			detail: `Origin appears to be hosted on ${hostingProvider} (shared cloud infrastructure inferred from the origin ASN). Low-confidence signal — corroborate before treating it as a dedicated dependency.`,
		});
	}

	// Directive notes — a dependency that DNS explicitly says does not exist.
	// Emitted as `info` so the missing row is legible, never as risk (#932).
	// Details stay under 200 characters: the compact formatter clamps signal text
	// at 200 and a note truncated mid-sentence reads as a bug.
	if (hasNullMx) {
		const detail =
			mxHosts.length > 0
				? `Null MX (RFC 7505) declares no inbound mail, but it is published alongside ${mxHosts.length} other MX record${mxHosts.length === 1 ? '' : 's'}, which RFC 7505 forbids; the null MX is dropped and the rest are mapped.`
				: 'Null MX record (RFC 7505): the domain explicitly declares it accepts no inbound mail. No email-receiving provider dependency exists.';
		signals.push({ type: 'null_mx', severity: 'info', detail });
	}
	// NOT a directive note: `low`, not `info`. The `info` band above is reserved for a
	// DNS record that deliberately removes a dependency; a loopback MX is a
	// misconfiguration that happens to remove one (#944). Same 200-character clamp.
	if (hasLoopbackMx) {
		signals.push({
			type: 'loopback_mx',
			severity: 'low',
			detail:
				'MX points at localhost (loopback): it receives no mail and names no provider, so no email-receiving dependency is mapped. Publish a null MX ("0 .", RFC 7505) or a real exchange.',
		});
	}
	for (const tag of caaNoIssuanceTags) {
		const grants = caaGrantsByTag.get(tag) ?? 0;
		const detail =
			grants > 0
				? `CAA: a deny-all ${tag} ";" entry is published alongside ${grants} ${tag} grant${grants === 1 ? '' : 's'}; the grants take effect (RFC 8659) — the empty entry matches no CA and adds no dependency.`
				: `CAA ${tag} ";" (RFC 8659 §4.2): no certificate authority is authorised to issue for this scope. This is a deny-all directive, not a CA dependency.`;
		signals.push({ type: 'caa_no_issuance', severity: 'info', detail });
	}

	// Concentration risk: provider appears in 3+ roles
	for (const dep of dependencies) {
		if (dep.roles.length >= 3) {
			signals.push({
				type: 'concentration',
				severity: 'high',
				detail: `${dep.provider} serves ${dep.roles.length} roles (${dep.roles.join(', ')}). Single-vendor concentration creates correlated failure risk.`,
			});
		}
	}

	// Excessive SPF includes
	if (spfIncludes.length >= 7) {
		signals.push({
			type: 'excessive_includes',
			severity: 'medium',
			detail: `${spfIncludes.length} SPF include directives detected. Excessive includes increase DNS lookup count and risk hitting the 10-lookup SPF limit.`,
		});
	} else if (spfIncludes.length >= 5) {
		signals.push({
			type: 'excessive_includes',
			severity: 'low',
			detail: `${spfIncludes.length} SPF include directives detected. Consider consolidating to reduce DNS lookup count.`,
		});
	}

	// Stale integration: verified service has known SPF domains but none appear in SPF includes.
	// Dedup by service name first — large orgs commonly publish multiple TXT verification
	// records for the same service (e.g. one google-site-verification per web property);
	// without dedup we'd emit N identical signals (observed 3x on anz.co.nz, 2026-05-28).
	const verificationCountByService = new Map<string, number>();
	for (const vs of verifiedServices) {
		verificationCountByService.set(vs.service, (verificationCountByService.get(vs.service) ?? 0) + 1);
	}
	for (const [service, count] of verificationCountByService) {
		const expectedSpfDomains = SERVICE_SPF_DOMAINS[service];
		if (!expectedSpfDomains || expectedSpfDomains.length === 0) continue;
		const hasMatchingSpf = expectedSpfDomains.some((spfDomain) => spfIncludes.some((inc) => inc.includes(spfDomain)));
		if (hasMatchingSpf) continue;
		const recordPhrase = count === 1 ? 'a TXT verification record' : `${count} TXT verification records`;
		signals.push({
			type: 'stale_integration',
			severity: 'low',
			detail: `${service} has ${recordPhrase} but no corresponding SPF include. The integration may be stale or incomplete.`,
		});
	}

	// Shadow service: SRV-discovered provider not corroborated by any other signal.
	// Corroboration now includes MX (email-receiving) providers — without this a
	// provider found only via MX + SRV (eg. Microsoft 365 SIP) was falsely flagged
	// "undocumented". A SRV whose target is on the scan domain itself is the org's
	// own service, not a third party — skip it. Dedup by provider name so the same
	// service discovered across multiple SRV prefixes emits a single signal.
	const verifiedServiceNames = new Set(verifiedServices.map((vs) => vs.service));
	const spfProviderNames = new Set(detectedProviders.filter((p) => p.role === 'mail' || p.role === 'sending').map((p) => p.name));
	const shadowFlagged = new Set<string>();
	for (const { name: srvProvider, target } of srvDiscovered) {
		if (shadowFlagged.has(srvProvider)) continue;
		// Self-hosted SRV (target on the scan's own registrable domain) is not a third party.
		if (getEffectiveParentDomain(target) === scanDomain) continue;
		if (!verifiedServiceNames.has(srvProvider) && !spfProviderNames.has(srvProvider) && !mxProviderNames.has(srvProvider)) {
			// Also check raw SPF includes for partial matches
			const inSpfRaw = spfIncludes.some((inc) => inc.toLowerCase().includes(srvProvider.toLowerCase()));
			if (!inSpfRaw) {
				shadowFlagged.add(srvProvider);
				signals.push({
					type: 'shadow_service',
					severity: 'medium',
					detail: `${srvProvider} discovered via SRV but not corroborated by TXT verifications, SPF includes, or MX records. This service may be undocumented or unauthorized.`,
				});
			}
		}
	}

	// Insecure service: plain-text protocol SRV without encrypted counterpart
	const srvPrefixSet = new Set(srvResults.map((r) => r.prefix));
	if (srvPrefixSet.has('_imap._tcp') && !srvPrefixSet.has('_imaps._tcp')) {
		signals.push({
			type: 'insecure_service',
			severity: 'medium',
			detail:
				'IMAP SRV record (_imap._tcp) found without encrypted variant (_imaps._tcp). Clients may connect over unencrypted IMAP, exposing credentials.',
		});
	}
	if (srvPrefixSet.has('_pop3._tcp') && !srvPrefixSet.has('_pop3s._tcp')) {
		signals.push({
			type: 'insecure_service',
			severity: 'medium',
			detail:
				'POP3 SRV record (_pop3._tcp) found without encrypted variant (_pop3s._tcp). Clients may connect over unencrypted POP3, exposing credentials.',
		});
	}

	// Security tooling exposed: TXT verification for a security-category service.
	// Dedup by service name first — large orgs commonly publish multiple TXT
	// verification records for the same security tool (e.g. xero.com had 2×
	// `onetrust-domain-verification=` records, one per property). Mirrors the
	// stale_integration aggregation above; closes #261.
	const securityCountByService = new Map<string, number>();
	for (const vs of verifiedServices) {
		if (vs.category !== 'security') continue;
		securityCountByService.set(vs.service, (securityCountByService.get(vs.service) ?? 0) + 1);
	}
	for (const [service, count] of securityCountByService) {
		const recordPhrase = count === 1 ? 'A TXT verification record' : `${count} TXT verification records`;
		signals.push({
			type: 'security_tooling_exposed',
			severity: 'low',
			detail: `${recordPhrase} for ${service} reveals security tooling in use. Attackers can tailor evasion techniques to this specific vendor.`,
		});
	}

	// Build summary counts
	const summary = {
		totalProviders: dependencies.length,
		critical: dependencies.filter((d) => d.trustLevel === 'critical').length,
		high: dependencies.filter((d) => d.trustLevel === 'high').length,
		medium: dependencies.filter((d) => d.trustLevel === 'medium').length,
		low: dependencies.filter((d) => d.trustLevel === 'low').length,
	};

	// Provider names and signal text can come from the scanned domain's own records.
	return {
		domain,
		dependencies: dependencies.map((dep) => ({ ...dep, provider: sanitizeDnsData(dep.provider) })),
		signals: signals.map((signal) => ({ ...signal, detail: sanitizeDnsData(signal.detail) })),
		summary,
		...(unmeasured.length > 0 ? { unmeasured } : {}),
	};
}

type UnmeasuredSources = NonNullable<SupplyChainMap['unmeasured']>;

const TRUST_ICON: Record<TrustLevel, string> = { critical: '🔴', high: '🟠', medium: '🟡', low: '🟢' };

const SIGNAL_ICON: Record<Signal['severity'], string> = { high: '🔴', medium: '🟠', low: '🟡', info: 'ℹ️' };

function trustBreakdown(summary: SupplyChainMap['summary']): string {
	return `(${summary.critical} critical, ${summary.high} high, ${summary.medium} medium, ${summary.low} low)`;
}

function compactUnmeasuredLines(unmeasured: UnmeasuredSources): string[] {
	if (unmeasured.length === 0) return [];
	return [
		`Not measured: ${unmeasured.map((u) => u.source).join(', ')} lookups did not conclude; dependencies from these sources are unknown.`,
	];
}

function compactSignalLines(signals: Signal[]): string[] {
	if (signals.length === 0) return [];
	const signalLines = signals.map((signal) => {
		return `- [${signal.severity.toUpperCase()}] ${sanitizeOutputText(signal.detail, 200)}`;
	});
	return ['', 'Signals:', ...signalLines];
}

function formatSupplyChainCompact(result: SupplyChainMap): string[] {
	return [
		`Supply Chain: ${result.domain} — ${result.summary.totalProviders} providers ${trustBreakdown(result.summary)}`,
		...result.dependencies.map(
			(dep) => `- [${dep.trustLevel.toUpperCase()}] ${sanitizeOutputText(dep.provider, 80)}: ${dep.roles.join(', ')}`,
		),
		...compactUnmeasuredLines(result.unmeasured ?? []),
		...compactSignalLines(result.signals),
	];
}

function fullDependencyLines(dep: Dependency): string[] {
	return [
		`${TRUST_ICON[dep.trustLevel] ?? '🟢'} **${sanitizeOutputText(dep.provider, 80)}** [${dep.trustLevel.toUpperCase()}]`,
		`  Roles: ${dep.roles.join(', ')}`,
		`  Sources: ${dep.sources.join(', ')}`,
		'',
	];
}

function fullDependencySection(dependencies: Dependency[], unmeasured: UnmeasuredSources): string[] {
	if (dependencies.length > 0) return ['## Dependencies', ...dependencies.flatMap(fullDependencyLines)];
	if (unmeasured.length > 0) return ['Not assessed: no dependencies could be mapped because some DNS lookups did not conclude.', ''];
	return ['No third-party dependencies detected from DNS data.', ''];
}

function fullUnmeasuredLines(unmeasured: UnmeasuredSources): string[] {
	if (unmeasured.length === 0) return [];
	return [
		`Not measured: ${unmeasured.map((u) => `${u.source} (${u.reason})`).join(', ')}. Dependencies from these sources are unknown, not absent.`,
		'',
	];
}

function fullSignalLines(signals: Signal[]): string[] {
	if (signals.length === 0) return [];
	return [
		'## Risk Signals',
		...signals.map(
			(signal) => `${SIGNAL_ICON[signal.severity] ?? 'ℹ️'} [${signal.severity.toUpperCase()}] ${sanitizeOutputText(signal.detail, 300)}`,
		),
	];
}

function formatSupplyChainFull(result: SupplyChainMap): string[] {
	const unmeasured = result.unmeasured ?? [];
	return [
		`# Supply Chain Map: ${result.domain}`,
		`Total Providers: ${result.summary.totalProviders} ${trustBreakdown(result.summary)}`,
		'',
		...fullDependencySection(result.dependencies, unmeasured),
		...fullUnmeasuredLines(unmeasured),
		...fullSignalLines(result.signals),
	];
}

/** Format supply chain map as human-readable text. */
export function formatSupplyChain(result: SupplyChainMap, format: OutputFormat = 'full'): string {
	return (format === 'compact' ? formatSupplyChainCompact(result) : formatSupplyChainFull(result)).join('\n');
}
