// SPDX-License-Identifier: BUSL-1.1

/**
 * MCP Resources handler for Blackveil DNS.
 * Exposes static documentation resources about DNS/email security checks,
 * scoring methodology, and supported DNS record types.
 *
 * Handles JSON-RPC methods: resources/list, resources/read
 * Compatible with Cloudflare Workers runtime (no Node.js APIs).
 */

import { JSON_RPC_ERRORS, JsonRpcClientError } from '../lib/json-rpc';
import { TOOLS } from '../schemas/tool-definitions';
import { INTERNAL_ONLY_TOOLS } from '../lib/config';
import { SCAN_CATEGORIES } from '../tools/scan-domain';
import {
	CATEGORY_TIERS,
	DEFAULT_SCORING_CONFIG,
	NIST_GRADE_THRESHOLDS,
	PROFILE_WEIGHTS,
	SEVERITY_PENALTIES,
} from '@blackveil/dns-checks/scoring';

/** MCP Resource descriptor */
interface McpResource {
	uri: string;
	name: string;
	description: string;
	mimeType: string;
}

/** MCP Resource content */
interface McpResourceContent {
	uri: string;
	mimeType: string;
	text: string;
}

/** Static resource definitions */
const RESOURCES: McpResource[] = [
	{
		uri: 'dns-security://guides/security-checks',
		name: 'DNS Security Checks Guide',
		description:
			'Overview of all DNS/email security checks performed by BlackVeil DNS, including SPF, DMARC, DKIM, DNSSEC, SSL/TLS, MTA-STS, NS, CAA, MX, and Subdomain Takeover.',
		mimeType: 'text/markdown',
	},
	{
		uri: 'dns-security://guides/scoring',
		name: 'Scoring Methodology',
		description: 'How DNS/email security scores and grades are calculated, including category weights and severity penalties.',
		mimeType: 'text/markdown',
	},
	{
		uri: 'dns-security://guides/record-types',
		name: 'Supported DNS Record Types',
		description: 'List of DNS record types queried by this server and their purpose in security analysis.',
		mimeType: 'text/markdown',
	},
	{
		uri: 'dns-security://guides/agent-workflows',
		name: 'Agent Workflow Guide',
		description: 'Recommended tool usage patterns and decision trees for common DNS security tasks.',
		mimeType: 'text/markdown',
	},
	{
		uri: 'dns-security://guides/intelligence',
		name: 'Intelligence Layer Guide',
		description: 'How benchmark and provider cohort features work, privacy guarantees, and data freshness.',
		mimeType: 'text/markdown',
	},
	{
		uri: 'dns-security://guides/remediation',
		name: 'DNS Remediation Guide',
		description: 'Step-by-step DNS record fix patterns for each check category, using the `generate` tool.',
		mimeType: 'text/markdown',
	},
];

// PUBLIC counts, not registry counts. Internal-only tools are hidden from
// `tools/list`, so counting them here advertised 81 tools over a surface that
// serves 76 — a number the client cannot reconcile against what it can call.
// Exported so other surfaces (e.g. `serverInfo.description` in ../mcp/dispatch)
// derive the same figures instead of hand-typing a second copy that can drift.
const PUBLIC_TOOLS = TOOLS.filter((tool) => !INTERNAL_ONLY_TOOLS.has(tool.name));
export const TOOL_COUNT = PUBLIC_TOOLS.length;
export const CHECK_TOOL_COUNT = PUBLIC_TOOLS.filter((tool) => tool.name.startsWith('check_')).length;
// Derived from the dispatch table `scan_domain` actually runs, NOT from `scanIncluded`: the
// `subdomain_takeover` special slot is `scanIncluded: false` yet runs, so counting the flag
// advertised 18 over a 19-category scan.
export const SCAN_CATEGORY_COUNT = SCAN_CATEGORIES.length;

const { grades: G, thresholds: T, tierSplit: TS } = DEFAULT_SCORING_CONFIG;
const N = NIST_GRADE_THRESHOLDS;

/** Categories in a tier with their `mail_enabled` weight; categories weighted 0 in every profile are split out. */
function tierLines(tier: 'core' | 'protective'): { weighted: string; zero: string } {
	type Cat = keyof typeof CATEGORY_TIERS;
	const cats = (Object.keys(CATEGORY_TIERS) as Cat[]).filter((c) => CATEGORY_TIERS[c] === tier);
	const profiles = Object.values(PROFILE_WEIGHTS);
	const live = cats.filter((c) => profiles.some((p) => p[c].importance > 0));
	const dead = cats.filter((c) => !live.includes(c));
	return {
		weighted: live.map((c) => `${c} (${PROFILE_WEIGHTS.mail_enabled[c].importance})`).join(', '),
		zero: dead.join(', '),
	};
}
const CORE = tierLines('core');
const PROTECTIVE = tierLines('protective');

const SCORING_GUIDE = `# Scoring Methodology

Two-tier weighted scoring. Each category starts at 100 and is reduced by severity penalties; categories are then combined by weight.

## Tier Model

The overall score is split **Core ${TS.core}% / Protective ${TS.protective}%** (the hardening tier was retired; its split is ${TS.hardening}). Numbers in brackets are the \`mail_enabled\` profile weight; other profiles (\`enterprise_mail\`, \`non_mail\`, \`web_only\`, \`minimal\`, \`authoritative_dns_infra\`) weight categories differently.

**Core (${TS.core}%):** ${CORE.weighted}
**Protective (${TS.protective}%):** ${PROTECTIVE.weighted}

Categories weighted 0 in every profile do not affect the score: ${[PROTECTIVE.zero, CORE.zero].filter(Boolean).join(', ')}.

## Severity Penalties

Critical: -${SEVERITY_PENALTIES.critical} | High: -${SEVERITY_PENALTIES.high} | Medium: -${SEVERITY_PENALTIES.medium} | Low: -${SEVERITY_PENALTIES.low} | Info: ${SEVERITY_PENALTIES.info}

## Special Rules

- **Missing control** -> that category's contribution is zeroed (Core tier only; deterministic or verified-confidence findings only). A check that could not measure never counts as missing.
- **Critical-gap ceiling:** when a profile's critical category has a missing control, the overall score is capped at **${T.criticalGapCeiling}**.
- **Partial-enforcement ceiling:** when a critical category is measured but only partly enforced (for example DMARC \`p=quarantine\` or \`pct<100\`), the overall score is capped at **${T.partialEnforcementCeiling}**, so it cannot display A+.
- No email bonus (+${T.emailBonusFull}) and no verified-critical overall penalty (-${T.criticalOverallPenalty}) apply in the default model.

## Grades

**Display scale (6 bands)** - the grade scan results show: A+: ${N.A_PLUS}+ | A: ${N.A}+ | B: ${N.B}+ | C: ${N.C}+ | D: ${N.D}+ | F: below ${N.D}

**Policy scale (9 bands)** - what the \`compare_baseline\` \`grade\` rule evaluates (accepted values A+, A, B+, B, C+, C, D+, D, F): A+: ${G.aPlus}+ | A: ${G.a}+ | B+: ${G.bPlus}+ | B: ${G.b}+ | C+: ${G.cPlus}+ | C: ${G.c}+ | D+: ${G.dPlus}+ | D: ${G.d}+ | F: below ${G.d}

A policy grade of B therefore means a score of ${G.b} or more, which a scan may display as C.
`;

/** Resource content keyed by URI */
const RESOURCE_CONTENT: Record<string, string> = {
	'dns-security://guides/security-checks': `# DNS Security Checks

${TOOL_COUNT} MCP tools, including ${CHECK_TOOL_COUNT} \`check_*\` tools and \`scan_domain\` across ${SCAN_CATEGORY_COUNT} scan categories.

## Tool -> Category Mapping

| Tool | Category | What It Checks |
|------|----------|---------------|
| \`check_spf\` | SPF | Policy, syntax, mechanism quality, lookup limits, trust surface |
| \`check_dmarc\` | DMARC | Enforcement, rua/ruf URIs, alignment, subdomain policy, aggregator detection |
| \`check_dkim\` | DKIM | Selector discovery, RSA key strength (512-4096 bit), v=DKIM1 tags |
| \`check_dnssec\` | DNSSEC | AD validation, DNSKEY/DS records, algorithm strength |
| \`check_ssl\` | SSL/TLS | HTTPS reachability, HSTS policy |
| \`check_mta_sts\` | MTA-STS | TXT policy presence, policy retrieval |
| \`check_ns\` | NS | Parent/child delegation, authoritative AA, glue, provider diversity |
| \`check_caa\` | CAA | CA authorization, issuance restrictions |
| \`check_mx\` | MX | MX presence, routing quality, provider detection |
| \`check_http_security\` | HTTP Security | CSP, X-Frame-Options, COOP, CORP, Permissions-Policy |
| \`check_dane\` | DANE | TLSA records for MX SMTP ports |
| \`check_dane_https\` | DANE HTTPS | TLSA records for HTTPS endpoints |
| \`check_svcb_https\` | SVCB HTTPS | HTTPS/SVCB records (RFC 9460) |
| \`check_shadow_domains\` | Shadow Domains | Alternate-TLD variants, email spoofing risk |
| \`check_txt_hygiene\` | TXT Hygiene | Stale verifications, SaaS exposure |
| \`check_mx_reputation\` | MX Reputation | DNSBL lookups, PTR/FCrDNS validation |
| \`check_srv\` | SRV | Service footprint via SRV records |
| \`check_zone_hygiene\` | Zone Hygiene | SOA consistency, sensitive subdomain detection |
| \`check_resolver_consistency\` | Resolver Consistency | DNS consistency across public resolvers |
| \`check_rbl\` | Realtime Blocklists | MX IP reputation across RBLs |
| \`cymru_asn\` | ASN Mapping | Team Cymru ASN/prefix attribution |
| \`rdap_lookup\` | Registration | RDAP registrar/status/domain-age lookup |
| \`check_nsec_walkability\` | DNSSEC Enumeration | NSEC/NSEC3 walkability risk |
| \`check_dnssec_chain\` | DNSSEC Chain | DS/DNSKEY chain-of-trust details |
| \`check_fast_flux\` | Fast Flux | Multi-round A/AAAA rotation and TTL analysis |
| \`check_authoritative_dns_infra\` | Authoritative DNS Infrastructure | Direct DNS-over-TCP/53: reachability, AA flag, recursion exposure, SOA/DNSKEY evidence, IPv4/IPv6 parity; zone-transfer refusal + CHAOS disclosure for authenticated callers |
| \`check_root_server_set\` | Authoritative DNS Infrastructure | Rotating 3-root sample: priming NS set, glue, SOA serials, cross-root consistency vs. official hints |
| \`check_bimi\` | BIMI | Record presence, logo URL, mark-certificate authority evidence (VMC or CMC) |
| \`check_tlsrpt\` | TLS-RPT | Record presence, reporting URI |
| \`check_lookalikes\` | Lookalikes | Typosquat detection, DNS + MX probing |
| \`check_subdomain_takeover\` | Subdomain Takeover | Dangling CNAMEs to unresolved services; also runs inside \`scan_domain\`. Pass candidate names of the same domain in \`subdomains\` |

## Composite Tools

- **\`scan_domain\`** - ${SCAN_CATEGORY_COUNT} scan categories in parallel, returns score + grade + prioritized findings
- **Brand audit tools** - \`discover_brand_domains\`, \`brand_audit_single\`, \`brand_audit_batch_start\`, \`brand_audit_status\`, \`brand_audit_get_report\`, \`list_brand_audit_watches\`, \`register_brand_audit_watch\`, \`delete_brand_audit_watch\`
- **\`explain_finding\`** - plain-language context + remediation for any finding
- **\`compare_baseline\`** - pass/fail/inconclusive against minimum security standards (\`passed\` is \`null\` when the scan produced no measurement to evaluate)
`,

	'dns-security://guides/scoring': SCORING_GUIDE,

	'dns-security://guides/agent-workflows': `# Agent Workflow Guide

Use \`scan_domain\` for one domain. Multi-domain tools such as \`batch_scan\` require paid access.
If available, call \`get_access_context\` separately before adding optional paid checks. Report skipped checks as unmeasured.
For requested paid work, a 401 starts sign-in. Wait for the connector to retry after sign-in. If no prompt appears, check whether the connector allows sign-in when needed. A 403 means access is denied.

## Tool Selection

| Intent | Tools |
|--------|-------|
| Full audit / "Is my domain secure?" | \`scan_domain\` then \`explain_finding\` for critical/high |
| Email spoofing risk | \`check_spf\` -> \`check_dmarc\` -> \`check_dkim\` |
| Brand impersonation (paid) | \`check_lookalikes\` + \`check_shadow_domains\` |
| DNS infrastructure | \`check_ns\` + \`check_zone_hygiene\` + \`check_dnssec\` |
| Web security | \`check_http_security\` + \`check_ssl\` + \`check_caa\` |
| Email transport encryption | \`check_mta_sts\` + \`check_tlsrpt\` + \`check_dane\` |
| Compliance gate | \`compare_baseline\` with policy requirements |
| Explain a finding | \`explain_finding\` |
| Service discovery | \`check_srv\` + \`check_txt_hygiene\` |
| Mail server blacklist | \`check_mx_reputation\` |
| Takeover sweep (first tool needs a paid tier) | \`discover_subdomains\` then \`check_subdomain_takeover\` with the names passed in \`subdomains\` |
| Registration and hosting pivot | \`rdap_lookup\` with \`cymru_asn\` |
| Drift over time | \`scan_domain\` with \`format: "compact"\`, keep its structured result, later \`analyze_drift\` with that JSON as \`baseline\` (\`baseline: "cached"\` only reaches a scan from the last 5 minutes). A request over 10 KB is refused: if the saved result is larger, keep only \`domain\`, \`timestamp\`, \`score\`, \`grade\`, \`categoryScores\` and each finding's \`category\`, \`title\` and \`severity\` |
| Compliance evidence | \`map_compliance\` |

## Workflows

**Full Audit:** \`scan_domain\` -> \`explain_finding\` per critical/high -> summarize action plan

**Email Hardening:** \`check_spf\` -> \`check_dmarc\` -> \`check_dkim\` -> \`check_mta_sts\` -> \`explain_finding\` for failures

**Brand Protection:** Start with \`scan_domain\` for the baseline. With confirmed paid access, add \`check_lookalikes\` and \`check_shadow_domains\`.

**CI/CD Gate:** \`compare_baseline\` with \`{"grade":"B","require_spf":true,"require_dmarc_enforce":true,"require_dkim":true,"max_critical_findings":0}\` (\`grade\` is on the 9-band policy scale; see the scoring guide) -> returns \`passed\` (\`true\`/\`false\`/\`null\`) + violations + \`inconclusiveRules\`. Gate on \`passed === true\`; \`null\` means the scan produced no measurement for at least one requested rule — re-run, do not treat as a pass or a fail.

## Tips
- \`scan_domain\` caches 5 min; subsequent checks use cached data
- check_lookalikes/check_shadow_domains: paid plan required (developer tier or higher)
- All checks are read-only. Most are passive lookups; \`check_authoritative_dns_infra\`, \`check_root_server_set\` and \`check_ns\` (when the infra probe is available) query nameservers directly over TCP/53
- Use \`profile\` param on \`scan_domain\` for non-mail domains (\`web_only\`, \`non_mail\`)
`,

	'dns-security://guides/intelligence': `# Intelligence Layer Guide

Anonymized, aggregate telemetry from scans for benchmarking and provider cohort insights.

## Tools

| Tool | Purpose |
|------|---------|
| \`get_benchmark\` | Score distribution, percentile ranks, top failing categories |
| \`get_provider_insights\` | Provider-specific cohort comparison |

## Data Collected Per Scan
- Score histogram (10-point buckets) -- no domain names stored
- Provider cohort EMA-smoothed averages
- Hourly trend snapshots (30-day rolling window)

## Privacy
No domain names, IPs, or PII stored. All data is aggregate (profile-level or provider-level) with EMA smoothing.

## Profiles
\`mail_enabled\` (default) | \`enterprise_mail\` | \`non_mail\` | \`web_only\` | \`minimal\` (>50% failures) | \`authoritative_dns_infra\`

## Usage
1. \`scan_domain\` -> note score + detected profile/provider
2. \`get_benchmark\` or \`get_provider_insights\` -> compare against population/cohort

Benchmarks require 100+ scans per profile to be meaningful.
`,

	'dns-security://guides/remediation': `# DNS Remediation Guide

## Tools

All remediation artifacts come from the single \`generate\` tool, selected via the \`artifact\` parameter.

| \`generate\` artifact | Output | When |
|------|--------|------|
| \`fix_plan\` | Prioritized action list | Start here |
| \`spf_record\` | SPF TXT record | Missing/broken SPF |
| \`dmarc_record\` | DMARC TXT record | Missing/weak DMARC |
| \`dkim_config\` | DKIM setup instructions | Missing DKIM |
| \`mta_sts_policy\` | MTA-STS TXT + policy | No transport encryption |
| \`rollout_plan\` | Phased DMARC enforcement timeline | Staging p=none -> reject |

## Workflow
1. \`generate\` artifact=\`fix_plan\` -> prioritized actions by impact
2. \`generate\` artifact=\`spf_record\` -> SPF first (sender authorization)
3. \`generate\` artifact=\`dkim_config\` -> DKIM second (message signing)
4. \`generate\` artifact=\`dmarc_record\` -> DMARC last (start \`p=none\`, upgrade to \`reject\`)
5. \`generate\` artifact=\`mta_sts_policy\` -> transport encryption

## Maturity Progression

| Stage | Records to Add |
|-------|----------------|
| 0->1 | SPF + DMARC (p=none) |
| 1->2 | DKIM + DMARC rua reporting |
| 2->3 | DMARC p=reject + MTA-STS |
| 3->4 | DNSSEC + DANE + BIMI |

## Verification
Re-run the relevant check tool after publishing. Allow 5-10 min for DNS propagation.
`,

	'dns-security://guides/record-types': `# Supported DNS Record Types

This server queries the following DNS record types via Cloudflare DNS-over-HTTPS:

| Type   | Code | Purpose |
|--------|------|---------|
| A      | 1    | IPv4 address records |
| AAAA   | 28   | IPv6 address records |
| CNAME  | 5    | Canonical name aliases |
| MX     | 15   | Mail exchange servers |
| TXT    | 16   | Text records (SPF, DMARC, DKIM, MTA-STS) |
| NS     | 2    | Name server delegation |
| SOA    | 6    | Start of authority |
| CAA    | 257  | Certificate authority authorization |
| TLSA   | 52   | TLS authentication (DANE) |
| DNSKEY | 48   | DNSSEC public keys |
| DS     | 43   | DNSSEC delegation signer |
| RRSIG  | 46   | DNSSEC resource record signatures |

All queries use the JSON wire format (\`application/dns-json\`) via \`https://cloudflare-dns.com/dns-query\`.
`,
};

/**
 * Handle the MCP resources/list method.
 * Returns all available resource descriptors.
 */
export function handleResourcesList(): { resources: McpResource[] } {
	return { resources: RESOURCES };
}

/**
 * Handle the MCP resources/read method.
 * Returns the content of a specific resource by URI.
 */
export function handleResourcesRead(params: Record<string, unknown>): {
	contents: McpResourceContent[];
} {
	const uri = params.uri;
	if (typeof uri !== 'string') {
		throw new Error('Missing required parameter: uri');
	}
	// Own-property check: a bare index would resolve `constructor` / `toString` / `__proto__`
	// through Object.prototype and serve a non-string as a "resource".
	const content = Object.hasOwn(RESOURCE_CONTENT, uri) ? RESOURCE_CONTENT[uri] : undefined;
	if (!content) {
		throw new JsonRpcClientError(JSON_RPC_ERRORS.RESOURCE_NOT_FOUND, `Resource not found: ${uri}`);
	}
	const resource = RESOURCES.find((r) => r.uri === uri);
	return {
		contents: [
			{
				uri,
				mimeType: resource?.mimeType ?? 'text/plain',
				text: content,
			},
		],
	};
}
