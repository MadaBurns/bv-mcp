// SPDX-License-Identifier: BUSL-1.1

import type { Tier } from '../schemas/primitives';
import { isStrongDistinctSecurityCapability, type McpSecurityCriticalSecretKey } from './security-capabilities';
import type { TlsProbeBinding } from './tls-probe-binding';
import type { ToolName } from '../schemas/tool-definitions';

/**
 * {@link ToolName} plus the `scan` → `scan_domain` alias key some quota maps
 * below carry (see {@link RATE_LIMIT_ALIAS_KEYS}). Kept local to this file:
 * the alias is a rate-limit-lookup convenience, not a real tool name, so it
 * has no place in the TOOL_DEFS-derived ToolName union itself.
 */
type ToolNameOrAlias = ToolName | 'scan';

/**
 * Centralized configuration for domain normalization and validation.
 */
export const BLOCKED_SUFFIXES = [
	'.local',
	'.localhost',
	'.internal',
	'.example',
	'.invalid',
	'.test',
	'.onion',
	'.lan',
	'.home',
	'.corp',
	'.intranet',
	'.home.arpa',
	'.service.arpa',
];
export const BLOCKED_HOSTS = ['localhost', 'localhost.localdomain'];
export const BLOCKED_IP_PATTERNS = [
	/^127\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$/,
	/^10\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$/,
	/^172\.(1[6-9]|2[0-9]|3[01])\.[0-9]{1,3}\.[0-9]{1,3}$/,
	/^192\.168\.[0-9]{1,3}\.[0-9]{1,3}$/,
	/^169\.254\.[0-9]{1,3}\.[0-9]{1,3}$/,
	/^0\.0\.0\.0$/,
	/^::1$/,
	/^fc00:/i,
	/^fd[0-9a-f]{2}:/i,
	/^fe[89ab][0-9a-f]:/i,
];
export const BLOCKED_DNS_REBINDING = ['.nip.io', '.sslip.io', '.xip.io', '.nip.direct'];
export const MAX_DOMAIN_LENGTH = 253;
export const MAX_LABEL_LENGTH = 63;
export const LABEL_REGEX = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/i;

/** Hard limit on incoming JSON-RPC request body size (bytes). */
export const MAX_REQUEST_BODY_BYTES = 10_240;

/**
 * Hard limit on /internal/tools/batch and /internal/tenants/scan body size (bytes).
 *
 * Set to 256 KB so a service-binding caller can submit ~500 domains in a single
 * scan dispatch. Mirrors the existing local constant in `src/internal.ts`
 * (`BATCH_MAX_BODY_BYTES`); promoted here so the Tenant routes share the cap.
 */
export const MAX_INTERNAL_BATCH_BODY_BYTES = 262_144;

/**
 * Hard limit on /internal/tenants/portfolio body size (bytes).
 *
 * Larger than the batch cap because portfolio uploads carry up to 10K domains
 * per request (tenant-Scalable-Architecture-Design.md §4.1). 10K × ~30 chars +
 * JSON framing ≈ 350 KB; 512 KB gives headroom for longer FQDNs without
 * forcing Tenant's portal to chunk uploads.
 */
export const MAX_TENANT_PORTFOLIO_BODY_BYTES = 524_288;

/** Timeout for outbound HTTPS fetches (SSL, MTA-STS policy, etc.). */
export const HTTPS_TIMEOUT_MS = 4_000;

/** Default timeout for DNS-over-HTTPS queries. CF DoH p99 is <500ms. */
export const DNS_TIMEOUT_MS = 3_000;

/** Default number of retry attempts for DNS-over-HTTPS queries. */
export const DNS_RETRIES = 1;

/** Edge cache TTL (seconds) for outbound DoH fetch requests via Cloudflare's cf API. */
export const DOH_EDGE_CACHE_TTL = 300;

/** Timeout (ms) after which a stuck INFLIGHT promise is evicted from the dedup map. */
export const INFLIGHT_CLEANUP_MS = 30_000;

/** Base delay (ms) between DNS retry attempts. Actual delay = base * (attempt+1) + jitter. */
export const DNS_RETRY_BASE_DELAY_MS = 75;

/** Wait (ms) before a lookup refused with HTTP 429 is asked again, when `Retry-After` does not ask for longer. */
export const DNS_REFUSED_RETRY_DELAY_MS = 250;

/**
 * Longest wait (ms) a `Retry-After` can ask for. A refusal that arrives at the end of the 3 s
 * lookup timeout, this wait and a full second try still fit in the 8 s per-check limit.
 */
export const DNS_REFUSED_RETRY_MAX_DELAY_MS = 1_000;

/**
 * Default cap on concurrent outbound DoH fetches within a single `scan_domain`
 * fan-out. The ~19-way category fan-out would otherwise open all DoH
 * connections at once; bounding it smooths tail-latency and eases the Workers
 * subrequest pressure on Free-plan self-hosts WITHOUT changing scan results
 * (it only serialises connection scheduling, never the answers). 12 keeps most
 * of the parallelism while leaving headroom. Override via `SCAN_DNS_CONCURRENCY`.
 */
export const SCAN_DNS_CONCURRENCY = 12;

/**
 * When true, empty DoH answers from the primary resolver are optionally
 * confirmed with a secondary resolver to reduce false negatives.
 */
export const DNS_CONFIRM_WITH_SECONDARY_ON_EMPTY = true;

/** Default cache TTL in seconds. Override via CACHE_TTL_SECONDS env var. */
export const DEFAULT_CACHE_TTL_SECONDS = 300;

/**
 * Parse CACHE_TTL_SECONDS env var, clamping to [60, 3600].
 * Returns DEFAULT_CACHE_TTL_SECONDS when absent or invalid.
 */
export function parseCacheTtl(envValue?: string): number {
	if (!envValue) return DEFAULT_CACHE_TTL_SECONDS;
	const parsed = Number(envValue);
	if (!Number.isFinite(parsed) || parsed < 60) return DEFAULT_CACHE_TTL_SECONDS;
	return Math.min(parsed, 3600);
}

/**
 * Global daily free-tier request ceiling across all unauthenticated IPs.
 * Protects from abuse by capping free usage at a service-wide level.
 * Authenticated requests are exempt.
 */
export const GLOBAL_DAILY_TOOL_LIMIT = 500_000;

/** Per-IP daily cap for unauthenticated callers, beneath the GLOBAL_DAILY_TOOL_LIMIT
 *  ceiling — stops one source consuming a disproportionate share of the global free
 *  budget while staying under the per-minute/hour limits (FIND-02). */
export const FREE_IP_DAILY_LIMIT = 1_000;

/**
 * Sliding-window thresholds for the fuzzing detector. Single source of truth —
 * the audit test in test/audits/fuzzing-config.audit.test.ts asserts these are
 * not duplicated elsewhere.
 *
 * Defaults are deliberately conservative for v1 rollout (×3 the values in
 * docs/plans/2026-05-07-fuzzing-detection-tdd-plan.md) so prod stays silent
 * for one week of baseline collection before lowering.
 */
export const FUZZ_THRESHOLDS = {
	windowSeconds: 60,
	unknown_tool: 30,
	unknown_method: 15,
	zod_arg: 60,
	auth_fail: 90,
} as const;

/**
 * Free-tier daily tool quotas for unauthenticated callers.
 * Tools omitted from this map are governed only by baseline per-IP rate limits.
 */
/** MCP API key tiers with daily scan quotas. Derived from the Zod TierSchema in schemas/primitives. */
export type McpApiKeyTier = Tier;

/**
 * Daily scan limits per API key tier, counted per tool (each tool has its own
 * counter) unless overridden by TIER_TOOL_DAILY_LIMITS. Tools in
 * PER_DOMAIN_QUOTA_TOOLS count each domain. A key's total across all
 * tools is capped separately by TIER_AGGREGATE_DAILY_LIMITS.
 */
export const TIER_DAILY_LIMITS: Record<McpApiKeyTier, number> = {
	free: 50,
	agent: 200,
	developer: 500,
	enterprise: 10_000,
	partner: 100_000,
	owner: Infinity,
};

/**
 * Per-key daily cap on authenticated `tools/call` requests summed across ALL
 * tools, enforced in addition to the per-tool limits above (which stay). Without
 * it a key's real ceiling is its per-tool limit times every tool it can call
 * (developer: roughly 1.41M calls/month). Counted on the synthetic
 * AGGREGATE_QUOTA_COUNTER keyed by the same principal as the per-tool counters,
 * consumed only after the per-tool check allows and the session and concurrency
 * gates pass. `Infinity` = no aggregate cap
 * (per-tool limits only) and never touches a counter. Unauthenticated callers
 * are governed by FREE_IP_DAILY_LIMIT instead and never reach this cap.
 *
 * There is no per-contract override carrier yet: raising one enterprise key
 * means changing this table.
 *
 * The partner total sits below the partner per-tool caps for scan_domain (2.5M)
 * and the 500k checks, so on `/mcp` the total is what binds. The per-tool caps
 * stay as they were: raising this one number opens them again for a contract
 * that needs a multi-million-domain run on a partner key. `/internal/*` calls
 * have no daily counter, and the tenant scan path has its own; neither touches
 * this one.
 */
export const TIER_AGGREGATE_DAILY_LIMITS: Record<McpApiKeyTier, number> = {
	free: Infinity,
	agent: 2_000,
	developer: 5_000,
	enterprise: 50_000,
	partner: 100_000,
	owner: Infinity,
};

/**
 * Synthetic tool name for the aggregate per-key counter (see TIER_AGGREGATE_DAILY_LIMITS).
 * Reserved: executeMcpRequest answers a client-supplied tool `name` equal to this with
 * the unknown-tool result before any quota is consumed.
 */
export const AGGREGATE_QUOTA_COUNTER = '__all_tools__';

/**
 * Tools that run one full scan for each domain in a list. One call to them counts as one request PER DOMAIN
 * on both daily counters of an authenticated key (see dailyQuotaUnits in src/mcp/quota-units.ts); otherwise
 * a batch of 10 would buy ten scans for one request. A new tool that takes a `domains` list must join this
 * set or the exemptions in test/per-domain-quota.spec.ts.
 */
export const PER_DOMAIN_QUOTA_TOOLS: ReadonlySet<string> = new Set<ToolName>([
	'batch_scan',
	'batch_scan_start',
	'compare_domains',
	'prioritize_portfolio_leads',
]);

/** Most domains one prioritize_portfolio_leads call scans; also what a `brand` call counts as, since its domains are not known up front. */
export const PORTFOLIO_LEAD_BUDGET = 10;

/**
 * Per-tool daily limit overrides for specific tiers.
 * When a tier+tool combo exists here, it takes precedence over the flat TIER_DAILY_LIMITS value.
 *
 * Note on brand_audit_* daily caps: partner=200, enterprise=500 is intentional
 * even though partner > enterprise in the generic TIER_DAILY_LIMITS hierarchy.
 * Brand audits are multi-minute operations metered on a MONTHLY budget
 * (BRAND_AUDIT_QUOTAS: partner=200/month, enterprise=500/month). The daily
 * cap mirrors the monthly budget so a customer can't burn their entire
 * monthly quota in one day — the daily ≤ monthly invariant matters more
 * than the cross-tier daily ordering for these specific tools.
 */
export const TIER_TOOL_DAILY_LIMITS: Partial<Record<McpApiKeyTier, Record<string, number>>> = {
	partner: {
		// People-centric OSINT needs enterprise: a zero here refuses the call before any quota is spent.
		osint_investigate_username_start: 0,
		osint_investigate_email_start: 0,
		// Metadata returns before metering; explicit inventory decision, not a quota operation.
		get_access_context: Infinity,
		scan_domain: 2_500_000,
		scan: 2_500_000,
		compare_baseline: 100_000,
		check_spf: 500_000,
		check_dmarc: 500_000,
		check_dkim: 500_000,
		check_mx: 500_000,
		check_ns: 500_000,
		check_ssl: 500_000,
		check_dnssec: 500_000,
		check_mta_sts: 500_000,
		check_caa: 500_000,
		check_bimi: 500_000,
		check_tlsrpt: 500_000,
		check_lookalikes: 50_000,
		check_shadow_domains: 50_000,
		check_txt_hygiene: 500_000,
		check_http_security: 500_000,
		check_dane: 500_000,
		check_ptr: 500_000,
		check_mx_reputation: 50_000,
		check_srv: 500_000,
		check_zone_hygiene: 500_000,
		check_subdomailing: 500_000,
		explain_finding: 500_000,
		discover_brand_domains: 50_000,
		brand_audit_single: 200,
		brand_audit_batch_start: 200,
		brand_audit_status: 10_000,
		brand_audit_get_report: 10_000,
		list_brand_audit_watches: 100,
		register_brand_audit_watch: 100,
		delete_brand_audit_watch: 100,
		query_signins: 2_000,
		query_ual: 2_000,
		get_ca_policies: 2_000,
		assess_coverage: 2_000,
	} satisfies Partial<Record<ToolNameOrAlias, number>>,
	developer: {
		// People-centric OSINT needs enterprise: a zero here refuses the call before any quota is spent.
		osint_investigate_username_start: 0,
		osint_investigate_email_start: 0,
		brand_audit_single: 50,
		brand_audit_batch_start: 50,
		brand_audit_status: 5_000,
		brand_audit_get_report: 5_000,
		list_brand_audit_watches: 20,
		register_brand_audit_watch: 20,
		delete_brand_audit_watch: 20,
		query_signins: 100,
		query_ual: 100,
		get_ca_policies: 100,
		assess_coverage: 100,
	} satisfies Partial<Record<ToolNameOrAlias, number>>,
	enterprise: {
		brand_audit_single: 500,
		brand_audit_batch_start: 500,
		brand_audit_status: 25_000,
		brand_audit_get_report: 25_000,
		list_brand_audit_watches: 100,
		register_brand_audit_watch: 100,
		delete_brand_audit_watch: 100,
		query_signins: 2_000,
		query_ual: 2_000,
		get_ca_policies: 2_000,
		assess_coverage: 2_000,
	} satisfies Partial<Record<ToolNameOrAlias, number>>,
	agent: {
		discover_subdomains: 0,
		list_certificates_issued: 0,
		correlate_certificates: 0,
		simulate_attack_paths: 0,
		check_fast_flux: 0,
		map_supply_chain: 0,
		check_lookalikes: 0,
		check_shadow_domains: 0,
		scan_buckets_start: 0,
		osint_investigate_domain_start: 0,
		osint_investigate_infrastructure_start: 0,
		osint_investigate_supply_chain_start: 0,
		osint_investigate_username_start: 0,
		osint_investigate_email_start: 0,
		check_realtime_threat_feed: 0,
		batch_scan: 0,
		batch_scan_start: 0,
		batch_scan_status: 0,
		batch_scan_findings: 0,
		count_cohort_fields: 0,
		compare_domains: 0,
		discover_brand_domains: 0,
		discover_brand_domains_start: 0,
		brand_audit_single: 0,
		brand_audit_batch_start: 0,
		brand_audit_status: 0,
		brand_audit_get_report: 0,
		register_brand_audit_watch: 0,
		delete_brand_audit_watch: 0,
		list_brand_audit_watches: 0,
		prioritize_portfolio_leads: 0,
		query_signins: 0,
		query_ual: 0,
		get_ca_policies: 0,
		assess_coverage: 0,
	} satisfies Partial<Record<ToolNameOrAlias, number>>,
	free: {
		discover_subdomains: 0,
		list_certificates_issued: 0,
		correlate_certificates: 0,
		simulate_attack_paths: 0,
		check_fast_flux: 0,
		map_supply_chain: 0,
		check_lookalikes: 0,
		check_shadow_domains: 0,
		scan_buckets_start: 0,
		osint_investigate_domain_start: 0,
		osint_investigate_infrastructure_start: 0,
		osint_investigate_supply_chain_start: 0,
		osint_investigate_username_start: 0,
		osint_investigate_email_start: 0,
		check_realtime_threat_feed: 0,
		batch_scan: 0,
		batch_scan_start: 0,
		batch_scan_status: 0,
		batch_scan_findings: 0,
		count_cohort_fields: 0,
		compare_domains: 0,
		discover_brand_domains: 0,
		discover_brand_domains_start: 0,
		brand_audit_single: 0,
		brand_audit_batch_start: 0,
		register_brand_audit_watch: 0,
		delete_brand_audit_watch: 0,
		list_brand_audit_watches: 0,
		prioritize_portfolio_leads: 0,
		query_signins: 0,
		query_ual: 0,
		get_ca_policies: 0,
		assess_coverage: 0,
	} satisfies Partial<Record<ToolNameOrAlias, number>>,
};

export const FREE_TOOL_DAILY_LIMITS: Record<string, number> = {
	scan_domain: 25,
	scan: 25,
	batch_scan: 0,
	batch_scan_start: 0,
	batch_scan_status: 0,
	batch_scan_findings: 0,
	count_cohort_fields: 0,
	compare_domains: 0,
	check_spf: 25,
	check_dmarc: 25,
	check_dkim: 25,
	check_mx: 25,
	check_ns: 25,
	check_ssl: 25,
	check_dnssec: 25,
	check_mta_sts: 25,
	check_caa: 25,
	check_bimi: 25,
	check_tlsrpt: 25,
	check_lookalikes: 0,
	explain_finding: 50,
	compare_baseline: 10,
	check_shadow_domains: 0,
	check_txt_hygiene: 25,
	check_http_security: 25,
	check_dane: 25,
	check_ptr: 25,
	check_dane_https: 25,
	check_svcb_https: 25,
	check_mx_reputation: 5,
	check_srv: 25,
	check_zone_hygiene: 25,
	check_subdomailing: 25,
	generate: 10,
	get_domain_rank: 10,
	get_benchmark: 10,
	get_provider_insights: 10,
	assess_spoofability: 10,
	check_resolver_consistency: 10,
	map_supply_chain: 0,
	analyze_drift: 5,
	validate_fix: 25,
	resolve_spf_chain: 15,
	discover_subdomains: 0,
	list_certificates_issued: 0,
	correlate_certificates: 0,
	map_compliance: 5,
	// Same cost class as map_compliance: one cached scan, then local evaluation.
	sge_quickscan: 5,
	// map_registrar_products is INTERNAL_ONLY_TOOLS — not public-callable, so it carries
	// no public free-tier quota (tool-quota-coverage audit exempts internal-only tools).
	prioritize_portfolio_leads: 0,
	simulate_attack_paths: 0,
	check_rbl: 5,
	cymru_asn: 5,
	rdap_lookup: 5,
	check_nsec_walkability: 10,
	check_dnssec_chain: 10,
	check_agent_discovery: 10,
	// Fans out to up to 50 linked hosts, the npm/PyPI registries and OSV per call.
	check_llms_txt: 10,
	check_dnskey_strength: 25,
	check_fast_flux: 0,
	check_subdomain_takeover: 25,
	check_authoritative_dns_infra: 25,
	check_root_server_set: 25,
	discover_brand_domains: 0,
	discover_brand_domains_start: 0,
	discover_brand_domains_status: 0,
	discover_brand_domains_findings: 0,
	brand_audit_single: 0,
	brand_audit_batch_start: 0,
	brand_audit_status: 0,
	brand_audit_get_report: 0,
	list_brand_audit_watches: 0,
	register_brand_audit_watch: 0,
	delete_brand_audit_watch: 0,
	scan_buckets_start: 0,
	scan_buckets_status: 25,
	scan_buckets_findings: 25,
	osint_investigate_domain_start: 0,
	osint_investigate_infrastructure_start: 0,
	osint_investigate_supply_chain_start: 0,
	osint_investigate_username_start: 0,
	osint_investigate_email_start: 0,
	osint_investigation_status: 25,
	osint_investigation_report: 25,
	query_signins: 0,
	query_ual: 0,
	get_ca_policies: 0,
	assess_coverage: 0,
} satisfies Partial<Record<ToolNameOrAlias, number>>;

/** Free-tier daily cap on cache-bypassing (force_refresh) requests. Far below the
 *  per-tool quota so cache-busting cannot amplify backend load (FIND-06). */
export const FORCE_REFRESH_DAILY_LIMIT = 5;

/**
 * Free-tier daily cap for a tool, or undefined when it has none. Own-key lookup: a bare index
 * resolves `constructor` / `__proto__` through Object.prototype to a function that reads as an
 * unlimited quota with garbage x-quota-* headers.
 */
export function freeToolDailyLimit(toolName: string): number | undefined {
	return Object.hasOwn(FREE_TOOL_DAILY_LIMITS, toolName) ? FREE_TOOL_DAILY_LIMITS[toolName] : undefined;
}

/**
 * Tools gated to paid tiers (developer and above). Pinned to 0 in
 * FREE_TOOL_DAILY_LIMITS, TIER_TOOL_DAILY_LIMITS.free, and
 * TIER_TOOL_DAILY_LIMITS.agent so unauthenticated, free-tier-key, and
 * agent-tier callers are blocked; developer+ keep access via the flat
 * TIER_DAILY_LIMITS fallback. Single source of truth for the "upgrade required"
 * 403 branch in src/mcp/execute.ts. Audited by gated-tools-ssot.audit.test.ts.
 */
export const GATED_PAID_ONLY_TOOLS: ReadonlySet<string> = new Set<ToolName>([
	// offensive recon / job creators
	'discover_subdomains',
	'list_certificates_issued',
	'correlate_certificates',
	'simulate_attack_paths',
	'check_fast_flux',
	'map_supply_chain',
	'check_lookalikes',
	'check_shadow_domains',
	'scan_buckets_start',
	'osint_investigate_domain_start',
	'osint_investigate_infrastructure_start',
	'osint_investigate_supply_chain_start',
	'osint_investigate_username_start',
	'osint_investigate_email_start',
	'check_realtime_threat_feed',
	// multi-domain tools (any multi-domain tool is paid)
	'batch_scan',
	'batch_scan_start',
	'batch_scan_status',
	'batch_scan_findings',
	'count_cohort_fields',
	'compare_domains',
	'prioritize_portfolio_leads',
	// already paid-only; folded in for a consistent upgrade message
	'discover_brand_domains',
	'discover_brand_domains_start',
	'brand_audit_single',
	'brand_audit_batch_start',
	'register_brand_audit_watch',
	'delete_brand_audit_watch',
	'list_brand_audit_watches',
	// Registered identity_secops tools (three Graph-backed + deprecated tombstone)
	'query_signins',
	'query_ual',
	'get_ca_policies',
	'assess_coverage',
]);

/** True when a tool is gated to paid tiers (developer+). */
export function isGatedPaidOnlyTool(toolName: string): boolean {
	return GATED_PAID_ONLY_TOOLS.has(toolName);
}

/**
 * Tools removed from the PUBLIC `/mcp` surface but still registered in
 * TOOL_DEFS/TOOLS so they remain callable over the internal path
 * (`/internal/tools/*` → handleToolsCall) and usable internally by other tools
 * (e.g. `prioritize_portfolio_leads` calls the map_registrar_products FUNCTION directly).
 *
 * Enforcement (public path only, in src/mcp/execute.ts): a public `tools/call`
 * for a member short-circuits and returns the SAME unknown-tool result a
 * nonexistent tool name produces — no existence leak, no 403/UPGRADE_REQUIRED.
 * The public `tools/list` (handlers/tools.ts) filters these out. The internal
 * path (src/internal.ts) bypasses executeMcpRequest entirely and is unaffected.
 *
 * Members carry NO FREE_TOOL_DAILY_LIMITS entry (they are not public-callable);
 * the tool-quota-coverage audit exempts them.
 */
export const INTERNAL_ONLY_TOOLS: ReadonlySet<string> = new Set<ToolName>([
	'map_registrar_products',

	// ── identity_secops (M365 client-tenant surface) ──────────────────────────
	// Withdrawn from the public catalog alongside the 3.62.0 fail-closed kill
	// switch (isM365TenantReadEnabled). With tenant reads disabled the three active
	// tools answer `{ ok: false, unprovisioned: true }`; deprecated `query_ual`
	// returns its tombstone error independently. Advertising any of them in
	// tools/list would expose a capability that is not publicly available.
	//
	// They stay registered in TOOL_DEFS deliberately: the auth gate
	// (AUTH_REQUIRED_TOOLS), the registry Layer-2 no-principal hard reject and
	// the M365 seam contracts are all DERIVED from the registry, so deleting the
	// entries would delete those tripwires with them. Re-listing is the exact
	// inverse of this edit — drop the four names here and set
	// M365_TENANT_READS_ENABLED = "true".
	'query_signins',
	'query_ual',
	'get_ca_policies',
	'assess_coverage',

	// ── realtime threat feed ──────────────────────────────────────────────────
	// Withdrawn from the public catalog while the recon backend does not serve the
	// lookup route. It stays registered for the internal path. To list it again:
	// drop this name, restore `check_realtime_threat_feed: 0` in
	// FREE_TOOL_DAILY_LIMITS, then run `npm run generate:tool-surface` and add it
	// back to the README tool list.
	'check_realtime_threat_feed',
]);

/** True when a tool is internal-only (hidden from + rejected on the public /mcp surface). */
export function isInternalOnlyTool(toolName: string): boolean {
	return INTERNAL_ONLY_TOOLS.has(toolName);
}

/**
 * Curated read-only tool set the bv-web agent-chat caller may invoke over the
 * internal path. Second, independent gate behind bv-web's own gateway allowlist
 * (defense-in-depth across the trust boundary). All members are passive/read-only;
 * the agent-tool-allowlist audit pins the exact set and the read-only invariant.
 * See docs/design/agent-chat-tool-allowlist.md.
 * Names are canonical TOOL_DEFS names. The `scan` → `scan_domain` alias must be
 * normalized BEFORE calling isAgentAllowedTool() (same ordering as the gated-tool
 * check relative to normalizeToolName).
 */
export const AGENT_ALLOWED_TOOLS: ReadonlySet<string> = new Set<ToolName>([
	'scan_domain',
	'check_spf',
	'check_dkim',
	'check_dmarc',
	'check_dnssec',
	'check_ssl',
	'check_mx',
	'check_mta_sts',
	'check_caa',
	'check_http_security',
	'explain_finding',
	'compare_baseline',
	'get_benchmark',
]);

/** Lowercase header name carrying the internal caller identity. */
export const AGENT_CALLER_HEADER = 'x-bv-caller';

/** Value of AGENT_CALLER_HEADER that identifies the bv-web agent-chat path. */
export const AGENT_CALLER_VALUE = 'agent-chat';

/** True when the request carries the agent-chat caller assertion. */
export function isAgentCaller(headerValue: string | null | undefined): boolean {
	return headerValue === AGENT_CALLER_VALUE;
}

/** True when `toolName` is in the agent-chat allowlist. */
export function isAgentAllowedTool(toolName: string): boolean {
	return AGENT_ALLOWED_TOOLS.has(toolName);
}

/**
 * The established `self_serve` wire value directs callers to the same Developer
 * request form as the website. BlackVeil provisions access after the request.
 * Creating an account or starting a monitoring trial does not enable MCP.
 * PUBLIC-SURFACE: operator-owned copy.
 */
export const UPGRADE_SELF_SERVE_URL = 'https://www.blackveilsecurity.com/contact?service=mcp-developer';

/**
 * Sales/contact URL — the upgrade destination for enumerating recon/OSINT tools
 * that we do NOT want a self-serve free→paid flow to unlock without a vetted
 * conversation (abuse surface). PUBLIC-SURFACE: operator-owned copy.
 */
export const UPGRADE_SALES_URL = 'https://blackveilsecurity.com/contact';

/**
 * Exit-door channel partition of {@link GATED_PAID_ONLY_TOOLS}.
 *
 * `SELF_SERVE_UPGRADE_TOOLS` — the subset that can use the Developer
 * request form. Everything else in the gated set is an
 * enumerating recon/OSINT/brand-discovery tool whose upgrade path must go through
 * sales (vetting), NOT a one-click self-serve unlock. This is the "enumerable
 * access is never gated by plan tier alone" invariant expressed at the upgrade
 * boundary: money alone does not open the enumeration surface.
 *
 * `ENUMERABLE_RECON_UPGRADE_TOOLS` is DERIVED (gated − self-serve) so the two sets
 * are a guaranteed partition of the gated set — no hand-maintained second list to
 * drift. The `upgrade-channel-ssot` audit pins the partition + a name-pattern
 * tripwire that blocks an enumerator from silently joining the self-serve set.
 */
export const SELF_SERVE_UPGRADE_TOOLS: ReadonlySet<string> = new Set<ToolName>(['batch_scan', 'compare_domains']);

/** Derived: the gated tools whose upgrade path routes to SALES (all non-self-serve gated tools). */
export const ENUMERABLE_RECON_UPGRADE_TOOLS: ReadonlySet<string> = new Set<string>(
	[...GATED_PAID_ONLY_TOOLS].filter((tool) => !SELF_SERVE_UPGRADE_TOOLS.has(tool)),
);

/** Upgrade channels retain their wire names for Developer requests and vetted sales. */
export type UpgradeChannel = 'self_serve' | 'sales';

/**
 * Resolve the upgrade channel for a paywalled tool.
 *
 * DEFAULT-SALES: an unknown/new gated tool routes to sales (the safe default —
 * we never auto-open a new enumeration surface to self-serve). A tool is
 * self-serve ONLY when it is explicitly in {@link SELF_SERVE_UPGRADE_TOOLS}, OR
 * when the block is a pure volume limit (`isVolume429` — the caller exhausted a
 * free daily quota on a tool they CAN already reach, so self-serve is correct).
 */
export function resolveUpgradeChannel(toolName: string, isVolume429 = false): UpgradeChannel {
	if (isVolume429 || SELF_SERVE_UPGRADE_TOOLS.has(toolName)) return 'self_serve';
	return 'sales';
}

/** Lowest paid tier that a paywalled tool can ask for. */
export type RequiredPaidTier = 'developer' | 'enterprise';

/** Read from the tier limits: a tool pinned to 0 for developer needs enterprise. */
export function requiredPaidTier(toolName: string): RequiredPaidTier {
	return tierToolDailyLimit('developer', toolName) === 0 ? 'enterprise' : 'developer';
}

/** Structured upgrade affordance attached to a paywalled JSON-RPC error's `data`. */
export interface UpgradeData {
	channel: UpgradeChannel;
	url: string;
	tool: string;
	tier_required: RequiredPaidTier;
	/**
	 * Ready-to-display call-to-action, co-located with the structured affordance so
	 * a programmatic client can render an actionable upgrade prompt WITHOUT parsing
	 * the top-level prose `error.message`. Names the gated tool; self-serve copy also
	 * names the minimum tier. PUBLIC-SURFACE, operator-owned copy — price-free and
	 * plan-name-free by design (see the operator note below); the destination URL
	 * lives in `url`, not the string.
	 */
	cta: string;
}

/**
 * Build the human-readable CTA for a paywalled response.
 *
 * OPERATOR NOTE (public-surface copy): intentionally neutral — it names only the
 * gated tool and the existing `developer` tier, and carries NO price, plan name, or
 * marketing headline (the operator owns those; the destination URL is in `url`).
 * Edit this copy or route it through an env-configured string if the operator wants
 * different wording.
 */
function buildUpgradeCta(toolName: string, channel: UpgradeChannel, volumeLimit?: string): string {
	// A volume 429 means the caller hit a free daily quota on a tool they can already reach:
	// there is nothing to "unlock", so name the limit and say a higher tier raises it.
	if (volumeLimit !== undefined) return `Daily ${volumeLimit} limit reached. A higher tier raises it.`;
	return channel === 'self_serve'
		? `Upgrade to the developer tier to unlock ${toolName}.`
		: `Contact us to enable ${toolName} on a vetted ${requiredPaidTier(toolName) === 'enterprise' ? 'enterprise ' : ''}plan.`;
}

/** Build the `data.upgrade` envelope for a paywalled (403) response. */
export function buildUpgradeData(toolName: string, isVolume429 = false, volumeLimitLabel = 'free-tier'): { upgrade: UpgradeData } {
	const channel = resolveUpgradeChannel(toolName, isVolume429);
	return {
		upgrade: {
			channel,
			url: channel === 'self_serve' ? UPGRADE_SELF_SERVE_URL : UPGRADE_SALES_URL,
			tool: toolName,
			tier_required: requiredPaidTier(toolName),
			cta: buildUpgradeCta(toolName, channel, isVolume429 ? volumeLimitLabel : undefined),
		},
	};
}

// ---------------------------------------------------------------------------
// Contract-flag gate (D2 — INERT scaffold; default OFF)
// ---------------------------------------------------------------------------
//
// The enumeration/recon surface must never be unlocked by a paid TIER alone —
// "money alone never opens the enumeration surface" (see the upgrade-channel
// partition above). Today a `developer` claim unlocks the WHOLE gated set, which
// at a $49 self-serve price would sell 500/day of `discover_subdomains` +
// `map_supply_chain` for one cheap seat (the canonical hole). The carve-out
// (D2): the ENUMERABLE_RECON tools move behind an explicit per-contract
// entitlement — a `contractFlag` JWT claim — NOT granted by any self-serve plan.
//
// This gate is the bv-mcp half. It is INERT until `ENFORCE_CONTRACT_FLAG_GATE`
// is set true AND bv-web-prod is emitting the `contractFlag` claim (the D2
// sequence: D1 exit-door → carve-out gate → flip Stripe price). Default OFF means
// a true no-op — a `developer` caller keeps unlocking the gated set exactly as
// today until the operator activates it together with the bv-web-prod carve-out.

/** Tools that require an explicit contract-flag entitlement once the gate is ON (= the enumerable-recon set). */
export const CONTRACT_FLAGGED_TOOLS: ReadonlySet<string> = ENUMERABLE_RECON_UPGRADE_TOOLS;

/** True when `toolName` needs a contract-flag claim (gate-independent membership test). */
export function isContractFlaggedTool(toolName: string): boolean {
	return CONTRACT_FLAGGED_TOOLS.has(toolName);
}

/**
 * Tiers that bypass the contract-flag gate. ONLY `owner` (the operator's own
 * credential) — for every other tier the flag IS the enumeration entitlement,
 * granted per-contract by bv-web-prod, never implied by the tier. (Reconcile this
 * with bv-web-prod's claim emission when activating: if paid enterprise/partner
 * contracts are meant to carry enumeration unconditionally, they must set
 * `contractFlag`, not be bypassed here.)
 */
export const CONTRACT_FLAG_BYPASS_TIERS: ReadonlySet<string> = new Set<string>(['owner']);

/** Resolve whether the contract-flag gate is active from the `ENFORCE_CONTRACT_FLAG_GATE` env var (default OFF). */
export function isContractFlagGateEnabled(envValue: string | undefined): boolean {
	return envValue === 'true';
}

/**
 * Pure decision: should this authenticated call be blocked for lacking a
 * contract-flag entitlement? Blocks iff the gate is ON, the tool is
 * contract-flagged, the caller's tier does not bypass, and no contract-flag claim
 * is present. Off/bypass/flagged-caller/non-flagged-tool all fall through to
 * allow — so with the gate OFF this is always `false` (no behavior change).
 */
export function contractFlagBlocks(args: { gateEnabled: boolean; tier: string; tool: string; hasContractFlag: boolean }): boolean {
	const { gateEnabled, tier, tool, hasContractFlag } = args;
	if (!gateEnabled) return false;
	if (hasContractFlag) return false;
	if (CONTRACT_FLAG_BYPASS_TIERS.has(tier)) return false;
	return isContractFlaggedTool(tool);
}

/**
 * Per-IP daily cap on the number of DISTINCT domains an unauthenticated caller
 * may scan (across domain-bearing tools). Speed-bump against mass/3rd-party
 * scanning of the still-free hygiene tools. Best-effort (KV, fail-open).
 *
 * Provisional conservative default. Re-tune from telemetry — set above the legit
 * P99 distinct-domains/day per unauthenticated IP.
 */
export const FREE_DISTINCT_DOMAIN_DAILY_LIMIT = 12;

/**
 * Registered identity_secops tools. Three forward to bv-web's internal M365
 * proxy carrying the trusted internal bearer; deprecated `query_ual` remains in
 * the same fail-closed gate as a compatibility/security tripwire. An
 * UNAUTHENTICATED caller must never reach any member — the public `/mcp` gate
 * in src/mcp/execute.ts rejects an unauthenticated tools/call with HTTP 401 BEFORE dispatch
 * (see isAuthRequiredTool), and the registry execute path (handlers/tools.ts)
 * additionally hard-rejects when no verified, discriminated M365 identity is
 * present. Free and agent API-key tiers are pinned to 0 in
 * TIER_TOOL_DAILY_LIMITS and the paid tiers have explicit per-principal caps to
 * bound Microsoft Graph cost. Single source of truth for both gates.
 */
export const AUTH_REQUIRED_TOOLS: ReadonlySet<string> = new Set<ToolName>([
	'query_signins',
	'query_ual',
	'get_ca_policies',
	'assess_coverage',
]);

/** True when a tool requires an authenticated principal (cannot be called anonymously). */
export function isAuthRequiredTool(toolName: string): boolean {
	return AUTH_REQUIRED_TOOLS.has(toolName);
}

/**
 * Effective per-tool daily quota for a tier: the per-tool override when one
 * exists, else the flat tier limit. Exported so the quota path and the policy
 * chokepoint below read the SAME number — a divergence here is how a tool ends
 * up gated by one and not the other.
 */
export function tierToolDailyLimit(tier: McpApiKeyTier, toolName: string): number {
	// Own-key lookups: a bare index resolves `constructor` / `__proto__` through Object.prototype
	// to a function, which then reads as an unlimited, garbage-headered quota.
	const perTool = TIER_TOOL_DAILY_LIMITS[tier];
	return perTool && Object.hasOwn(perTool, toolName) ? perTool[toolName] : TIER_DAILY_LIMITS[tier];
}

/** Entry-point surface a `tools/call` arrived on. */
export type ToolPolicySurface = 'public' | 'internal';

/** Per-tool policy denial reasons, listed in evaluation precedence order. */
export type ToolPolicyBlock = 'internal_only' | 'auth_required' | 'paid_only' | 'contract_flag';

/** Verdict of {@link evaluateToolPolicy}. */
export type ToolPolicyDecision = { allowed: true } | { allowed: false; block: ToolPolicyBlock };

/** Inputs to {@link evaluateToolPolicy}. */
export type ToolPolicyInput = {
	surface: ToolPolicySurface;
	/** Canonical tool name — normalize the `scan` alias BEFORE calling. */
	tool: string;
	/**
	 * `public`: the caller presented a verified API key / OAuth token.
	 * `internal`: the caller presented one of the internal door's capability
	 * keys (false when `REQUIRE_INTERNAL_AUTH=false` left only the network guard).
	 */
	authenticated: boolean;
	/** Resolved tier, or null when there is no principal (unauthenticated public caller). */
	tier: McpApiKeyTier | null;
	/**
	 * `internal` surface only: this principal carries the operator's full internal
	 * tool authority (the bv-web capability, or the operator's explicit
	 * network-guard-only opt-out). Lower-trust internal principals (tenant
	 * delegation, ops cleanup, DMARC enrichment) leave it false and are policed by
	 * the tier rules below in addition to their own tool allowlists.
	 */
	fullInternalAuthority?: boolean;
	hasContractFlag?: boolean;
	contractFlagGateEnabled?: boolean;
};

const TOOL_POLICY_ALLOWED: ToolPolicyDecision = { allowed: true };

/**
 * THE per-tool policy chokepoint. Every entry point that reaches tool dispatch
 * asks this ONE function whether the call is permitted, so the four gates
 * ({@link INTERNAL_ONLY_TOOLS}, {@link AUTH_REQUIRED_TOOLS},
 * {@link GATED_PAID_ONLY_TOOLS}, {@link contractFlagBlocks}) cannot fork per
 * surface again — which is exactly how `/internal/tools/*` came to bypass all
 * four while `/mcp` enforced them (the two entry points each re-implemented the
 * decision, and only one of them was ever updated).
 *
 * Callers keep their own response shapes: the public path answers in JSON-RPC
 * (unknown-tool / 401 / 403-upgrade), the internal door in its flat
 * `{ error }` envelope. Only the DECISION is shared.
 *
 * Per-surface dispositions, stated once so neither surface has to guess:
 *
 * - **internal-only** — blocked on `public` (the tool is withdrawn from that
 *   catalog); ALLOWED on `internal`, because "callable over the internal path"
 *   is the definition of {@link INTERNAL_ONLY_TOOLS}, not an oversight.
 * - **auth-required** — blocked for an unauthenticated public caller. On the
 *   internal door these are the M365 client-tenant reads that forward the
 *   trusted internal bearer to bv-web, so only a full-authority principal
 *   holding a real capability key may reach them: the network-guard-only
 *   opt-out is not sufficient. `handlers/tools.ts` still hard-rejects without a
 *   verified M365 identity underneath this.
 * - **paid-only** — blocked for an unauthenticated public caller, and for any
 *   principal whose tier pins the tool to a zero daily quota (free/agent).
 *   A full-authority internal principal is first-party, not a commercial tier,
 *   and passes.
 * - **contract-flag** — the D2 enumeration entitlement. INERT unless the
 *   operator sets `ENFORCE_CONTRACT_FLAG_GATE`; `owner` bypasses.
 */
export function evaluateToolPolicy(input: ToolPolicyInput): ToolPolicyDecision {
	if (!input.tool) return TOOL_POLICY_ALLOWED;
	const fullInternalAuthority = input.surface === 'internal' && input.fullInternalAuthority === true;

	// Precedence is the ORDER of TOOL_POLICY_GATES: the first gate that blocks answers.
	for (const gate of TOOL_POLICY_GATES) {
		const block = gate(input, fullInternalAuthority);
		if (block) return { allowed: false, block };
	}
	return TOOL_POLICY_ALLOWED;
}

type ToolPolicyGate = (input: ToolPolicyInput, fullInternalAuthority: boolean) => ToolPolicyBlock | null;

/** Withdrawn from the public catalog; callable over the internal door by definition. */
const internalOnlyGate: ToolPolicyGate = ({ surface, tool }) => (isInternalOnlyTool(tool) && surface === 'public' ? 'internal_only' : null);

/** Public: any authenticated caller. Internal: only an authenticated full-authority principal. */
const authRequiredGate: ToolPolicyGate = ({ surface, tool, authenticated }, fullInternalAuthority) => {
	if (!isAuthRequiredTool(tool)) return null;
	const denied = surface === 'public' ? !authenticated : !authenticated || !fullInternalAuthority;
	return denied ? 'auth_required' : null;
};

/** A full-authority internal principal is first-party; everyone else needs a non-zero quota tier. */
const paidOnlyGate: ToolPolicyGate = ({ tool, tier }, fullInternalAuthority) => {
	if (!isGatedPaidOnlyTool(tool) || fullInternalAuthority) return null;
	return tier === null || tierToolDailyLimit(tier, tool) === 0 ? 'paid_only' : null;
};

/** D2 enumeration entitlement: inert unless the operator turns the gate on; needs a resolved tier. */
const contractFlagGate: ToolPolicyGate = (input) =>
	input.tier !== null &&
	contractFlagBlocks({
		gateEnabled: input.contractFlagGateEnabled === true,
		tier: input.tier,
		tool: input.tool,
		hasContractFlag: input.hasContractFlag === true,
	})
		? 'contract_flag'
		: null;

/** Evaluation order: internal-only, auth-required, paid-only, contract-flag. Do not reorder. */
const TOOL_POLICY_GATES: readonly ToolPolicyGate[] = [internalOnlyGate, authRequiredGate, paidOnlyGate, contractFlagGate];

/**
 * Kill switch for the three active M365 CLIENT-TENANT read tools.
 *
 * These three are the ONLY tools whose data path requires authenticating into a
 * CUSTOMER's Microsoft 365 / Entra tenant. bv-mcp itself holds no tenant
 * credential — it forwards over the `BV_WEB` service binding carrying a
 * dedicated least-privilege M365 bearer, and bv-web-prod exchanges an owner-consented,
 * encrypted OAuth token for a Microsoft Graph read.
 *
 * DEFAULT: DISABLED (fail-closed). Absent/any-other value ⇒ no tenant read is
 * possible on ANY path (public `/mcp`, `/internal/tools/*`, service binding),
 * because the binding and its bearer are never wired into the runtime options.
 * Only the exact string `'true'` re-enables it.
 *
 * Degradation is the EXISTING, documented fail-soft: `callM365Proxy` receives
 * no proxy and returns `{ ok: false, unprovisioned: true }`, exactly as on a
 * BSL self-host where `BV_WEB` is unbound. No new response shape, no new error
 * class, and every auth/quota gate around these tools stays in force — this
 * removes the capability, it does not weaken a control. Deprecated `query_ual`
 * is an independent local tombstone and never receives these bindings.
 *
 * Re-enable with `M365_TENANT_READS_ENABLED = "true"` as a Worker var.
 */
export function isM365TenantReadEnabled(env: { M365_TENANT_READS_ENABLED?: string }): boolean {
	return env.M365_TENANT_READS_ENABLED === 'true';
}

/**
 * Runtime-option fragment wiring the M365 proxy, or `{}` when tenant reads are
 * disabled. Spread at every call site so the binding and the internal bearer
 * are dropped together — wiring one without the other is the dangerous state.
 */
export function m365ProxyBindings(
	env: Partial<Record<McpSecurityCriticalSecretKey, unknown>> & {
		BV_WEB?: Fetcher;
		BV_MCP_M365_KEY?: string;
		M365_TENANT_READS_ENABLED?: string;
	},
): {
	m365Proxy?: Fetcher;
	m365ProxyAuthToken?: string;
} {
	if (!isM365TenantReadEnabled(env) || !env.BV_WEB || !isStrongDistinctSecurityCapability(env, 'BV_MCP_M365_KEY')) {
		return {};
	}
	return { m365Proxy: env.BV_WEB, m365ProxyAuthToken: env.BV_MCP_M365_KEY }; // gitleaks:allow -- runtime binding, not a literal.
}

/** Wire the external TLS probe only with a strong, globally distinct bearer. */
export function tlsProbeBindings(
	env: Partial<Record<McpSecurityCriticalSecretKey, unknown>> & {
		BV_TLS_PROBE?: TlsProbeBinding;
		BV_TLS_PROBE_KEY?: string;
	},
): { tlsProbeBinding?: TlsProbeBinding; tlsProbeAuthToken?: string } {
	if (!env.BV_TLS_PROBE || !isStrongDistinctSecurityCapability(env, 'BV_TLS_PROBE_KEY')) return {};
	return { tlsProbeBinding: env.BV_TLS_PROBE, tlsProbeAuthToken: env.BV_TLS_PROBE_KEY };
}

/** No per-tool quota. Metadata is handled before all metering; other members remain per-IP governed. Audited by tool-quota-coverage. */
export const INTENTIONALLY_UNLIMITED_TOOLS: ReadonlySet<string> = new Set<ToolName>(['get_access_context']);

/**
 * Tools where the FLAT partner-tier limit (TIER_DAILY_LIMITS.partner) is the
 * deliberate answer, i.e. they intentionally carry no
 * TIER_TOOL_DAILY_LIMITS.partner override (#746).
 *
 * Background: `TIER_TOOL_DAILY_LIMITS[tier]?.[tool] ?? TIER_DAILY_LIMITS[tier]`
 * (src/mcp/execute.ts) makes ABSENCE indistinguishable from an intentional flat
 * limit, so 45 of 81 tools inherited 100k/day with no record of anyone choosing
 * it — and the set grew with every new tool. This set forces the decision to be
 * explicit: the tool-quota-coverage audit fails when a TOOL_DEFS entry appears
 * in NEITHER the partner override block NOR here (and when it appears in both).
 *
 * Membership rule: a tool belongs here when 100k/day of it is genuinely
 * acceptable — cheap DoH-only checks, local computation, and status/report
 * pollers (whose cost was already paid by the throttled *_start that created
 * the job). A tool that fans out to an EXTERNAL METERED service does NOT belong
 * here on cost grounds; several such tools are listed below only because
 * lowering a live paid-tier limit is an operator/product decision, not a code
 * cleanup — those carry a NEEDS-PRODUCT-DECISION comment and must not be
 * silently retuned.
 */
export const INTENTIONALLY_PARTNER_FLAT_TOOLS: ReadonlySet<string> = new Set<ToolName>([
	// ── Cheap DoH-only checks. Same cost class as the 500k check_* siblings; the
	// 100k flat is lower, so it is safe, and RAISING to 500k for parity is a
	// product call (see NEEDS PRODUCT DECISION, #746).
	'check_dane_https',
	'check_svcb_https',
	'check_nsec_walkability',
	'check_dnssec_chain',
	'check_agent_discovery',
	// DoH plus unmetered public lookups (npm/PyPI registries, one OSV batch), bounded per call.
	'check_llms_txt',
	'check_dnskey_strength',
	'check_subdomain_takeover',
	'check_authoritative_dns_infra',
	'check_root_server_set',
	'check_resolver_consistency',
	'resolve_spf_chain',

	// ── Local computation / no external fan-out beyond DoH already counted.
	'generate',
	'get_domain_rank',
	'get_benchmark',
	'get_provider_insights',
	'assess_spoofability',
	'analyze_drift',
	'validate_fix',
	'map_compliance',
	'sge_quickscan',
	'prioritize_portfolio_leads',
	'simulate_attack_paths',
	'map_registrar_products', // INTERNAL_ONLY_TOOLS — not public-callable; flat limit is moot but recorded

	// ── Multi-domain orchestrators. Bounded by their own budget/concurrency
	// (batch_scan: budgetMs 25s, concurrency 3), so the daily count is not the
	// binding constraint.
	'batch_scan',
	'compare_domains',
	'batch_scan_start',
	'batch_scan_status',
	'batch_scan_findings',
	'count_cohort_fields',

	// ── Async pollers. The expensive work is metered at the *_start tool; the
	// poll is a KV/D1 read, so a flat 100k is correct and must NOT be lowered to
	// match its start sibling (that would strand in-flight jobs).
	'discover_brand_domains_status',
	'discover_brand_domains_findings',
	'scan_buckets_status',
	'scan_buckets_findings',
	'osint_investigation_status',
	'osint_investigation_report',

	// ── Externally metered via BV_RECON / third-party feeds. 100k is very likely
	// too permissive versus the deliberately-throttled 50k siblings
	// (check_mx_reputation, check_lookalikes, check_shadow_domains,
	// discover_brand_domains). Listed here to record the CURRENT effective value,
	// NOT to endorse it — lowering a live partner-tier limit is user-visible and
	// needs an operator decision (#746 "NEEDS PRODUCT DECISION").
	'check_rbl',
	'cymru_asn',
	'rdap_lookup',
	'check_fast_flux',
	'discover_subdomains',
	'list_certificates_issued',
	'correlate_certificates',
	'map_supply_chain',
	'check_realtime_threat_feed',
	'discover_brand_domains_start',
	'scan_buckets_start',
	'osint_investigate_domain_start',
	'osint_investigate_infrastructure_start',
	'osint_investigate_supply_chain_start',
]);

/**
 * Keys in TIER_TOOL_DAILY_LIMITS that are NOT TOOL_DEFS names and are therefore
 * exempt from the "must be a real tool" audit. `scan` is the accepted alias for
 * `scan_domain` in tools/call; normalizeToolName() runs BEFORE the limit lookup
 * in some paths and after in others, so the alias needs its own entry.
 */
export const RATE_LIMIT_ALIAS_KEYS: ReadonlySet<string> = new Set<string>(['scan']);

/**
 * Tools whose OWN documented budget exceeds {@link DEFAULT_P95_THRESHOLD}, so a
 * latency alert must not judge them against the interactive threshold (#729).
 *
 * These are enumeration/multi-domain tools that are SUPPOSED to take tens of
 * seconds. Pooling them with `scan_domain` and the `check_*` family in one p95
 * made the alert page `critical` for behaviour working exactly as designed:
 * measured 2026-08-18..21, these four were the ONLY tools that ever crossed
 * 10s, `scan_domain` never crossed it once, and `discover_brand_domains`'
 * MEDIAN (25,603 ms) alone clears the 2x critical escalation — so it could not
 * run in a quiet window WITHOUT paging.
 *
 * Membership rule: a tool belongs here when its own budget/design makes >10s a
 * normal outcome, NOT merely because it was slow once. Each entry cites why.
 * Adding a fast tool here silently blinds the alert to a real regression in it;
 * that is the failure direction to guard against, so keep this set small and
 * justified. Pinned by test/p95-latency-lane.spec.ts.
 */
export const LONG_RUNNING_TOOLS: ReadonlySet<string> = new Set<ToolName>([
	'batch_scan', // explicit budgetMs, default 25_000 (see CLAUDE.md > batch_scan)
	'compare_domains', // scans N domains in one call; cost scales with N
	'discover_subdomains', // CT-log enumeration via BV_CERTSTREAM + fallback sweep
	'discover_brand_domains', // brand SAN sweep over CT logs; the slowest tool measured
]);

/** Is this tool expected to run long enough that the interactive latency threshold does not apply? */
export function isLongRunningTool(toolName: string): boolean {
	return LONG_RUNNING_TOOLS.has(toolName);
}

/**
 * Per-tier concurrent tool execution limits (per-isolate, best-effort fairness).
 * Prevents any single authenticated user from monopolizing worker capacity.
 */
export const TIER_CONCURRENT_LIMITS: Record<McpApiKeyTier, number> = {
	free: 3,
	agent: 5,
	developer: 10,
	enterprise: 25,
	partner: 50,
	owner: Infinity,
};

// ---------------------------------------------------------------------------
// Trial API key defaults
// ---------------------------------------------------------------------------

/** Default trial duration in days. */
export const TRIAL_DEFAULT_EXPIRES_DAYS = 14;

/** Default maximum tool invocations per trial key. */
export const TRIAL_DEFAULT_MAX_USES = 1000;

/** Default tier for trial keys. Maps to existing tier quotas + concurrency limits. */
export const TRIAL_DEFAULT_TIER: McpApiKeyTier = 'developer';

/** TTL (seconds) for tier-cache entries resolved from trial keys. Shorter than normal 300s to detect expiry/exhaustion sooner. */
export const TRIAL_KEY_CACHE_TTL = 60;

// ---------------------------------------------------------------------------
// Runtime-configurable limit parsers (env var overrides, no redeploy needed)
// ---------------------------------------------------------------------------

/** Default scan-level timeout (ms). 15s leaves ~20% headroom over the
 * production-observed scan_domain p50 (12.5s, last 7d analytics). The prior
 * 12s value was below p50 — roughly half of cold scans were running into the
 * timeout and returning partial results. Operator can override up to 30s via
 * `SCAN_TIMEOUT_MS` env var (`parseScanTimeout` clamps to [5000, 30000]).
 * Wall-clock; bundled Worker CPU ceiling is 30s, so this is comfortably under. */
export const SCAN_TIMEOUT_MS = 15_000;

/** Default per-check timeout (ms). */
export const PER_CHECK_TIMEOUT_MS = 8_000;

/** Single-retry delay when advisory lock is held by another isolate. */
export const IP_LOCK_RETRY_MS = 200;

/** Helper: parse an env var as a clamped integer, returning defaultVal on invalid/out-of-range input. */
function parseClampedInt(envValue: string | undefined, defaultVal: number, min: number, max: number): number {
	if (!envValue) return defaultVal;
	const parsed = Number(envValue);
	if (!Number.isFinite(parsed) || parsed < min) return defaultVal;
	return Math.min(parsed, max);
}

/**
 * Parse DNS_TIMEOUT_MS override, clamping to [1000, 10000].
 * Returns DNS_TIMEOUT_MS when absent or invalid.
 */
export function parseDnsTimeout(envValue?: string): number {
	return parseClampedInt(envValue, DNS_TIMEOUT_MS, 1000, 10000);
}

/**
 * Parse INFLIGHT_CLEANUP_MS override, clamping to [5000, 120000].
 * Returns INFLIGHT_CLEANUP_MS when absent or invalid.
 */
export function parseInflightCleanup(envValue?: string): number {
	return parseClampedInt(envValue, INFLIGHT_CLEANUP_MS, 5000, 120000);
}

/**
 * Parse GLOBAL_DAILY_TOOL_LIMIT override, clamping to [10000, 5000000].
 * Returns GLOBAL_DAILY_TOOL_LIMIT when absent or invalid.
 */
export function parseGlobalDailyLimit(envValue?: string): number {
	return parseClampedInt(envValue, GLOBAL_DAILY_TOOL_LIMIT, 10000, 5000000);
}

/**
 * Parse SCAN_TIMEOUT_MS override, clamping to [5000, 30000].
 * Returns SCAN_TIMEOUT_MS when absent or invalid.
 */
export function parseScanTimeout(envValue?: string): number {
	return parseClampedInt(envValue, SCAN_TIMEOUT_MS, 5000, 30000);
}

/**
 * Parse SCAN_DNS_CONCURRENCY override, clamping to [1, 50].
 * Returns SCAN_DNS_CONCURRENCY when absent or invalid. The upper bound mirrors
 * the Workers subrequest-friendly batch ceiling; 1 forces fully serial DoH.
 */
export function parseScanDnsConcurrency(envValue?: string): number {
	return parseClampedInt(envValue, SCAN_DNS_CONCURRENCY, 1, 50);
}

/**
 * Parse PER_CHECK_TIMEOUT_MS override, clamping to [2000, 15000].
 * Returns 8000 when absent or invalid.
 */
export function parsePerCheckTimeout(envValue?: string): number {
	return parseClampedInt(envValue, PER_CHECK_TIMEOUT_MS, 2000, 15000);
}

// ─── OAuth 2.1 (Phase 0 — shared constants) ─────────────────────────────────
export const OAUTH_CODE_TTL_SECONDS = 60; // KV minimum TTL is 60s; auth codes are short-lived
export const OAUTH_CLIENT_TTL_SECONDS = 60 * 60 * 24 * 365; // 1 year, refreshed on use (see OAUTH_CLIENT_REFRESH_AFTER_SECONDS)
/** A DCR client record is rewritten (fresh TTL) on a token exchange only when its last write is older than this, so normal logins add no KV write. */
export const OAUTH_CLIENT_REFRESH_AFTER_SECONDS = 60 * 60 * 24 * 30;
// Access tokens are bearer credentials: keep the replay window short. The
// server issues refresh tokens only for a sign-in its owner chose to keep
// (ENABLE_KEPT_SIGN_IN); every other client re-runs PKCE after expiry.
export const OAUTH_JWT_TTL_SECONDS = 60 * 60; // 1 hour
export const OAUTH_JWT_CLOCK_SKEW_SECONDS = 30;
export const OAUTH_CONSENT_RATE_LIMIT = 5;
export const OAUTH_CONSENT_RATE_WINDOW_SECONDS = 60 * 15;
// HS256 security floor — RFC 7518 §3.2 requires a key at least as long as the hash
// output (256 bits = 32 bytes). Treated as a hard gate at the route layer (503 if
// shorter) AND at signing time (500 server_error from token.ts as defense in depth).
export const OAUTH_SIGNING_SECRET_MIN_BYTES = 32;
export function isValidOAuthSigningSecret(s: string | undefined): boolean {
	return typeof s === 'string' && s.length >= OAUTH_SIGNING_SECRET_MIN_BYTES;
}
export const OAUTH_SCOPES_SUPPORTED = ['mcp'] as const;
// RFC 7523 jwt-bearer carries an Enterprise Managed Auth identity assertion (ID-JAG) from the
// customer's IdP; the grant profile tells the IdP which assertion profile we accept.
export const OAUTH_JWT_BEARER_GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
export const OAUTH_GRANT_TYPES_SUPPORTED = ['authorization_code', OAUTH_JWT_BEARER_GRANT_TYPE] as const;
export const OAUTH_GRANT_PROFILES_SUPPORTED = ['urn:ietf:params:oauth:grant-profile:id-jag'] as const;
export const OAUTH_RESPONSE_TYPES_SUPPORTED = ['code'] as const;
export const OAUTH_TOKEN_AUTH_METHODS_SUPPORTED = ['none'] as const;
export const OAUTH_CODE_CHALLENGE_METHODS_SUPPORTED = ['S256'] as const;
// Client ID Metadata Documents (src/oauth/cimd.ts): an https client_id URL resolves to the
// client's published metadata. Claude only uses CIMD when this is advertised alongside
// "none" in OAUTH_TOKEN_AUTH_METHODS_SUPPORTED.
export const OAUTH_CLIENT_ID_METADATA_DOCUMENT_SUPPORTED = true;
/**
 * Parse and validate an OAuth redirect URI by URL components, never by matching
 * the raw string. A raw-text hostname regex can be confused by query/fragment
 * delimiters (for example `https://evil.example?.anthropic.com/cb`).
 *
 * Hosted callbacks are HTTPS-only on the exact Claude origins or a genuine
 * Anthropic subdomain, with no non-default port. Native clients retain the
 * OAuth loopback exception on localhost/127.0.0.1 with an optional port.
 * Fragments and userinfo are forbidden for every redirect URI.
 */
export function isAllowedOAuthRedirectUri(raw: string): boolean {
	let uri: URL;
	try {
		uri = new URL(raw);
	} catch {
		return false;
	}

	if (uri.username || uri.password || uri.hash) return false;

	if (uri.protocol === 'https:') {
		if (uri.port) return false;
		const hostname = uri.hostname.toLowerCase();
		return hostname === 'claude.ai' || hostname === 'claude.com' || (hostname !== 'anthropic.com' && hostname.endsWith('.anthropic.com'));
	}

	if (uri.protocol === 'http:') {
		const hostname = uri.hostname.toLowerCase();
		return hostname === 'localhost' || hostname === '127.0.0.1';
	}

	return false;
}
export const OAUTH_KV_PREFIX = 'oauth:' as const;

/**
 * Parse a comma-separated IP allowlist string. Trims whitespace, filters empty entries.
 * Returns `[]` for undefined / empty / whitespace-only input, which callers should treat
 * as "no gate" (backward-compatible with installations where the env var is unset).
 */
export function parseOwnerAllowIps(value: string | undefined): string[] {
	if (!value) return [];
	const list = value
		.split(',')
		.map((s) => s.trim())
		.filter(Boolean);
	return list;
}
