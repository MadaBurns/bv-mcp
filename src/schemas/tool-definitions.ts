// SPDX-License-Identifier: BUSL-1.1

import { z } from 'zod';
import {
	BaseDomainArgs,
	ScanDomainArgs,
	BatchScanArgs,
	BatchScanStartArgs,
	BatchScanJobArgs,
	CountCohortFieldsArgs,
	CompareDomainsArgs,
	CheckDkimArgs,
	CheckResolverConsistencyArgs,
	GenerateArgs,
	ExplainFindingArgs,
	CompareBaselineArgs,
	GetDomainRankArgs,
	ListCertificatesIssuedArgs,
	CorrelateCertificatesArgs,
	GetBenchmarkArgs,
	GetProviderInsightsArgs,
	ValidateFixArgs,
	MapSupplyChainArgs,
	MapRegistrarProductsArgs,
	PrioritizePortfolioLeadsArgs,
	AnalyzeDriftArgs,
	CheckFastFluxArgs,
	CheckAgentDiscoveryArgs,
	CheckSubdomainTakeoverArgs,
	RootServerSetArgs,
	DiscoverBrandDomainsArgs,
	DiscoverBrandDomainsStartArgs,
	DiscoverBrandDomainsStatusArgs,
	DiscoverBrandDomainsFindingsArgs,
	BrandAuditSingleArgs,
	BrandAuditBatchStartArgs,
	BrandAuditStatusArgs,
	BrandAuditGetReportArgs,
	ListBrandAuditWatchesArgs,
	RegisterBrandAuditWatchArgs,
	DeleteBrandAuditWatchArgs,
	ScanBucketsStartArgs,
	ScanBucketsStatusArgs,
	ScanBucketsFindingsArgs,
	OsintInvestigateArgs,
	OsintInvestigationIdArgs,
	QuerySigninsArgs,
	QueryUalArgs,
	GetCaPoliciesArgs,
	AssessCoverageArgs,
	TOOL_SCHEMA_MAP,
	GetAccessContextArgs,
} from './tool-args';
import { buildCheckResultOutputJsonSchema } from './check-result-output';

export type ToolGroup =
	| 'email_auth'
	| 'infrastructure'
	| 'brand_threats'
	| 'dns_hygiene'
	| 'intelligence'
	| 'remediation'
	| 'meta'
	| 'discovery'
	| 'identity_secops';
export type ToolTier = 'core' | 'protective' | 'hardening';

export interface ToolLifecycleStatus {
	status: 'deprecated';
	reason: string;
	/** Canonical MCP replacement tool name, or null when no in-server replacement exists. */
	replacement: string | null;
}

/** Vendor-namespaced MCP `_meta` key for tool lifecycle signals. */
export const TOOL_STATUS_META_KEY = 'com.blackveilsecurity/tool-status' as const;

export const QUERY_UAL_LIFECYCLE = {
	status: 'deprecated',
	reason: 'sample_only_no_live_path',
	replacement: null,
} as const satisfies ToolLifecycleStatus;

export interface McpTool {
	name: string;
	description: string;
	inputSchema: {
		type: string;
		properties: Record<string, unknown>;
		required?: string[];
		[key: string]: unknown;
	};
	/**
	 * MCP `outputSchema` for the tool's `structuredContent`. Present only on tools
	 * whose `structuredContent` is a `CheckResult` (the registry-driven check/recon
	 * tools); absent for special-case tools that return custom shapes. Lenient so any
	 * real CheckResult validates — see `schemas/check-result-output.ts`.
	 */
	outputSchema?: McpTool['inputSchema'];
	annotations?: {
		title?: string;
		readOnlyHint?: boolean;
		destructiveHint?: boolean;
		idempotentHint?: boolean;
		openWorldHint?: boolean;
	};
	/** Functional group for client-side tool discoverability. Not used in dispatch. */
	group: ToolGroup;
	/** Scoring tier from the three-tier model. Absent for non-scoring tools (meta/intelligence/remediation). */
	tier?: ToolTier;
	/** True when this tool is included in the scan_domain parallel orchestration. */
	scanIncluded: boolean;
	/**
	 * True for the curated "starter set" — the small, high-value subset a client
	 * can surface to avoid overwhelming an LLM with the full flat tool list. Additive
	 * signal only (every tool is still listed); absent means "not curated", not a
	 * negative. MUST mirror the tools named in SERVER_INSTRUCTIONS (the channel
	 * that actually reaches the model) — see src/mcp/server-instructions.ts.
	 */
	recommended?: boolean;
	/** Lifecycle state for compatibility-retained tools. Omitted for active tools. */
	lifecycle?: ToolLifecycleStatus;
}

interface ToolDef {
	description: string;
	schema: z.ZodTypeAny;
	group: ToolGroup;
	tier?: ToolTier;
	scanIncluded: boolean;
	mutating?: boolean;
	/** True when the tool deletes or overwrites data → drives `destructiveHint`. Implies `mutating`. */
	destructive?: boolean;
	/**
	 * Explicit `idempotentHint` override. Annotations default `idempotentHint` to
	 * `!mutating`, which is wrong for a destructive-but-idempotent operation such
	 * as a delete-by-id (deleting the same id twice yields the same end state).
	 * Set this `true` on such tools so the published annotation is honest; leave
	 * unset to use the `!mutating` default.
	 */
	idempotent?: boolean;
	/**
	 * `openWorldHint` override (default `true`). Set `false` only for a tool that
	 * reads solely our own state (D1/KV/DO, bundled data, or the stored status of a
	 * job already started) and never reaches DNS/HTTP/third parties. Drift is
	 * guarded by test/audits/tool-annotation-truth.audit.test.ts.
	 */
	openWorld?: boolean;
	/** Curated starter-set member (see McpTool.recommended). Mirror SERVER_INSTRUCTIONS. */
	recommended?: boolean;
	/** Compatibility lifecycle state; drives title and vendor `_meta` signaling. */
	lifecycle?: ToolLifecycleStatus;
}

/** DNS/security acronyms that should be uppercased in human-readable tool titles. */
const KNOWN_ACRONYMS = new Set([
	'mx',
	'spf',
	'dmarc',
	'dkim',
	'dns',
	'dnssec',
	'ssl',
	'mta',
	'sts',
	'ns',
	'caa',
	'bimi',
	'tlsrpt',
	'http',
	'https',
	'dane',
	'svcb',
	'srv',
	'txt',
	'doh',
	'rpm',
	'rdap',
	'nsec',
]);

/** Convert a snake_case tool name to a human-readable title. e.g. "check_mta_sts" → "Check MTA STS" */
function toolNameToTitle(name: string): string {
	return name
		.split('_')
		.map((word) => (KNOWN_ACRONYMS.has(word) ? word.toUpperCase() : word.charAt(0).toUpperCase() + word.slice(1)))
		.join(' ');
}

/** Convert a Zod schema to a JSON Schema object suitable for MCP inputSchema. */
function toInputSchema(schema: z.ZodTypeAny): McpTool['inputSchema'] {
	const jsonSchema = z.toJSONSchema(schema) as Record<string, unknown>;
	delete jsonSchema.$schema;
	// Clean up additionalProperties: {} (equivalent to not having it, but cleaner)
	if (
		jsonSchema.additionalProperties !== undefined &&
		typeof jsonSchema.additionalProperties === 'object' &&
		jsonSchema.additionalProperties !== null &&
		Object.keys(jsonSchema.additionalProperties).length === 0
	) {
		delete jsonSchema.additionalProperties;
	}
	// `additionalProperties: false` (from a `.strict()` runtime schema) is KEPT so
	// the published surface is HONEST about extra-prop handling: the runtime hard-
	// rejects unknown props, so the schema must say so too (F6). Every tool schema
	// is `.strict()`, so every tool publishes it; test/audits/tool-args-strict pins that.
	return jsonSchema as McpTool['inputSchema'];
}

/** All MCP tool definitions. */
const TOOL_DEFS = {
	get_access_context: {
		description:
			'Read the effective authentication context for this request: tier, owner-IP-gate disposition, a keyed pseudonymous principal reference, server version and observation time. Performs no target checks or quota/session/cache/job writes. An unavailable result is not anonymous/free fallback.',
		schema: GetAccessContextArgs,
		group: 'meta',
		scanIncluded: false,
		openWorld: false,
	},
	check_mx: {
		description:
			'Look up MX records for a domain. Identifies which mail servers receive inbound email for the domain and which email hosting provider is used (Google Workspace, Microsoft 365, Proofpoint, etc.). Use when asked which email provider hosts inbound mail for a domain, or to see MX record configuration.',
		schema: BaseDomainArgs,
		group: 'email_auth',
		tier: 'protective',
		scanIncluded: true,
	},
	check_spf: {
		description:
			'Look up and validate the SPF record for a domain. Lists the third-party senders authorised to send email on behalf of the domain, flags syntax errors and broad ranges of IP addresses, and shows the trust surface (which mail servers are whitelisted). Use to learn who is permitted to send email as a domain.',
		schema: BaseDomainArgs,
		group: 'email_auth',
		tier: 'core',
		scanIncluded: true,
	},
	check_dmarc: {
		description:
			"Look up and validate a domain's DMARC record: enforcement level (none/quarantine/reject), alignment mode, and aggregate/forensic reporting destinations. Use to find a domain's DMARC enforcement, whether it sends aggregate reports, or whether it is protected against email impersonation; not check_shadow_domains (TLD variants) or assess_spoofability (composite score).",
		schema: BaseDomainArgs,
		group: 'email_auth',
		tier: 'core',
		scanIncluded: true,
	},
	check_dkim: {
		description:
			'Look up DKIM records for a domain. Probes common selectors, validates the signing algorithm used for outgoing email (RSA-1024/2048, Ed25519), and reports key strength. Use to verify that outbound email signatures are cryptographically sound.',
		schema: CheckDkimArgs,
		group: 'email_auth',
		tier: 'core',
		scanIncluded: true,
	},
	check_dnssec: {
		description:
			'Check DNSSEC status for a domain. Verifies whether DNS is tamper-proof and protected against cache poisoning and DNS spoofing attacks by validating DNSKEY and DS records. Reports whether DNSSEC is enabled and validating.',
		schema: BaseDomainArgs,
		group: 'infrastructure',
		tier: 'core',
		scanIncluded: true,
	},
	check_ssl: {
		description:
			'Check HTTPS/TLS posture: reachability, HSTS, HTTP-to-HTTPS redirect, and certificate issuer, expiry and SAN count from CT logs (the latest LOGGED certificate, which may differ from the one served). servedCertificate gives the issuer and expiry of the one actually SERVED on port 443, or not_assessed with a reason. TLS versions and cipher suites are not assessed.',
		schema: BaseDomainArgs,
		group: 'infrastructure',
		tier: 'core',
		scanIncluded: true,
	},
	check_mta_sts: {
		description:
			'Check whether a domain enforces SMTP TLS for inbound mail via MTA-STS, protecting against downgrade attacks. Queries _mta-sts.<domain> and fetches the policy file, reports mode (enforce/testing/none) and MX coverage. Use to verify whether inbound SMTP is protected against TLS downgrade or MITM — distinct from check_dane which uses TLSA pinning.',
		schema: BaseDomainArgs,
		group: 'email_auth',
		tier: 'protective',
		scanIncluded: true,
	},
	check_ns: {
		description:
			'Audit a domain’s nameserver delegation and redundancy. Identifies the DNS hosting provider and, when the infrastructure probe is available, directly compares parent and child NS sets, verifies authoritative AA responses, and checks required glue addresses. Use to detect stale registrar delegations, lame nameservers, and intermittent resolution risk.',
		schema: BaseDomainArgs,
		group: 'infrastructure',
		tier: 'protective',
		scanIncluded: true,
	},
	check_caa: {
		description: 'Look up CAA records for a domain. Shows which Certificate Authorities are authorized to issue certificates.',
		schema: BaseDomainArgs,
		group: 'infrastructure',
		tier: 'protective',
		scanIncluded: true,
	},
	check_bimi: {
		description:
			'Check the BIMI record at default._bimi.<domain>: validates the logo URL (l=), the presence of mark-certificate authority evidence (a=; a bare URL, so VMC vs CMC is not determined), and the DMARC enforcement prerequisite (p=quarantine/reject) mail clients require. Use to assess brand-logo readiness in inboxes.',
		schema: BaseDomainArgs,
		group: 'brand_threats',
		tier: 'hardening',
		scanIncluded: true,
	},
	check_tlsrpt: {
		description:
			'Check whether a domain has SMTP TLS Reporting (TLS-RPT) configured. Queries _smtp._tls.<domain> for the v=TLSRPTv1 record and validates its reporting destination (rua= mailto:/https:), flagging a missing record, duplicate records, or an invalid/absent reporting URI. Complements MTA-STS by giving visibility into TLS delivery failures.',
		schema: BaseDomainArgs,
		group: 'brand_threats',
		tier: 'hardening',
		scanIncluded: true,
	},
	check_http_security: {
		description:
			'Audit browser-facing HTTP security headers over HTTPS: Content-Security-Policy (unsafe-inline/unsafe-eval/wildcards), X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy and COOP/COEP/CORP; also detects CDN/WAF interception. Returns per-header findings for missing or weak protection against XSS, clickjacking and cross-origin attacks.',
		schema: BaseDomainArgs,
		group: 'infrastructure',
		tier: 'protective',
		scanIncluded: true,
	},
	check_dane: {
		description:
			'Check DANE/TLSA pinning for SMTP: looks up TLSA records at _25._tcp.<mx-host> for each MX and validates their fields and DNSSEC backing. Records are reported present but UNVERIFIED: there is no port-25 certificate probe, so a pin is never compared to the certificate actually served. Use for SMTP DANE; use check_dane_https for port 443.',
		schema: BaseDomainArgs,
		group: 'infrastructure',
		tier: 'hardening',
		scanIncluded: true,
	},
	check_ptr: {
		description: 'Verify forward-confirmed reverse DNS (PTR/FCrDNS) for mail servers.',
		schema: BaseDomainArgs,
		group: 'infrastructure',
		tier: 'hardening',
		scanIncluded: true,
	},
	check_dane_https: {
		description:
			'Verify DANE/TLSA pinning for HTTPS (port 443): looks up TLSA records at _443._tcp.<domain> and validates fields and DNSSEC backing. Reported present but UNVERIFIED in every deployment: comparison with the served certificate is withdrawn (the probe cannot observe the origin certificate), so a stale pin is NOT detected. Use check_dane for SMTP.',
		schema: BaseDomainArgs,
		group: 'infrastructure',
		tier: 'protective',
		scanIncluded: true,
	},
	check_svcb_https: {
		description: 'Validate HTTPS/SVCB records (RFC 9460) for modern transport capability advertisement.',
		schema: BaseDomainArgs,
		group: 'infrastructure',
		tier: 'protective',
		scanIncluded: true,
	},
	check_lookalikes: {
		description:
			'Detect active typosquat and lookalike/homoglyph domains that impersonate your brand and could be used in phishing. Identifies character-substitution and visual-confusion domains registered by attackers. Distinct from check_shadow_domains (TLD variants with auth gaps) and discover_brand_domains (legitimate brand portfolio).',
		schema: BaseDomainArgs,
		group: 'brand_threats',
		tier: 'protective',
		scanIncluded: false,
	},
	check_subdomailing: {
		description:
			'Detect SubdoMailing risk: analyzes the SPF include chain for dangling or hijackable subdomains that could let an attacker send email as the domain. Use when you want to know if an SPF include chain can be hijacked through a dangling domain, or to detect subdomain mailing risk hidden in SPF includes.',
		schema: BaseDomainArgs,
		group: 'email_auth',
		tier: 'protective',
		scanIncluded: true,
	},
	scan_domain: {
		description:
			'Run a full DNS and email security audit for one domain across every scan-included check (SPF, DKIM, DMARC, DNSSEC and more); returns an overall score, NIST-aligned letter grade (A+ to F), maturity stage and prioritized findings. Use for a comprehensive audit, overall grade or email security maturity level. Cite scoringConfigHash with a score; model and engine versions are not comparable.',
		schema: ScanDomainArgs,
		group: 'meta',
		scanIncluded: false,
		recommended: true,
	},
	batch_scan: {
		description:
			'Bulk-scan up to 10 domains in parallel with a full security audit each; returns score, NIST-aligned letter grade (A+ to F) and finding counts per domain. Use to audit several domains at once; batch_scan_start runs it as an async job; compare_domains compares 2-5 side by side. scoringModelVersion (policy) is independent of dnsChecksPackageVersion (engine); cite scoringConfigHash with scores.',
		schema: BatchScanArgs,
		group: 'meta',
		scanIncluded: false,
	},
	batch_scan_start: {
		description:
			'Async form of batch_scan (1-10 domains) for clients with short call timeouts. Returns jobId: poll batch_scan_status with it as job_id, then batch_scan_findings (kept 7 days). idempotency_key: any stable string you choose; replaying it with the same domains returns the same job.',
		schema: BatchScanStartArgs,
		group: 'meta',
		scanIncluded: false,
		idempotent: true,
		mutating: true,
	},
	batch_scan_status: {
		description:
			'Poll a batch_scan_start job by job_id: queued, running, completed or failed, plus any error or unscanned domains. Owner-scoped: other callers get not found.',
		schema: BatchScanJobArgs,
		group: 'meta',
		scanIncluded: false,
		openWorld: false,
	},
	batch_scan_findings: {
		description:
			'Fetch per-domain results of a batch_scan_start job by job_id once status is completed. Owner-scoped; kept until expiresAt (7 days).',
		schema: BatchScanJobArgs,
		group: 'meta',
		scanIncluded: false,
		openWorld: false,
	},
	count_cohort_fields: {
		description:
			'Counts three scan fields across the domains of finished batch_scan_start jobs: DMARC policy, inbound mail provider and DNSSEC state. Reports each count and its share of the domains where that field was measured, with that denominator stated. Domains that do not exist, could not be scanned or lacked a measurement are counted apart. Reads stored results; scans nothing.',
		schema: CountCohortFieldsArgs,
		group: 'meta',
		scanIncluded: false,
		openWorld: false,
	},
	compare_domains: {
		description:
			'Side-by-side security comparison of 2–5 domains. Shows relative scores, category gaps, and unique weaknesses for each domain. Use when comparing your security posture against a competitor, or doing a head-to-head comparison between multiple domains.',
		schema: CompareDomainsArgs,
		group: 'meta',
		scanIncluded: false,
	},
	compare_baseline: {
		description:
			"Compare a domain's current security configuration against a fixed policy baseline to determine compliance. Use to check whether a domain meets a policy requirement — not for tracking improvement/regression over time (use analyze_drift) and not for comparing multiple domains (use compare_domains).",
		schema: CompareBaselineArgs,
		group: 'meta',
		scanIncluded: false,
		recommended: true,
	},
	check_shadow_domains: {
		description:
			'Find alternate TLD variants of a domain (e.g. example.net, example.co) that have weak or missing email authentication and could be used to spoof email. Use when asked about TLD variants with email auth gaps — distinct from check_lookalikes which detects typosquat/homoglyph impersonation domains.',
		schema: BaseDomainArgs,
		group: 'brand_threats',
		tier: 'protective',
		scanIncluded: false,
	},
	check_txt_hygiene: {
		description:
			"Audit a domain's TXT records for stale entries and SaaS exposure (old verifications, clutter, misplaced DMARC). Use for TXT cleanup; check_zone_hygiene covers subdomains and SOA.",
		schema: BaseDomainArgs,
		group: 'dns_hygiene',
		tier: 'hardening',
		scanIncluded: false,
	},
	check_mx_reputation: {
		description:
			"Check whether a domain's mail server (MX) IPs are on spam blocklists: for up to 3 MX hosts, queries SpamCop and Barracuda (not Spamhaus ZEN) and verifies reverse DNS (PTR/FCrDNS) per host. Use to ask if your mail server IP is blacklisted. check_rbl takes the same domain and queries more RBLs (6), without PTR.",
		schema: BaseDomainArgs,
		group: 'email_auth',
		tier: 'hardening',
		scanIncluded: false,
	},
	check_srv: {
		description:
			"Map a domain's DNS-visible service footprint by probing 19 common SRV prefixes (email, calendar, messaging, directory, web) in parallel; returns discovered services and flags insecure advertisements such as plaintext IMAP/POP3/LDAP with no encrypted variant. No match among probed prefixes is not proof the domain has no services. Use to map DNS-visible services.",
		schema: BaseDomainArgs,
		group: 'infrastructure',
		tier: 'hardening',
		scanIncluded: false,
	},
	check_zone_hygiene: {
		description:
			'Audit DNS zone hygiene: identifies sensitive or forgotten subdomains exposed in DNS, stale SOA records, and zone propagation issues. Use to find any sensitive subdomains that should not be publicly visible, or to audit overall DNS zone cleanliness.',
		schema: BaseDomainArgs,
		group: 'infrastructure',
		tier: 'hardening',
		scanIncluded: false,
	},
	generate: {
		description:
			'Generate a DNS/email security remediation artifact. Artifact types: spf_record (build a new SPF record), dmarc_record (create a DMARC policy), dkim_config (DKIM key setup), mta_sts_policy (generate an MTA-STS policy file), fix_plan (prioritized remediation plan for all findings), or rollout_plan (phased DMARC enforcement timeline). Use when asked to generate or create a record or policy.',
		schema: GenerateArgs,
		group: 'remediation',
		scanIncluded: false,
	},
	get_domain_rank: {
		description:
			'Rank a domain against its country or global cohort using the GSI benchmark corpus. Accepts a domain score (from scan_domain) and optional country/sector; returns a percentile: "scores better than X% of peers". Owner-gate exempt — public cohort data only.',
		schema: GetDomainRankArgs,
		group: 'intelligence',
		scanIncluded: false,
		openWorld: false,
	},
	get_benchmark: {
		description:
			'Get benchmark data for one scoring profile (default mail_enabled): score distribution with cumulative percentiles, mean and median, and the most common failing check categories. Takes no domain, sector or country, so it does not rank a domain itself. Use when asked how a score compares to the industry average, what percentile a score falls in, or the most common security failures.',
		schema: GetBenchmarkArgs,
		group: 'intelligence',
		scanIncluded: false,
		openWorld: false,
	},
	get_provider_insights: {
		description:
			"Get security benchmarks and common configuration issues for a specific email or DNS service-provider cohort (e.g. Google Workspace customers, Microsoft 365 customers). Use when asked how an email service provider compares to competitors on security posture, or to see typical misconfigurations for a named vendor's customers.",
		schema: GetProviderInsightsArgs,
		group: 'intelligence',
		scanIncluded: false,
		openWorld: false,
	},
	assess_spoofability: {
		description:
			'Compute a composite email spoofability risk score (0-100, higher = more spoofable) from SPF trust surface, DMARC enforcement and DKIM coverage. Returns a risk level (minimal to critical), per-control sub-scores and a plain-language summary. Use when asked how easy it is to spoof email from a domain, or for a composite spoofing risk score.',
		schema: BaseDomainArgs,
		group: 'intelligence',
		scanIncluded: false,
	},
	check_resolver_consistency: {
		description:
			'Check DNS consistency across 4 public resolvers (Cloudflare, Google, Quad9, OpenDNS) for A/AAAA/MX/TXT/NS or one record_type. Use when answers differ by resolver.',
		schema: CheckResolverConsistencyArgs,
		group: 'infrastructure',
		scanIncluded: false,
	},
	explain_finding: {
		description:
			'Explain a finding from scan_domain or a check_* tool: pass its category as checkType, severity as status, detail text as details. Returns explanation, impact, remediation and references.',
		schema: ExplainFindingArgs,
		group: 'meta',
		scanIncluded: false,
		openWorld: false,
		recommended: true,
	},
	map_supply_chain: {
		description:
			'Map DNS-visible third-party service dependencies for a domain. Correlates SPF, NS, TXT verifications, SRV services, and CAA records to reveal which third-party vendors can send email as the domain, control DNS, or access integrated services. Use when asked to map third-party or supply-chain dependencies — not for listing who can send email (use check_spf for that).',
		schema: MapSupplyChainArgs,
		group: 'intelligence',
		scanIncluded: false,
	},
	analyze_drift: {
		description:
			'Measure whether a domain\'s DNS security posture improved or regressed versus a prior scan snapshot; returns a drift classification (improving/stable/regressing/mixed), score delta, and lists of improvements and regressions. Use for "did our score improve or regress since last time?"; not compare_baseline, which checks compliance with a fixed policy.',
		schema: AnalyzeDriftArgs,
		group: 'intelligence',
		scanIncluded: false,
	},
	validate_fix: {
		description:
			'Re-check a specific security control after applying a fix, to confirm the finding is now resolved. Use only when a fix has already been applied and you want to verify or confirm the remediation was successful — not for initial inspection of a record.',
		schema: ValidateFixArgs,
		group: 'remediation',
		scanIncluded: false,
	},
	resolve_spf_chain: {
		description:
			'Trace the full SPF include chain for a domain. Recursively resolves all includes, shows lookup count, tree depth, and flags circular includes or exceeding the 10-lookup limit.',
		schema: BaseDomainArgs,
		group: 'intelligence',
		scanIncluded: false,
	},
	discover_subdomains: {
		description:
			'Find subdomains via Certificate Transparency logs to reveal shadow IT and forgotten services. Returns a CT SAMPLE, not an asset inventory: counts are a lower bound, hosts without a logged certificate never appear, and a per-source `coverage` record states what was consulted. `countBasis` marks totalSubdomains as `sample` or a cut-recall `floor`; `concreteSubdomains` excludes wildcards.',
		schema: BaseDomainArgs,
		group: 'intelligence',
		scanIncluded: false,
	},
	list_certificates_issued: {
		description:
			'List names on certificates issued for a domain between two dates (since inclusive, until exclusive), from the owned CT index, paged by cursor with no silent cap. The index is forward-only (from 2026-10-17): `window.status` says if the window is covered, and an empty result outside coverage is not looked at, never none issued. Names are not certificates.',
		schema: ListCertificatesIssuedArgs,
		group: 'intelligence',
		scanIncluded: false,
	},
	correlate_certificates: {
		description:
			'Compare a domain with up to 4 others on three certificate signals from the owned CT index: shared certificate serial, sibling certificate spanning both apexes, nearest issue-time gap. Each is observed, absent or not-assessed; not-assessed never means unrelated. Shared-certificate evidence exists only for certificates logged after 7 December 2026.',
		schema: CorrelateCertificatesArgs,
		group: 'intelligence',
		scanIncluded: false,
	},
	map_compliance: {
		description:
			'Map scan findings to compliance frameworks: NIST 800-177, PCI DSS 4.0, SOC 2, CIS Controls. Shows pass/fail/partial status per control.',
		schema: BaseDomainArgs,
		group: 'intelligence',
		scanIncluded: false,
	},
	sge_quickscan: {
		description:
			'Check whether ONE domain meets the New Zealand Secure Government Email (SGE) requirements due October 2026. Reports seven controls (DMARC p=reject, SPF -all, DKIM, SMTP transport TLS, MTA-STS enforce, TLS-RPT, sub-domain coverage) as satisfied, not satisfied or NOT MEASURED, with evidence. A DNS-only result tops out at INDETERMINATE, which is not a pass. Not map_compliance (NIST/PCI/SOC 2/CIS).',
		schema: BaseDomainArgs,
		group: 'intelligence',
		scanIncluded: false,
	},
	map_registrar_products: {
		description:
			'Map a domain’s observed security gaps to a corporate brand-protection registrar’s commercial products (registry lock, managed DMARC, digital certificates, DNSSEC management) for sales/upsell prioritization. Reads the scan plus RDAP lock posture. Distinct from map_compliance, which maps findings to compliance frameworks (NIST/PCI/SOC2/CIS).',
		schema: MapRegistrarProductsArgs,
		group: 'intelligence',
		scanIncluded: false,
	},
	prioritize_portfolio_leads: {
		description:
			'Rank a brand’s portfolio (or an explicit domain set) into prioritized registrar-partner sales leads by product-gap value × severity. Multi-domain, paid. Reuses map_registrar_products per domain, then ranks. Distinct from map_registrar_products (per-domain product mapping) and batch_scan (raw scores).',
		schema: PrioritizePortfolioLeadsArgs,
		group: 'intelligence',
		scanIncluded: false,
	},
	simulate_attack_paths: {
		description:
			'Analyze current DNS posture and enumerate specific attack paths an adversary could exploit, with severity, feasibility, steps, and mitigations.',
		schema: BaseDomainArgs,
		group: 'intelligence',
		scanIncluded: false,
	},
	check_rbl: {
		description:
			"Check a domain's mail server IP against 6 DNS blocklists (SpamCop, UCEProtect L1/L2, Mailspike, Barracuda, PSBL): takes a domain, resolves its MX hosts (else A records) to IPv4s. More lists than check_mx_reputation, which adds rDNS checks.",
		schema: BaseDomainArgs,
		group: 'intelligence',
		scanIncluded: false,
	},
	cymru_asn: {
		description:
			'Map domain IPs to Autonomous System Numbers via Team Cymru DNS. Returns ASN, prefix, country, registry, and organization for each IP. Flags high-risk hosting ASNs.',
		schema: BaseDomainArgs,
		group: 'intelligence',
		scanIncluded: false,
	},
	rdap_lookup: {
		description:
			'Fetch domain registration data via RDAP (modern WHOIS replacement). Returns the domain registrar (the company the domain was registered with), registrant contact, creation/expiration dates, EPP status codes, and domain age. Use when asked who registered the domain, who the registrar is, or when the registration expires — distinct from check_ns which identifies the DNS nameserver provider.',
		schema: BaseDomainArgs,
		group: 'intelligence',
		scanIncluded: false,
	},
	check_realtime_threat_feed: {
		description:
			'Check a domain against BlackVeil real-time threat intelligence (curated intel-gateway feed). Distinct from DNSBL checks. Operator-deploy only; degrades to info when unprovisioned.',
		schema: BaseDomainArgs,
		group: 'intelligence',
		scanIncluded: false,
	},
	check_nsec_walkability: {
		description:
			'Assess zone walkability risk by analyzing NSEC3PARAM configuration. Detects plain NSEC zones, weak NSEC3 parameters, and opt-out flags. Use to ask if zone names can be enumerated; other DNSSEC tools cover status, chain and keys.',
		schema: BaseDomainArgs,
		group: 'intelligence',
		scanIncluded: false,
	},
	check_dnssec_chain: {
		description:
			'Walk the full DNSSEC chain of trust from the DNS root down to the target domain, tracing DS/DNSKEY records and algorithm usage at each zone level. Use when asked to trace the chain of trust from the DNS root, or to see the full DNSSEC delegation path step by step.',
		schema: BaseDomainArgs,
		group: 'intelligence',
		scanIncluded: false,
	},
	check_agent_discovery: {
		description:
			'Assess IETF BANDAID agent-discovery DNS records: finds SVCB agent records under _agents, reports whether the discovery zone is DNSSEC-anchored (unsigned means spoofable endpoints), evaluates DANE/TLSA binding trust and checks capability-document integrity (cap / cap-sha256). Read-only; uses Private-Use SVCB param code points pending IANA assignment.',
		schema: CheckAgentDiscoveryArgs,
		group: 'intelligence',
		scanIncluded: false,
	},
	check_llms_txt: {
		description:
			"Inspect a domain's /llms.txt and /llms-full.txt for links and install commands an AI agent could inherit. Sweeps external link hosts for dangling CNAMEs and deprovisioned-service fingerprints (evidence, not proof it is claimable) and checks npm/PyPI install package names for unregistered names and OSV malicious-package advisories. Detection only, not scored; notAssessed lists unmeasured items.",
		schema: BaseDomainArgs,
		group: 'intelligence',
		scanIncluded: false,
	},
	check_dnskey_strength: {
		description:
			'Audit DNSKEY signing algorithms used for DNSSEC: reports the algorithm in use (RSA/SHA-1, RSA/SHA-256, ECDSA P-256, Ed25519, etc.) and flags deprecated ones (RSA/SHA-1, DSA), independent of whether the chain validates. Use when asked which algorithm signs DNSSEC keys or if deprecated DNSKEY algorithms are in use.',
		schema: BaseDomainArgs,
		group: 'infrastructure',
		tier: 'hardening',
		scanIncluded: true,
	},
	check_fast_flux: {
		description:
			'Detect fast-flux DNS behavior: performs multiple rounds of A/AAAA queries and checks whether IP addresses are rotating rapidly on each DNS query (a sign of botnet or malicious infrastructure). Compares IP answer sets and TTLs across rounds to identify rapidly rotating infrastructure used to hide malicious activity.',
		schema: CheckFastFluxArgs,
		group: 'intelligence',
		scanIncluded: false,
	},
	check_subdomain_takeover: {
		description:
			'Sweep subdomains for dangling CNAMEs pointing at deprovisioned cloud services an attacker could claim (subdomain takeover); detects 16 provider families such as AWS S3/CloudFront, Azure, GCP Storage, Heroku, GitHub Pages, Vercel and Firebase. Use when asked if subdomains point to deprovisioned services. Pair with discover_subdomains to widen candidates (it returns a CT sample).',
		schema: CheckSubdomainTakeoverArgs,
		group: 'infrastructure',
		tier: 'protective',
		scanIncluded: false,
	},
	check_authoritative_dns_infra: {
		description:
			"Measure a hostname's authoritative DNS posture by querying its nameservers directly over TCP/53 from one vantage: reachability, AA flag, recursion exposure, SOA serial consistency, DNSKEY/RRSIG presence (not validation), IPv4/IPv6 parity. Authenticated callers also get a zone-transfer refusal test (no zone data retrieved) and CHAOS disclosure. UDP, BGP, RPKI, anycast not measured.",
		schema: BaseDomainArgs,
		group: 'infrastructure',
		tier: 'core',
		scanIncluded: false,
	},
	check_root_server_set: {
		description:
			'Query a rotating sample of 3 root servers per call and compare the priming NS set, glue, SOA serials, and cross-root consistency against the embedded official root hints. Uses the live infra probe when available; without it, returns the embedded hints as reference data only.',
		schema: RootServerSetArgs,
		group: 'infrastructure',
		tier: 'core',
		scanIncluded: false,
	},
	discover_brand_domains: {
		description:
			"Discover all domains that belong to a brand's portfolio by aggregating certificate, DNS, redirect, and mail-policy signals. Use when asked what domains are part of a brand portfolio, or to find all domains related to a brand. Pass the EXACT seed domain verbatim — do NOT normalize or substitute a canonical domain.",
		schema: DiscoverBrandDomainsArgs,
		group: 'discovery',
		scanIncluded: false,
	},
	discover_brand_domains_start: {
		description:
			'Start an async brand-domain discovery for the EXACT seed domain provided (the async sibling of discover_brand_domains, which can run ~24s and time out interactive clients). Same args as discover_brand_domains. Returns { auditId, queuedAt, etaSeconds }; pass auditId as operationId to discover_brand_domains_status (poll) and discover_brand_domains_findings (ranked candidates).',
		schema: DiscoverBrandDomainsStartArgs,
		group: 'discovery',
		scanIncluded: false,
		mutating: true,
	},
	discover_brand_domains_status: {
		description:
			'Poll the status of an async brand-domain discovery started with discover_brand_domains_start. Returns status (queued | running | completed | failed) and progress. Owner-scoped — operationIds owned by other principals surface as notFound.',
		schema: DiscoverBrandDomainsStatusArgs,
		group: 'discovery',
		scanIncluded: false,
		openWorld: false,
	},
	discover_brand_domains_findings: {
		description:
			'Fetch the ranked candidate domains (the discovery CheckResult) for an async run started with discover_brand_domains_start. Returns notReady while the discovery is still in-flight; the discovery result once complete. Owner-scoped.',
		schema: DiscoverBrandDomainsFindingsArgs,
		group: 'discovery',
		scanIncluded: false,
		openWorld: false,
	},
	brand_audit_single: {
		description:
			'Run a full brand audit on one target (optional standard/deep depth, brand aliases, candidate domains). Discovers brand-related domains, looks up registrar and registrant, and classifies each as consolidated, shadowIt, authorized vendor, indeterminate or impersonation. Gated by monthly BRAND_AUDIT_QUOTAS (free/agent=0, developer=50, partner=200, enterprise=500, owner=unlimited).',
		schema: BrandAuditSingleArgs,
		group: 'discovery',
		scanIncluded: false,
		mutating: true,
	},
	brand_audit_batch_start: {
		description:
			'Enqueue an async brand audit across up to 50 target domains with optional standard/deep discovery depth, brand aliases, and caller-supplied candidate domains. Returns { auditId, queuedAt, targetCount, etaSeconds } immediately; poll with brand_audit_status and fetch results with brand_audit_get_report once complete. Each target consumes 1 unit of the monthly BRAND_AUDIT_QUOTAS budget.',
		schema: BrandAuditBatchStartArgs,
		group: 'discovery',
		scanIncluded: false,
		mutating: true,
	},
	brand_audit_status: {
		description:
			"Poll the status of an enqueued brand audit. Returns audit-level status (queued | running | completed | failed), progress 'N/M', and per-target statuses. Owner-scoped — auditIds owned by other principals surface as notFound.",
		schema: BrandAuditStatusArgs,
		group: 'discovery',
		scanIncluded: false,
		openWorld: false,
	},
	brand_audit_get_report: {
		description:
			'Fetch the result JSON of a completed brand audit: the per-target CheckResult when `target` is set, else the audit-level aggregate; returns notReady while in flight. When a PDF sidecar exists, metadata includes pdfUrl, an authenticated /reports/ download link (same bearer credential). Targets whose PDF is still rendering include pdfPending, so poll again.',
		schema: BrandAuditGetReportArgs,
		group: 'discovery',
		scanIncluded: false,
		openWorld: false,
	},
	list_brand_audit_watches: {
		description:
			"Returns the caller's recurring brand-audit watches: watchId, domain, interval, webhook presence, last-run time, and active state. Owner-scoped. Read-only.",
		schema: ListBrandAuditWatchesArgs,
		group: 'discovery',
		scanIncluded: false,
		openWorld: false,
	},
	register_brand_audit_watch: {
		description:
			'Creates a recurring brand-audit watch for a domain on a daily/weekly/monthly cadence. Each run enqueues a fresh brand_audit_batch_start and (when a webhook is configured) POSTs a diff webhook on classification drift. Returns the new watchId. Owner-scoped; per-principal cap of 20 active watches.',
		schema: RegisterBrandAuditWatchArgs,
		group: 'discovery',
		scanIncluded: false,
		mutating: true,
	},
	delete_brand_audit_watch: {
		description:
			'Permanently removes a recurring brand-audit watch by watchId. Owner-scoped — a watchId owned by another principal surfaces as notFound. Returns confirmation of deletion.',
		schema: DeleteBrandAuditWatchArgs,
		group: 'discovery',
		scanIncluded: false,
		openWorld: false,
		mutating: true,
		destructive: true,
		// delete-by-id: re-deleting the same watchId is a no-op (notFound), so the
		// operation is idempotent even though it is destructive (F5).
		idempotent: true,
	},
	scan_buckets_start: {
		description:
			'Start an async cloud-bucket discovery scan for a target domain. Operator-deploy only; targets must be on the recon watchlist; degrades to info when unprovisioned. Returns a scanId (valid 24h) — poll progress with scan_buckets_status and retrieve results with scan_buckets_findings.',
		schema: ScanBucketsStartArgs,
		group: 'intelligence',
		scanIncluded: false,
		mutating: true,
	},
	scan_buckets_status: {
		description:
			'Poll the status of a cloud-bucket discovery scan by scanId from scan_buckets_start. Operator-deploy only; degrades to info when unprovisioned. Returns scan status (running | completed | failed) and progress metadata.',
		schema: ScanBucketsStatusArgs,
		group: 'intelligence',
		scanIncluded: false,
		openWorld: false,
	},
	scan_buckets_findings: {
		description:
			'Retrieve findings from a completed cloud-bucket discovery scan by scanId. Operator-deploy only; degrades to info when unprovisioned. The scanId is required so reads can be owner-scoped; target and provider filters are optional.',
		schema: ScanBucketsFindingsArgs,
		group: 'intelligence',
		scanIncluded: false,
		openWorld: false,
	},
	osint_investigate_domain_start: {
		description:
			'Start an async OSINT investigation for a domain. Operator-deploy only; targets must be on the recon watchlist; degrades to info when unprovisioned. Returns an investigationId (valid 24h) — poll with osint_investigation_status and retrieve results with osint_investigation_report.',
		schema: OsintInvestigateArgs,
		group: 'intelligence',
		scanIncluded: false,
		mutating: true,
	},
	osint_investigate_infrastructure_start: {
		description:
			'Start an async deep-infrastructure OSINT investigation for a query (domain, IP, or org). Operator-deploy only; targets must be on the recon watchlist; degrades to info when unprovisioned. Returns an investigationId (valid 24h) — poll with osint_investigation_status, then osint_investigation_report.',
		schema: OsintInvestigateArgs,
		group: 'intelligence',
		scanIncluded: false,
		mutating: true,
	},
	osint_investigate_supply_chain_start: {
		description:
			'Start an async supply-chain OSINT investigation for a query. Operator-deploy only; targets must be on the recon watchlist; degrades to info when unprovisioned. Returns an investigationId (valid 24h) — poll with osint_investigation_status, then osint_investigation_report.',
		schema: OsintInvestigateArgs,
		group: 'intelligence',
		scanIncluded: false,
		mutating: true,
	},
	osint_investigate_username_start: {
		description:
			'Start an async OSINT investigation for a username (cross-platform presence, breach correlation). Owner/enterprise tier only — people-centric OSINT is restricted to prevent misuse. Returns an investigationId (valid 24h) — poll with osint_investigation_status and retrieve results with osint_investigation_report.',
		schema: OsintInvestigateArgs,
		group: 'intelligence',
		scanIncluded: false,
		mutating: true,
	},
	osint_investigate_email_start: {
		description:
			'Start an async OSINT investigation for an email address (breach exposure, account correlation). Owner/enterprise tier only — people-centric OSINT is restricted to prevent misuse. Returns an investigationId (valid 24h) — poll with osint_investigation_status and retrieve results with osint_investigation_report.',
		schema: OsintInvestigateArgs,
		group: 'intelligence',
		scanIncluded: false,
		mutating: true,
	},
	osint_investigation_status: {
		description:
			'Poll the status of an OSINT investigation by investigationId from an osint_investigate_*_start tool. Operator-deploy only; degrades to info when unprovisioned. Returns current status (running | completed | failed) and progress metadata.',
		schema: OsintInvestigationIdArgs,
		group: 'intelligence',
		scanIncluded: false,
		openWorld: false,
	},
	osint_investigation_report: {
		description:
			'Retrieve the final report of a completed OSINT investigation by investigationId. For a deep_infrastructure or supply_chain investigation the report also composes discover_subdomains for the target (a cached CT sample under `ctDiscovery`, never an inventory). Operator-deploy only; degrades to info when unprovisioned or not yet complete.',
		schema: OsintInvestigationIdArgs,
		group: 'intelligence',
		scanIncluded: false,
	},
	query_signins: {
		description:
			'LIVE PATH NOT YET PRODUCTION-VERIFIED — check the `representative` field on every response: `true` is sample/fallback data and must NOT be used to investigate a real incident, while `false` means the upstream Microsoft Graph read succeeded for that tenant. Query Microsoft Entra sign-in logs for a tenant. Optionally filter by user principal name, failure status, or lookback window. Requires m365Proxy service binding; returns { unprovisioned: true } when absent.',
		schema: QuerySigninsArgs,
		group: 'identity_secops',
		tier: 'protective',
		scanIncluded: false,
	},
	query_ual: {
		description:
			"DEPRECATED — retained only as an internal compatibility tombstone. It never returns audit records and never calls the M365 proxy; authorized calls with valid legacy arguments fail with { ok: false, error: 'query_ual_deprecated' }. Existing validation and authentication gates still run first. No replacement is available in this MCP server. Use Microsoft Purview Audit Search directly for real Microsoft 365 audit data.",
		schema: QueryUalArgs,
		group: 'identity_secops',
		tier: 'protective',
		scanIncluded: false,
		lifecycle: QUERY_UAL_LIFECYCLE,
	},
	get_ca_policies: {
		description:
			'LIVE PATH NOT YET PRODUCTION-VERIFIED — check the `representative` field on every response: `true` is sample/fallback data, while `false` means the upstream Microsoft Graph read succeeded for that tenant. Retrieve Conditional Access policies for a Microsoft Entra tenant. Requires m365Proxy service binding; returns { unprovisioned: true } when absent.',
		schema: GetCaPoliciesArgs,
		group: 'identity_secops',
		tier: 'protective',
		scanIncluded: false,
	},
	assess_coverage: {
		description:
			'LIVE PATH NOT YET PRODUCTION-VERIFIED — check the `representative` field on every response: `true` is sample/fallback data and must NOT be treated as a real assessment, while `false` means the upstream Microsoft Graph read succeeded for that tenant. Respect any `users_not_assessed` or truncation indicators before drawing coverage conclusions. Assess Conditional Access coverage gaps for a Microsoft Entra tenant. Requires m365Proxy service binding; returns { unprovisioned: true } when absent.',
		schema: AssessCoverageArgs,
		group: 'identity_secops',
		tier: 'protective',
		scanIncluded: false,
	},
} satisfies Record<string, ToolDef>;

/**
 * A tool's canonical, published name — the literal key union derived from
 * {@link TOOL_DEFS} (the SSOT). Compile-time-linking a registry to this type
 * turns a typo'd or drifted tool name into a build error instead of a
 * runtime/test-time audit finding.
 */
export type ToolName = keyof typeof TOOL_DEFS;

/**
 * Special-case tools whose `tools/call` `structuredContent` is NOT a `CheckResult`
 * (custom shapes: scan reports, batch arrays, generated records, comparisons,
 * baseline results, etc.). These dispatch outside the `TOOL_REGISTRY` CheckResult
 * path in `handlers/tools.ts` and therefore get NO `outputSchema`.
 *
 * Every other tool flows through the registry path (`buildToolResult(..., result, ...)`
 * where `result: CheckResult`), so its `structuredContent` IS a `CheckResult` and
 * gets the lenient CheckResult `outputSchema`.
 *
 * Exported as the single source of truth for the CheckResult/non-CheckResult
 * partition: it drives `outputSchema` population on `TOOLS` below, and tests
 * import it rather than re-declaring a drift-prone copy (see
 * `test/tool-output-schema.spec.ts`).
 */
export const NON_CHECK_RESULT_TOOLS = new Set<string>([
	'get_access_context',
	'scan_domain',
	'batch_scan',
	'batch_scan_start',
	'batch_scan_status',
	'batch_scan_findings',
	'count_cohort_fields',
	'compare_domains',
	'compare_baseline',
	'generate',
	'get_domain_rank',
	'get_benchmark',
	'get_provider_insights',
	'assess_spoofability',
	'check_resolver_consistency',
	'explain_finding',
	'map_supply_chain',
	'analyze_drift',
	'validate_fix',
	'resolve_spf_chain',
	'discover_subdomains',
	'list_certificates_issued',
	'correlate_certificates',
	'map_compliance',
	// Custom shape: an SgeEvaluation (six three-state controls + evidence), not a
	// CheckResult. Publishing the CheckResult outputSchema would advertise a
	// `score`/`passed` this tool deliberately never computes.
	'sge_quickscan',
	'map_registrar_products',
	'prioritize_portfolio_leads',
	'simulate_attack_paths',
	// discover_brand_domains async trio — custom summary-metadata shape
	'discover_brand_domains_start',
	'discover_brand_domains_status',
	'discover_brand_domains_findings',
	// brand-audit async/watch tools whose rejected requests (invalid input, unknown id, quota,
	// persistence failure) are tool errors carrying a kind-only `structuredContent` (SQ-394). A
	// strict MCP client (TS SDK `callTool`) validates `structuredContent` against `outputSchema`
	// even when `isError` is true, so publishing the CheckResult schema (required score/passed)
	// would turn that clean tool error into a schema-validation exception. Success results are
	// unchanged: they still return the same CheckResult `structuredContent`.
	'brand_audit_batch_start',
	'brand_audit_status',
	'brand_audit_get_report',
	'register_brand_audit_watch',
	'delete_brand_audit_watch',
	// brand_audit_single: success is a CheckResult, but its sync quota refusal is the same kind-only
	// tool error (SQ-397), so the same outputSchema-vs-error-structuredContent reasoning applies.
	'brand_audit_single',
	// OSINT + bucket recon families. These are CheckResult-SHAPED only because the tool
	// registry's return type is CheckResult — nothing in them is a measurement of the
	// target's security posture. Every branch emits `severity: 'info'`, INCLUDING success:
	// `scanBucketsFindings` reports discovered buckets at score 100 / passed true, exactly
	// as the unavailable branch does. Publishing an `outputSchema` that pins `score` and
	// `passed` as required advertises a verdict these tools never compute (#695).
	'osint_investigate_domain_start',
	'osint_investigate_infrastructure_start',
	'osint_investigate_supply_chain_start',
	'osint_investigate_username_start',
	'osint_investigate_email_start',
	'osint_investigation_status',
	'osint_investigation_report',
	'scan_buckets_start',
	'scan_buckets_status',
	'scan_buckets_findings',
	// identity_secops — M365 read tools (custom shape, not CheckResult)
	'query_signins',
	'query_ual',
	'get_ca_policies',
	'assess_coverage',
]);

/** Lenient CheckResult output schema — derived once, shared across all CheckResult tools. */
const CHECK_RESULT_OUTPUT_SCHEMA = buildCheckResultOutputJsonSchema();

function toolAnnotations(name: string, def: ToolDef): NonNullable<McpTool['annotations']> {
	return {
		title: def.lifecycle?.status === 'deprecated' ? `Deprecated: ${toolNameToTitle(name)}` : toolNameToTitle(name),
		readOnlyHint: !def.mutating,
		destructiveHint: Boolean(def.destructive),
		// `!mutating` is the default, but a destructive-but-idempotent op (e.g. a
		// delete-by-id) sets `idempotent: true` explicitly to override it (F5).
		idempotentHint: def.idempotent ?? !def.mutating,
		openWorldHint: def.openWorld ?? true,
	};
}

export const TOOLS: McpTool[] = Object.entries(TOOL_DEFS).map(([name, def]: [string, ToolDef]) => ({
	name,
	description: def.scanIncluded ? `${def.description} Part of scan_domain.` : def.description,
	inputSchema: toInputSchema(def.schema),
	...(NON_CHECK_RESULT_TOOLS.has(name) ? {} : { outputSchema: CHECK_RESULT_OUTPUT_SCHEMA }),
	annotations: toolAnnotations(name, def),
	group: def.group,
	...(def.tier !== undefined && { tier: def.tier }),
	scanIncluded: def.scanIncluded,
	...(def.recommended && { recommended: true as const }),
	...(def.lifecycle !== undefined && { lifecycle: def.lifecycle }),
}));

export { TOOL_SCHEMA_MAP };
