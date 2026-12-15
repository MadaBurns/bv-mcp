// SPDX-License-Identifier: BUSL-1.1

// Tool-name sets derived from TOOL_DEFS plus the NXDOMAIN gate, split out of `handlers/tools.ts`.

import type { CheckCategory } from '../lib/scoring';
import { TOOLS } from '../schemas/tool-definitions';

export { DIRECT_DISPATCH_TOOLS } from './direct-dispatch';

export const DOMAIN_REQUIRED_TOOLS = new Set(
	TOOLS.filter((tool) => Array.isArray(tool.inputSchema.required) && tool.inputSchema.required.includes('domain')).map((tool) => tool.name),
);

/**
 * Internal `/tools/batch` is a fan-out read door, never a generic mutation
 * executor. Derive its allowlist from the tool-definition SSOT so a newly added
 * write/destructive tool is denied by default until it is deliberately exposed
 * through a separately idempotent, quota-aware contract.
 */
export const INTERNAL_BATCH_SAFE_TOOLS = new Set(
	TOOLS.filter(
		(tool) =>
			tool.annotations?.readOnlyHint === true && Array.isArray(tool.inputSchema.required) && tool.inputSchema.required.includes('domain'),
	).map((tool) => tool.name),
);

/**
 * Tools eligible for the request-dedup window (#363 item 3): mutating
 * (`readOnlyHint === false`) AND non-destructive (`destructiveHint === false`).
 * That's the 8 `*_start` / `register_*` creators — the ones a client retry can
 * DUPLICATE. The naturally-idempotent `delete_brand_audit_watch` (destructive)
 * is excluded. Derived from annotations (the SSOT), so a future mutating tool
 * auto-joins — guarded by an exact-set test so that's a conscious decision.
 */
export const MUTATING_DEDUP_TOOLS = new Set(
	TOOLS.filter((tool) => tool.annotations?.readOnlyHint === false && tool.annotations?.destructiveHint === false).map((tool) => tool.name),
);

export function toolRequiresDomain(name: string): boolean {
	return DOMAIN_REQUIRED_TOOLS.has(name);
}

/**
 * #1128 — `TOOL_REGISTRY` tools that abstain on a non-resolving (NXDOMAIN) apex, keyed
 * to the category their result reports. `scan_domain` never runs these on an NXDOMAIN
 * (`buildNonResolvingResult`); called individually they used to score the absence of
 * every record as a measured negative (critical "No SPF record found") or a clean 100
 * (`check_subdomain_takeover`). The gate is applied ONCE at the dispatch boundary in `handleToolsCall` (`tools.ts`),
 * using the same predicate as `scan_domain` (`lib/apex-resolution.ts`).
 *
 * Deliberately NOT gated: tools whose subject is the non-existence itself or whose
 * input is not the apex's own posture — `check_lookalikes` / `check_shadow_domains`
 * (NXDOMAIN permutations/siblings ARE the measurement), `rdap_lookup` (registration
 * data exists independently of DNS delegation), `check_rbl` /
 * `check_realtime_threat_feed` / `check_fast_flux` (reputation of the NAME, listed or
 * not, whether or not it currently resolves), and the rest of the registry, which #1128
 * observed already abstaining or staying neutral on an NXDOMAIN. `check_mta_sts`,
 * `check_bimi` and `check_tlsrpt` were NOT in that group — each emits an absence
 * finding on an NXDOMAIN — and are gated since SQ-268. Six additional checks
 * returned passing scores for NXDOMAIN in the live audit (#1477). Tools outside the registry are
 * not on this path: `check_resolver_consistency` is not gated, and the composites
 * (`assess_spoofability`, `simulate_attack_paths`) apply the same predicate themselves.
 */
export const NXDOMAIN_GATED_TOOLS: Readonly<Record<string, CheckCategory>> = {
	check_spf: 'spf',
	check_dmarc: 'dmarc',
	check_mx: 'mx',
	check_ns: 'ns',
	check_dnssec: 'dnssec',
	check_dnssec_chain: 'dnssec_chain' as CheckCategory,
	check_caa: 'caa',
	check_dkim: 'dkim',
	check_zone_hygiene: 'zone_hygiene',
	check_subdomain_takeover: 'subdomain_takeover',
	check_ssl: 'ssl',
	check_mta_sts: 'mta_sts',
	check_bimi: 'bimi',
	check_tlsrpt: 'tlsrpt',
	check_ptr: 'ptr',
	check_dane: 'dane',
	check_svcb_https: 'svcb_https',
	check_txt_hygiene: 'txt_hygiene',
	check_srv: 'srv',
	check_dnskey_strength: 'dnskey_strength',
};

/**
 * The category to abstain under when `name` is NXDOMAIN-gated for these `args`, else
 * `undefined`. `check_subdomain_takeover` with an explicit `subdomains` list is exempt:
 * full FQDNs there are swept as given and need not sit under the (non-existent) apex.
 */
export function nxdomainGateCategory(name: string, args: Record<string, unknown>): CheckCategory | undefined {
	if (name === 'check_subdomain_takeover' && Array.isArray(args.subdomains) && args.subdomains.length > 0) return undefined;
	return Object.hasOwn(NXDOMAIN_GATED_TOOLS, name) ? NXDOMAIN_GATED_TOOLS[name] : undefined;
}
