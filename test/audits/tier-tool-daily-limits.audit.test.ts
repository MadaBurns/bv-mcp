// SPDX-License-Identifier: BUSL-1.1
//
// Audit test: TIER_TOOL_DAILY_LIMITS values match the published pricing matrix.
//
// Background: `TIER_DAILY_LIMITS` sets a flat per-tool daily cap by tier.
// `TIER_TOOL_DAILY_LIMITS` overrides specific (tier, tool) pairs — used to give
// `partner` higher caps on common tools, `agent` zero caps on brand-audit
// (a paid feature), and `developer`/`enterprise` explicit brand-audit ceilings.
//
// The existing `test/audits/brand-audit-quota.audit.test.ts` pins
// `BRAND_AUDIT_QUOTAS` (monthly per-tier). This complements it by pinning the
// daily-per-tool overrides — without this lock, silent drift between the
// pricing matrix and the runtime config would only surface in customer
// support tickets.
//
// Per testing-methodology.md principle 4 — audit tests replace review checklists.

import { describe, it, expect } from 'vitest';
import { TIER_AGGREGATE_DAILY_LIMITS, TIER_DAILY_LIMITS, TIER_TOOL_DAILY_LIMITS, TIER_CONCURRENT_LIMITS } from '../../src/lib/config';

const ALL_TIERS = ['free', 'agent', 'developer', 'enterprise', 'partner', 'owner'] as const;

const BRAND_AUDIT_TOOLS = [
	'brand_audit_single',
	'brand_audit_batch_start',
	'brand_audit_status',
	'brand_audit_get_report',
	'list_brand_audit_watches',
	'register_brand_audit_watch',
	'delete_brand_audit_watch',
] as const;

const IDENTITY_SECOPS_TOOLS = ['query_signins', 'query_ual', 'get_ca_policies', 'assess_coverage'] as const;

describe('TIER_DAILY_LIMITS audit (flat per-tier defaults)', () => {
	it('covers every tier from the McpApiKeyTier union', () => {
		expect(new Set(Object.keys(TIER_DAILY_LIMITS))).toEqual(new Set(ALL_TIERS));
	});

	it('locks the documented per-tier daily values', () => {
		// These values are the published pricing-matrix baseline. Any drift requires an
		// explicit doc update + audit-test update — it MUST be a deliberate decision.
		expect(TIER_DAILY_LIMITS).toEqual({
			free: 50,
			agent: 200,
			developer: 500,
			enterprise: 10_000,
			partner: 100_000,
			owner: Infinity,
		});
	});

	it('paid tiers form a non-decreasing series (free ≤ agent ≤ developer ≤ enterprise ≤ partner ≤ owner)', () => {
		expect(TIER_DAILY_LIMITS.free).toBeLessThanOrEqual(TIER_DAILY_LIMITS.agent);
		expect(TIER_DAILY_LIMITS.agent).toBeLessThanOrEqual(TIER_DAILY_LIMITS.developer);
		expect(TIER_DAILY_LIMITS.developer).toBeLessThanOrEqual(TIER_DAILY_LIMITS.enterprise);
		expect(TIER_DAILY_LIMITS.enterprise).toBeLessThanOrEqual(TIER_DAILY_LIMITS.partner);
		expect(TIER_DAILY_LIMITS.partner).toBeLessThanOrEqual(TIER_DAILY_LIMITS.owner);
	});
});

describe('TIER_AGGREGATE_DAILY_LIMITS audit (per-key total across all tools, SQ-494)', () => {
	it('covers every tier from the McpApiKeyTier union', () => {
		expect(new Set(Object.keys(TIER_AGGREGATE_DAILY_LIMITS))).toEqual(new Set(ALL_TIERS));
	});

	it('locks the starting values (operator sign-off pending; free/owner uncapped)', () => {
		expect(TIER_AGGREGATE_DAILY_LIMITS).toEqual({
			free: Infinity,
			agent: 2_000,
			developer: 5_000,
			enterprise: 50_000,
			partner: 100_000,
			owner: Infinity,
		});
	});

	it('never undercuts a per-tool cap of the same tier (that per-tool cap would be unreachable)', () => {
		for (const tier of ALL_TIERS) {
			// Partner is the one deliberate exception, pinned by the next test.
			if (tier === 'partner') continue;
			const perToolCaps = [TIER_DAILY_LIMITS[tier], ...Object.values(TIER_TOOL_DAILY_LIMITS[tier] ?? {})];
			expect(TIER_AGGREGATE_DAILY_LIMITS[tier], tier).toBeGreaterThanOrEqual(Math.max(...perToolCaps));
		}
	});

	it('the partner total equals the flat per-tool limit and binds before the larger per-tool overrides', () => {
		// The overrides above the total (scan_domain at 2.5M, the 500k checks) are kept on purpose, so
		// raising the one total is enough to open them for a contract that needs it.
		expect(TIER_AGGREGATE_DAILY_LIMITS.partner).toBe(TIER_DAILY_LIMITS.partner);
		expect(TIER_TOOL_DAILY_LIMITS.partner?.scan_domain).toBeGreaterThan(TIER_AGGREGATE_DAILY_LIMITS.partner);
	});

	it('capped tiers form a non-decreasing series (agent ≤ developer ≤ enterprise ≤ partner)', () => {
		expect(TIER_AGGREGATE_DAILY_LIMITS.agent).toBeLessThanOrEqual(TIER_AGGREGATE_DAILY_LIMITS.developer);
		expect(TIER_AGGREGATE_DAILY_LIMITS.developer).toBeLessThanOrEqual(TIER_AGGREGATE_DAILY_LIMITS.enterprise);
		expect(TIER_AGGREGATE_DAILY_LIMITS.enterprise).toBeLessThanOrEqual(TIER_AGGREGATE_DAILY_LIMITS.partner);
	});
});

describe('TIER_TOOL_DAILY_LIMITS audit (per-tool per-tier overrides)', () => {
	it('brand-audit family is zero for agent (paid feature; double-locks with BRAND_AUDIT_QUOTAS.agent = 0)', () => {
		const agentOverrides = TIER_TOOL_DAILY_LIMITS.agent ?? {};
		for (const tool of BRAND_AUDIT_TOOLS) {
			expect(agentOverrides[tool], `agent tier must have explicit 0 for ${tool}`).toBe(0);
		}
	});

	it('developer brand-audit ceilings match the published monthly tier (50 audits/month, 5000 read calls/day)', () => {
		const developerOverrides = TIER_TOOL_DAILY_LIMITS.developer ?? {};
		expect(pick(developerOverrides, BRAND_AUDIT_TOOLS)).toEqual({
			brand_audit_single: 50,
			brand_audit_batch_start: 50,
			brand_audit_status: 5_000,
			brand_audit_get_report: 5_000,
			list_brand_audit_watches: 20,
			register_brand_audit_watch: 20,
			delete_brand_audit_watch: 20,
		});
	});

	it('enterprise brand-audit ceilings match the published monthly tier (500 audits/month, 25k read calls/day)', () => {
		const enterpriseOverrides = TIER_TOOL_DAILY_LIMITS.enterprise ?? {};
		expect(pick(enterpriseOverrides, BRAND_AUDIT_TOOLS)).toEqual({
			brand_audit_single: 500,
			brand_audit_batch_start: 500,
			brand_audit_status: 25_000,
			brand_audit_get_report: 25_000,
			list_brand_audit_watches: 100,
			register_brand_audit_watch: 100,
			delete_brand_audit_watch: 100,
		});
	});

	it('partner brand-audit ceilings are between developer and enterprise (200 audits, 10k read calls)', () => {
		// Partner is an operator-deploy tier, between developer (50/month) and
		// enterprise (500/month). The daily-per-tool caps mirror that monthly budget
		// because brand audits are multi-minute operations: a customer who is
		// allowed 200/month should not be allowed to burn 500 in one day.
		const partnerOverrides = TIER_TOOL_DAILY_LIMITS.partner ?? {};
		expect(partnerOverrides.brand_audit_single).toBe(200);
		expect(partnerOverrides.brand_audit_batch_start).toBe(200);
		expect(partnerOverrides.list_brand_audit_watches).toBe(100);
		expect(partnerOverrides.register_brand_audit_watch).toBe(100);
		expect(partnerOverrides.delete_brand_audit_watch).toBe(100);
		// Non-brand_audit partner overrides exist too; we only lock the brand-audit
		// subset here to keep the audit scoped to the paywall-relevant rows.
	});

	it('brand-audit daily caps are non-decreasing across paid tiers (developer ≤ partner ≤ enterprise) for write ops', () => {
		const dev = TIER_TOOL_DAILY_LIMITS.developer ?? {};
		const part = TIER_TOOL_DAILY_LIMITS.partner ?? {};
		const ent = TIER_TOOL_DAILY_LIMITS.enterprise ?? {};
		for (const tool of ['brand_audit_single', 'brand_audit_batch_start'] as const) {
			expect(dev[tool], `${tool}: developer ≤ partner`).toBeLessThanOrEqual(part[tool] ?? Infinity);
			expect(part[tool], `${tool}: partner ≤ enterprise`).toBeLessThanOrEqual(ent[tool] ?? Infinity);
		}
	});

	it('identity-secops M365 tools are paid-only and explicitly bounded per principal', () => {
		const free = TIER_TOOL_DAILY_LIMITS.free ?? {};
		const agent = TIER_TOOL_DAILY_LIMITS.agent ?? {};
		const developer = TIER_TOOL_DAILY_LIMITS.developer ?? {};
		const enterprise = TIER_TOOL_DAILY_LIMITS.enterprise ?? {};
		const partner = TIER_TOOL_DAILY_LIMITS.partner ?? {};

		for (const tool of IDENTITY_SECOPS_TOOLS) {
			expect(free[tool], `${tool}: free must be blocked`).toBe(0);
			expect(agent[tool], `${tool}: agent must be blocked`).toBe(0);
			expect(developer[tool], `${tool}: developer daily cap`).toBe(100);
			expect(enterprise[tool], `${tool}: enterprise daily cap`).toBe(2_000);
			expect(partner[tool], `${tool}: partner daily cap`).toBe(2_000);
		}
	});

	it('partner override map covers every tool listed in TIER_TOOL_DAILY_LIMITS.partner from the pricing matrix', () => {
		// Partner is a special operator-deploy tier with elevated caps. This test
		// pins which tools have per-partner overrides — adding new partner override
		// rows requires explicit update here.
		const partner = TIER_TOOL_DAILY_LIMITS.partner ?? {};
		const expectedKeys = new Set([
			'get_access_context', // Explicit unmetered metadata inventory entry; execution bypasses counters.
			// Zeroed: these two need enterprise.
			'osint_investigate_username_start',
			'osint_investigate_email_start',
			'scan_domain',
			'scan',
			'compare_baseline',
			'check_spf',
			'check_dmarc',
			'check_dkim',
			'check_mx',
			'check_ns',
			'check_ssl',
			'check_dnssec',
			'check_mta_sts',
			'check_caa',
			'check_bimi',
			'check_tlsrpt',
			'check_lookalikes',
			'check_shadow_domains',
			'check_txt_hygiene',
			'check_http_security',
			'check_dane',
			'check_ptr',
			'check_mx_reputation',
			'check_srv',
			'check_zone_hygiene',
			'check_subdomailing',
			'explain_finding',
			'discover_brand_domains',
			'brand_audit_single',
			'brand_audit_batch_start',
			'brand_audit_status',
			'brand_audit_get_report',
			'list_brand_audit_watches',
			'register_brand_audit_watch',
			'delete_brand_audit_watch',
			'query_signins',
			'query_ual',
			'get_ca_policies',
			'assess_coverage',
		]);
		expect(new Set(Object.keys(partner))).toEqual(expectedKeys);
	});
});

describe('TIER_CONCURRENT_LIMITS audit', () => {
	it('locks the published concurrency caps', () => {
		expect(TIER_CONCURRENT_LIMITS).toEqual({
			free: 3,
			agent: 5,
			developer: 10,
			enterprise: 25,
			partner: 50,
			owner: Infinity,
		});
	});
});

function pick<T extends readonly string[]>(source: Record<string, number>, keys: T): Record<T[number], number | undefined> {
	return Object.fromEntries(keys.map((key) => [key, source[key]])) as Record<T[number], number | undefined>;
}
