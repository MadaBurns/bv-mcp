// SPDX-License-Identifier: BUSL-1.1

/**
 * Scaling roadmap feature flags — TYPED, DEFAULT-OFF readers for the Phase 4
 * seams declared on `BvMcpEnv` (`src/index.ts`).
 *
 * These readers exist so later phases can flip behavior behind a flag without
 * re-deriving env-var parsing in multiple call sites. They are intentionally
 * DEFAULT-OFF: the tenant resolver imports them, and with the backing env vars
 * unset every reader returns the OFF / undefined default — behavior is unchanged
 * from before the flags existed.
 *
 * Phases & decisions: `docs/superpowers/scaling-millions-domains-multitenancy.md`
 * (empirical gates + maintainer §5 decisions in the companion
 * `scaling-gates-resolved.md`).
 *
 * - Phase 4 — Workers-for-Platforms multi-tenancy (per-tenant D1 via dynamic
 *   dispatch instead of a baked binding + redeploy per tenant).
 *
 * R8 quota-sharding and R10 profile-sharding flags are resolved elsewhere
 * (`resolveQuotaShardRouting` in `src/index.ts`, `resolveAccumulatorShardModeFromEnv`
 * in `lib/profile-accumulator.ts`) and are deliberately NOT duplicated here.
 */

/** Minimal env shape the scaling-flag readers consult. Optional everywhere. */
export interface ScalingFlagEnv {
	/** Phase 4 — `'dispatch'` selects Workers-for-Platforms routing (default-OFF). */
	TENANT_ROUTING_MODE?: string;
}

/** Phase 4 tenant routing mode. `'convention'` = today's binding-name string convention (default). */
export type TenantRoutingMode = 'convention' | 'dispatch';

/**
 * Phase 4 — resolve the tenant routing mode from env. DEFAULT-OFF: only the exact
 * string `'dispatch'` selects Workers-for-Platforms dynamic dispatch; anything
 * else (including unset) yields `'convention'`, i.e. the legacy binding-name
 * string convention (today's behavior).
 *
 * TODO(phase-4): branch the tenant resolver on this once
 * `TENANT_DISPATCH_NAMESPACE` is provisioned. See spec Phase-4 routing spike.
 */
export function resolveTenantRoutingMode(env: ScalingFlagEnv): TenantRoutingMode {
	return env.TENANT_ROUTING_MODE === 'dispatch' ? 'dispatch' : 'convention';
}
