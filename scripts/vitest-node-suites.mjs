/**
 * Single source of truth for the test suites that must run in a **Node** pool
 * rather than the Cloudflare Workers pool.
 *
 * These suites shell out to repo scripts / walk the real filesystem via Node
 * built-ins (`node:child_process`, `node:fs`, `node:os`), which do not exist in
 * workerd unless `nodejs_compat` is enabled. Until @cloudflare/vitest-pool-workers
 * 0.21.2 the pool injected `nodejs_compat_v2` unconditionally, so these files
 * happened to load inside the Workers pool; 0.21.2+ resolves Node compatibility
 * from the Worker's own compatibility date/flags (wrangler.jsonc pins
 * 2026-07-29 with no `nodejs_compat`), so the built-ins are correctly gone.
 * They are therefore routed to a dedicated `node` project instead.
 */

/**
 * Node-pool audit suites that the default `npm test` run collects (via the
 * `node` project in vitest.config.ts). Governance gates — they must always run.
 */
export const NODE_POOL_AUDIT_TESTS = [
	'test/audits/claude-activation.node.test.ts',
	'test/audits/operator-door.node.test.ts',
	'test/audits/typecheck-tests-gate.node.test.ts',
	'test/audits/client-ip-header-audit.node.test.ts',
	'test/tenants/cycle-alerts-d1.node.test.ts',
	'test/ct-index-live.node.test.ts',
	'test/scheduled/brand-audit-cron-d1.node.test.ts',
	'test/audits/brand-audit-schema-preflight.node.test.ts',
	// SQ-187: the access-log deploy preflight and operator copy script, both proven against real
	// (Miniflare) D1 databases and a real temp directory.
	'test/audits/access-log-schema-preflight.node.test.ts',
	'test/audits/access-log-copy.node.test.ts',
	// Sweeps every tracked file for the forbidden licence phrasing via
	// `git ls-files` + real node:fs — neither exists in the Workers pool.
	// (Deliberately does not spell the phrase itself: this file is swept too.)
	'test/audits/busl-positioning-sweep.audit.test.ts',
	'test/audits/brand-report-qa-script.node.test.ts',
	'test/audits/brand-report-quality-audit-script.node.test.ts',
	'test/audits/cf-binding-diff.node.test.ts',
	'test/audits/check-bindings.node.test.ts',
	'test/audits/cli-pack-smoke.node.test.ts',
	// SQ-255: evaluates the root cloudflare.config.ts (node:fs overlay read) in every mode.
	'test/audits/cloudflare-config.node.test.ts',
	'test/audits/dependency-license.audit.test.ts',
	// SQ-256: spawns the promote script (and a stand-in cf in a temp tree) with real node:child_process / node:fs.
	'test/audits/deploy-prod-promote.node.test.ts',
	'test/audits/license-headers.audit.test.ts',
	// Imports scripts/ci/live-binding-drift.mjs (node:child_process, node:fs src scan).
	'test/audits/live-binding-drift.node.test.ts',
	'test/audits/overlay-merge.node.test.ts',
	'test/audits/pretooluse-hook-scope.node.test.ts',
	'test/audits/private-config-injection.node.test.ts',
	'test/audits/roaming-owner-provision.node.test.ts',
	'test/audits/repo-safety-push-range-scanner.audit.test.ts',
	'test/audits/score-stability-chaos-script.node.test.ts',
	'test/audits/scoring-version-gate.node.test.ts',
	'test/audits/security-capability-inventory.node.test.ts',
	// Parses src/lib/scoring-version.ts's hand-maintained history comment via
	// real node:fs — the Workers pool has no filesystem (#984 guard).
	'test/scoring-version/model-version-history.node.test.ts',
	// Imports scripts/ci/sidecar-deploy-drift-check.ts (node:child_process) and
	// walks tracked wrangler*.jsonc with real node:fs. In the Workers pool the
	// child_process import is a hard SIGSEGV, not a catchable error.
	'test/audits/sidecar-deploy-drift-check.node.test.ts',
	// Sweeps every tracked file and lockfile for a worm-injected loader via
	// `git ls-files` + real node:fs (the PolinRider repository-poisoning campaign).
	'test/audits/supply-chain-poisoning.audit.test.ts',
	// Reads the sources of the checks with real node:fs, to find every note that says something was not read.
	'test/audits/unread-notes.node.test.ts',
	'test/audits/vitest-workerd-stderr-filter.node.test.ts',
	'test/audits/vitest-windows-ports.node.test.ts',
	// Eager raw-source imports caused workerd exits in full-suite runs under Vitest 5.
	'test/audits/measured-vs-unmeasured-metadata.audit.test.ts',
	'test/audits/no-tracked-secrets.audit.test.ts',
	'test/audits/tenant-reserved-schema.audit.test.ts',
	'test/audits/tool-schema-sync.node.test.ts',
	'test/audits/typesafe-scan-path-isolation.audit.test.ts',
	'test/deploy-dns-checks-build.spec.ts',
];

/**
 * Additional Node-pool suites that the default `npm test` run deliberately does
 * NOT collect: they need Playwright browsers or long real-filesystem walks and
 * are run by dedicated CI jobs (`audit:oss-safety` / "File hygiene check") via
 * `--config vitest.node.config.mts`.
 */
export const NODE_POOL_EXTRA_TESTS = [
	'test/pdf-engine.spec.ts',
	'test/generate-discovery-report.spec.ts',
	'test/audits/workflow-cost.audit.test.ts',
	'test/audits/dns-checks-runtime-agnostic.node.test.ts',
];
