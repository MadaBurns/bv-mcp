// Deploy config: `npm -w packages/bv-ct-index run deploy` (`cf deploy`). Rollback: `npx wrangler rollback --name bv-ct-index`.
// Written in the shape `cf migrate` produces for packages/bv-whois. The sidecar drift gate reads this Worker via the explicit
// `--name` pinned in scripts/sidecar-deploy-drift.ts.
// wrangler.jsonc stays alongside as the TEST-ONLY config (cloudflareTest's `wrangler.configPath` cannot load a cf config). Parity
// between the two (name, compatibilityDate, flags, crons, R2/D1/queue bindings and both consumers, workersDev/previewUrls) is
// asserted by test/audits/infra-probe-wrangler.audit.test.ts.
// The Worker name is exactly `bv-ct-index` (US-12 hard constraint): deploy is upsert-by-name, so a different name would create or
// overwrite some other Worker on the account.
// The D1 database id is an account resource id, so it is NOT committed: the operator exports BV_CT_INDEX_D1_ID (printed by
// `npm run provision:ct-index`) and `cf deploy` evaluates this file in Node with that environment. resolveCtIndexD1Id THROWS on a
// missing, empty, placeholder or non-UUID value, so a deploy without it fails before upload. wrangler.jsonc, the test-only config,
// keeps the YOUR_* placeholder.
import { bindings, defineConfig, triggers } from 'cf/config';
// cf evaluates this file with Node's native ESM loader, which needs the explicit `.ts` extension (tsconfig: allowImportingTsExtensions).
import { CT_INDEX_D1_ID_ENV, resolveCtIndexD1Id } from '../../scripts/ct-index-deploy-ready.ts';

export default defineConfig({
	worker: {
		name: 'bv-ct-index',
		compatibilityDate: '2026-07-29',
		compatibilityFlags: ['global_fetch_strictly_public'],
		entrypoint: 'src/index.ts',
		workersDev: false,
		previewUrls: false,
		// Same as wrangler.jsonc: 1 invocation in 20 is traced, which records where it ran and which region served each D1 query.
		observability: {
			enabled: true,
			traces: {
				enabled: true,
				headSamplingRate: 0.05,
			},
		},
		// Same as wrangler.jsonc `limits.cpu_ms`: compaction jobs need more than the 30 s default (5 min is the consumer maximum).
		limits: {
			cpuMs: 300_000,
		},
		// Same as wrangler.jsonc `placement.region`: fetch() runs beside the Oceania R2 bucket and D1 database, not wherever the
		// calling MCP Worker happens to run. Cloudflare documents a hint as moving fetch() only, so the crons keep running where they do today.
		placement: {
			region: 'aws:ap-southeast-2',
		},
		triggers: [
			// Tailer every minute; compaction planner every 15 min (T0 -> T1 each tick, every tier at :17; src/indexer/plan.ts).
			triggers.scheduled({ schedule: '* * * * *' }),
			triggers.scheduled({ schedule: '2,17,32,47 * * * *' }),
			// Bounded catch-up reader every 2 min, its own invocation apart from the tailer (src/tailer/catchup.ts CATCHUP_CRON).
			triggers.scheduled({ schedule: '*/2 * * * *' }),
			triggers.queue({ name: 'bv-ct-index-entries', maxBatchSize: 100, maxBatchTimeout: 30, maxRetries: 3 }),
			triggers.queue({ name: 'bv-ct-index-compact', maxBatchSize: 1, maxBatchTimeout: 1, maxRetries: 3 }),
			// One tailer shard per invocation; never retried, as the next minute's tick re-plans the same logs.
			triggers.queue({ name: 'bv-ct-index-tail', maxBatchSize: 1, maxBatchTimeout: 1, maxRetries: 0 }),
			triggers.queue({ name: 'bv-ct-index-tail-b', maxBatchSize: 1, maxBatchTimeout: 1, maxRetries: 0 }),
			triggers.queue({ name: 'bv-ct-index-tail-c', maxBatchSize: 1, maxBatchTimeout: 1, maxRetries: 0 }),
			// One catch-up row per invocation, ~115 s each (src/tailer/catchup.ts); its own queue so the tailer's shards, dropped
			// when 50 s old, never wait behind it. At most two rows are dispatched, so at most two run at once.
			triggers.queue({ name: 'bv-ct-index-catchup', maxBatchSize: 1, maxBatchTimeout: 1, maxRetries: 0, maxConcurrency: 2 }),
		],
		env: {
			INDEX: bindings.r2({ name: 'bv-ct-index' }),
			// Resolved at deploy time from BV_CT_INDEX_D1_ID; see the note at the top of this file.
			CURSORS: bindings.d1({ name: 'bv-ct-index-cursors', id: resolveCtIndexD1Id(process.env[CT_INDEX_D1_ID_ENV]) }),
			ENTRIES: bindings.queue({ name: 'bv-ct-index-entries' }),
			COMPACT: bindings.queue({ name: 'bv-ct-index-compact' }),
			// The tailer's shards (src/tailer/fanout.ts): each consumer invocation is its own top-level invocation.
			TAIL: bindings.queue({ name: 'bv-ct-index-tail' }),
			TAIL_B: bindings.queue({ name: 'bv-ct-index-tail-b' }),
			TAIL_C: bindings.queue({ name: 'bv-ct-index-tail-c' }),
			// The bounded catch-up reader's dispatch (src/tailer/catchup.ts): one message per row.
			CATCHUP: bindings.queue({ name: 'bv-ct-index-catchup' }),
			// 'on' makes the tailer carry each certificate's own details (notBefore, serial, key type and bits,
			// signature algorithm, SAN count) on every name row: 13-column rows instead of 7, so runs and queue
			// messages grow. Only rows written from here on gain them -- /cert-meta and /correlate's
			// shared-certificate signal stay null for everything indexed before this deploy. Same value in
			// wrangler.jsonc; the parity audit holds the two together.
			CERT_DETAILS: bindings.text('on'),
			// 'on' makes both entries producers send the compressed form when it is smaller. Same value in wrangler.jsonc.
			// Turning it off, and how far a rollback may go: docs/bv-ct-index-runbook.md §9d.
			QUEUE_COMPRESSION: bindings.text('on'),
			CT_INDEX_ADMIN_KEY: bindings.secret(),
		},
	},
});
