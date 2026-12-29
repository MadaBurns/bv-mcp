// SPDX-License-Identifier: BUSL-1.1

import { describe, expect, it } from 'vitest';
import mainWranglerSource from '../../wrangler.jsonc?raw';
import whoisWranglerSource from '../../packages/bv-whois/wrangler.jsonc?raw';
import infraProbeCfConfigSource from '../../packages/bv-infra-probe/cloudflare.config.ts?raw';
import infraProbeWranglerToolingSource from '../../packages/bv-infra-probe/wrangler.config.ts?raw';
import whoisCfConfigSource from '../../packages/bv-whois/cloudflare.config.ts?raw';
import whoisWranglerToolingSource from '../../packages/bv-whois/wrangler.config.ts?raw';
import ctIndexWranglerSource from '../../packages/bv-ct-index/wrangler.jsonc?raw';
import ctIndexCfConfigSource from '../../packages/bv-ct-index/cloudflare.config.ts?raw';
import ctIndexWranglerToolingSource from '../../packages/bv-ct-index/wrangler.config.ts?raw';
import packageLockSource from '../../package-lock.json?raw';
import deployWorkflowSource from '../../.github/workflows/deploy-prod.yml?raw';

interface WranglerConfig {
	name?: string;
	compatibility_date?: string;
	compatibility_flags?: string[];
	workers_dev?: boolean;
	preview_urls?: boolean;
	vars?: Record<string, unknown>;
	services?: Array<{ binding?: string; service?: string; entrypoint?: string }>;
	kv_namespaces?: Array<{ binding?: string; id?: string }>;
	main?: string;
	routes?: unknown;
	route?: unknown;
	triggers?: { crons?: string[] };
	placement?: { mode?: string; region?: string };
	observability?: { enabled?: boolean; traces?: { enabled?: boolean; head_sampling_rate?: number } };
	r2_buckets?: Array<{ binding?: string; bucket_name?: string }>;
	d1_databases?: Array<{ binding?: string; database_name?: string; database_id?: string }>;
	queues?: {
		producers?: Array<{ binding?: string; queue?: string }>;
		consumers?: Array<{
			queue?: string;
			max_batch_size?: number;
			max_batch_timeout?: number;
			max_retries?: number;
			max_concurrency?: number;
		}>;
	};
	secrets?: { required?: string[] };
}

const mainConfig = JSON.parse(mainWranglerSource) as WranglerConfig;
// bv-whois/wrangler.jsonc carries leading `//` comment lines (test-only config note), which JSON.parse rejects.
const whoisConfig = JSON.parse(whoisWranglerSource.replace(/^\s*\/\/.*$/gm, '')) as WranglerConfig;
const ctIndexConfig = JSON.parse(ctIndexWranglerSource.replace(/^\s*\/\/.*$/gm, '')) as WranglerConfig;

describe('infra probe wrangler wiring', () => {
	it('keeps the bv-whois sidecar off public workers.dev and preview routes', () => {
		expect(whoisConfig.workers_dev, `${whoisConfig.name} must not expose a workers.dev route`).toBe(false);
		expect(whoisConfig.preview_urls, `${whoisConfig.name} must not expose preview URLs`).toBe(false);
	});

	// `deploy:infra-probe` runs `cf deploy` from packages/bv-infra-probe/ (config only — the entry stays in
	// src/). This TS config is the single source of truth for the Worker now that the root
	// wrangler.infra-probe.jsonc is retired (SQ-240); the sidecar drift gate reads it via an explicit
	// `--name` pinned in scripts/sidecar-deploy-drift.ts and audited against `name` here.
	describe('packages/bv-infra-probe/cloudflare.config.ts (cf deploy)', () => {
		const cfName = /\bname:\s*['"]([^'"]+)['"]/.exec(infraProbeCfConfigSource)?.[1];
		const cfCompatibilityDate = /\bcompatibilityDate:\s*['"]([^'"]+)['"]/.exec(infraProbeCfConfigSource)?.[1];

		it('deploys the Worker the main MCP worker binds BV_INFRA_PROBE to', () => {
			expect(cfName).toBe('bv-infra-probe');
			expect(mainConfig.services).toContainEqual({ binding: 'BV_INFRA_PROBE', service: cfName });
		});

		it('keeps the same compatibility date as the MCP worker', () => {
			expect(cfCompatibilityDate).toBe(mainConfig.compatibility_date);
		});

		it('stays off public workers.dev and preview routes', () => {
			expect(infraProbeCfConfigSource).toMatch(/\bworkersDev:\s*false\b/);
			expect(infraProbeCfConfigSource).toMatch(/\bpreviewUrls:\s*false\b/);
		});

		it('declares no bindings or triggers (the probe is called only via the service binding, with no cron)', () => {
			expect(infraProbeCfConfigSource).not.toMatch(/\bbindings\./);
			expect(infraProbeCfConfigSource).not.toMatch(/\btriggers\./);
			// Raw-object-literal form: cf's schema keeps bindings under `env:` and triggers under `triggers:`.
			expect(infraProbeCfConfigSource).not.toMatch(/\benv\s*:/);
			expect(infraProbeCfConfigSource).not.toMatch(/\btriggers\s*:/);
		});

		it('points at the entry that stays in the main Worker tree', () => {
			expect(infraProbeCfConfigSource).toMatch(/\bentrypoint:\s*['"]\.\.\/\.\.\/src\/workers\/infra-probe\.ts['"]/);
		});

		it('uploads source maps via the wrangler tooling config', () => {
			expect(infraProbeWranglerToolingSource).toMatch(/\buploadSourceMaps:\s*true\b/);
		});

		// cf discovers wrangler ONLY at <package>/node_modules/wrangler (no upward resolution). npm hoists a
		// wrangler that satisfies the root's version to the root, so this package pins a version the root does not
		// hold; if a bump makes it match, it re-hoists and `cf build` fails with "wrangler ... is not installed".
		it('keeps a nested wrangler install so cf can discover it', () => {
			expect(packageLockSource).toContain('"packages/bv-infra-probe/node_modules/wrangler"');
		});
	});

	// `deploy:whois` runs `cf deploy` from packages/bv-whois/. cloudflare.config.ts is the deploy config; wrangler.jsonc stays
	// as the TEST-ONLY config (cloudflareTest cannot load a cf config), so the two must agree on everything that matters at runtime.
	describe('packages/bv-whois/cloudflare.config.ts (cf deploy) parity with wrangler.jsonc', () => {
		const cfName = /\bname:\s*['"]([^'"]+)['"]/.exec(whoisCfConfigSource)?.[1];
		const cfCompatibilityDate = /\bcompatibilityDate:\s*['"]([^'"]+)['"]/.exec(whoisCfConfigSource)?.[1];
		const cfFlags = [...(/\bcompatibilityFlags:\s*\[([^\]]*)\]/.exec(whoisCfConfigSource)?.[1] ?? '').matchAll(/['"]([^'"]+)['"]/g)].map(
			(m) => m[1],
		);
		const cfKv = /\b(\w+):\s*bindings\.kv\(\s*\{\s*id:\s*['"]([^'"]+)['"]/.exec(whoisCfConfigSource);
		const jsoncKv = whoisConfig.kv_namespaces?.[0];

		it('deploys the same Worker name as the test config', () => {
			expect(cfName).toBe('bv-whois');
			expect(cfName).toBe(whoisConfig.name);
		});

		it('keeps the same compatibility date as the test config and the MCP worker', () => {
			expect(cfCompatibilityDate).toBe(whoisConfig.compatibility_date);
			expect(cfCompatibilityDate).toBe(mainConfig.compatibility_date);
		});

		it('carries both compatibility flags of the test config', () => {
			expect(whoisConfig.compatibility_flags).toEqual(expect.arrayContaining(['global_fetch_strictly_public', 'nodejs_compat']));
			expect([...cfFlags].sort()).toEqual([...(whoisConfig.compatibility_flags ?? [])].sort());
		});

		it('declares the WHOIS_CACHE KV binding with the same id as the test config', () => {
			expect(whoisConfig.kv_namespaces).toHaveLength(1);
			expect(jsoncKv?.binding).toBe('WHOIS_CACHE');
			expect(cfKv?.[1]).toBe(jsoncKv?.binding);
			expect(cfKv?.[2]).toBe(jsoncKv?.id);
		});

		it('stays off public workers.dev and preview routes', () => {
			expect(whoisCfConfigSource).toMatch(/\bworkersDev:\s*false\b/);
			expect(whoisCfConfigSource).toMatch(/\bpreviewUrls:\s*false\b/);
		});

		it('points at the same entry as the test config', () => {
			expect(whoisCfConfigSource).toMatch(/\bentrypoint:\s*['"]src\/index\.ts['"]/);
		});

		it('uploads source maps via the wrangler tooling config', () => {
			expect(whoisWranglerToolingSource).toMatch(/\buploadSourceMaps:\s*true\b/);
		});

		// Same constraint as bv-infra-probe: cf finds wrangler only at <package>/node_modules/wrangler.
		it('keeps a nested wrangler install so cf can discover it', () => {
			expect(packageLockSource).toContain('"packages/bv-whois/node_modules/wrangler"');
		});
	});

	// `deploy:ct-index` runs `cf deploy` from packages/bv-ct-index/. Same split as bv-whois: cloudflare.config.ts deploys,
	// wrangler.jsonc is the TEST-ONLY config, so the two must agree on everything that matters at runtime.
	describe('packages/bv-ct-index/cloudflare.config.ts (cf deploy) parity with wrangler.jsonc', () => {
		const src = ctIndexCfConfigSource;
		const one = (re: RegExp) => re.exec(src)?.slice(1) ?? [];
		// Without whole-line `//` comments, so a switch that has been commented out does not count as set.
		const uncommented = src.replace(/^\s*\/\/.*$/gm, '');
		// Every `triggers.queue({...})` consumer in the cf config, keyed by queue name, in source order.
		const cfConsumers = new Map(
			[...src.matchAll(/\btriggers\.queue\((\{[^}]*\})\)/g)].map((m) => [/\bname:\s*['"]([^'"]+)['"]/.exec(m[1]!)?.[1], m[1]!] as const),
		);
		const consumerField = (consumerSource: string, field: string) => Number(new RegExp(`\\b${field}:\\s*(\\d+)`).exec(consumerSource)?.[1]);

		it('deploys exactly the Worker named bv-ct-index, as the test config does', () => {
			// US-12 hard constraint: deploy is upsert-by-name, so any other name would create or overwrite a different Worker.
			expect(one(/\bname:\s*['"]([^'"]+)['"]/)[0]).toBe('bv-ct-index');
			expect(ctIndexConfig.name).toBe('bv-ct-index');
		});

		it('keeps the compatibility date and flags of the test config and the MCP worker', () => {
			expect(one(/\bcompatibilityDate:\s*['"]([^'"]+)['"]/)[0]).toBe(ctIndexConfig.compatibility_date);
			expect(ctIndexConfig.compatibility_date).toBe(mainConfig.compatibility_date);
			const cfFlags = [...(one(/\bcompatibilityFlags:\s*\[([^\]]*)\]/)[0] ?? '').matchAll(/['"]([^'"]+)['"]/g)].map((m) => m[1]);
			expect(cfFlags).toEqual(ctIndexConfig.compatibility_flags);
		});

		it('runs the tailer cron every minute, the compaction planner every 15 min and the catch-up reader every 2 min, in both configs', () => {
			const cfCrons = [...src.matchAll(/\btriggers\.scheduled\(\{\s*schedule:\s*['"]([^'"]+)['"]/g)].map((m) => m[1]);
			// SQ-402: T0 -> T1 every tick, every tier at :17 (packages/bv-ct-index/src/indexer/plan.ts COMPACTION_CRON).
			// The catch-up reader (src/tailer/catchup.ts CATCHUP_CRON) has its own cron so it never shares the tailer's invocation.
			expect(ctIndexConfig.triggers?.crons).toEqual(['* * * * *', '2,17,32,47 * * * *', '*/2 * * * *']);
			expect(cfCrons).toEqual(ctIndexConfig.triggers?.crons);
		});

		it("sets CERT_DETAILS to 'on' in BOTH configs, so the tailer's certificate details cannot drift off one of them", () => {
			// The tailer tests `env.CERT_DETAILS === 'on'` (packages/bv-ct-index/src/tailer/index.ts), so any other value,
			// or the var missing from the DEPLOY config, silently stops serial/notBefore being written -- and /cert-meta
			// and /correlate's shared-certificate signal then answer null forever for rows written while it was off.
			expect(ctIndexConfig.vars?.CERT_DETAILS).toBe('on');
			expect(/\bCERT_DETAILS:\s*bindings\.text\(\s*['"]([^'"]+)['"]\s*\)/.exec(uncommented)?.[1]).toBe('on');
		});

		it("sets QUEUE_COMPRESSION to 'on' in BOTH configs, so queue compression cannot drift off one of them", () => {
			// Both producers test `env.QUEUE_COMPRESSION === 'on'` (packages/bv-ct-index/src/tailer/index.ts and catchup.ts),
			// so any other value, or the var missing from the DEPLOY config, silently sends plain batches again.
			expect(ctIndexConfig.vars?.QUEUE_COMPRESSION).toBe('on');
			expect(/\bQUEUE_COMPRESSION:\s*bindings\.text\(\s*['"]([^'"]+)['"]\s*\)/.exec(uncommented)?.[1]).toBe('on');
		});

		it('places fetch() beside the Oceania storage with the same region hint in both configs', () => {
			// The bucket and the database are both in Oceania, and a first-page read makes several serial round trips to them
			// inside a 1500 ms deadline. A hint in only one file would leave the deployed Worker running wherever its caller does.
			expect(ctIndexConfig.placement?.region).toBe('aws:ap-southeast-2');
			expect(one(/\bplacement:\s*\{\s*region:\s*['"]([^'"]+)['"]/)).toEqual([ctIndexConfig.placement?.region]);
		});

		it('traces the same sampled share of invocations in both configs', () => {
			// Traces are the only record of where an invocation ran and which region served its D1 queries; stored traces are
			// billed, so the rate is pinned: a drift to 1 in either file would trace every queue and cron invocation.
			expect(ctIndexConfig.observability?.traces).toEqual({ enabled: true, head_sampling_rate: 0.05 });
			expect(one(/\btraces:\s*\{\s*enabled:\s*(true|false),\s*headSamplingRate:\s*([\d.]+)/)).toEqual(['true', '0.05']);
		});

		it('binds the same R2 bucket, D1 database (id injected at deploy time) and queue producers as the test config', () => {
			expect(ctIndexConfig.r2_buckets).toEqual([{ binding: 'INDEX', bucket_name: 'bv-ct-index' }]);
			expect(one(/\bINDEX:\s*bindings\.r2\(\{\s*name:\s*['"]([^'"]+)['"]/)).toEqual(['bv-ct-index']);

			const d1 = ctIndexConfig.d1_databases ?? [];
			expect(d1).toHaveLength(1);
			expect(d1[0]?.binding).toBe('CURSORS');
			expect(d1[0]?.database_name).toBe('bv-ct-index-cursors');
			// The id is NOT in the cf config: a real account resource id must not be committed, and the deploy tree must stay clean.
			// It comes from BV_CT_INDEX_D1_ID through resolveCtIndexD1Id (fails closed); the test config keeps the YOUR_* placeholder.
			expect(one(/\bCURSORS:\s*bindings\.d1\(\{\s*name:\s*['"]([^'"]+)['"]/)).toEqual([d1[0]?.database_name]);
			expect(src).toMatch(/\bid:\s*resolveCtIndexD1Id\(process\.env\[CT_INDEX_D1_ID_ENV\]\)/);
			expect(src).not.toContain('YOUR_BV_CT_INDEX_CURSORS_D1_DATABASE_ID');
			expect(d1[0]?.database_id).toBe('YOUR_BV_CT_INDEX_CURSORS_D1_DATABASE_ID');

			expect(ctIndexConfig.queues?.producers).toEqual([
				{ binding: 'ENTRIES', queue: 'bv-ct-index-entries' },
				{ binding: 'COMPACT', queue: 'bv-ct-index-compact' },
				{ binding: 'TAIL', queue: 'bv-ct-index-tail' },
				{ binding: 'TAIL_B', queue: 'bv-ct-index-tail-b' },
				{ binding: 'TAIL_C', queue: 'bv-ct-index-tail-c' },
				{ binding: 'CATCHUP', queue: 'bv-ct-index-catchup' },
			]);
			expect(one(/\bENTRIES:\s*bindings\.queue\(\{\s*name:\s*['"]([^'"]+)['"]/)).toEqual(['bv-ct-index-entries']);
			expect(one(/\bCOMPACT:\s*bindings\.queue\(\{\s*name:\s*['"]([^'"]+)['"]/)).toEqual(['bv-ct-index-compact']);
			expect(one(/\bTAIL:\s*bindings\.queue\(\{\s*name:\s*['"]([^'"]+)['"]/)).toEqual(['bv-ct-index-tail']);
			expect(one(/\bTAIL_B:\s*bindings\.queue\(\{\s*name:\s*['"]([^'"]+)['"]/)).toEqual(['bv-ct-index-tail-b']);
			expect(one(/\bTAIL_C:\s*bindings\.queue\(\{\s*name:\s*['"]([^'"]+)['"]/)).toEqual(['bv-ct-index-tail-c']);
			expect(one(/\bCATCHUP:\s*bindings\.queue\(\{\s*name:\s*['"]([^'"]+)['"]/)).toEqual(['bv-ct-index-catchup']);
		});

		it('consumes its six queues with the same bounded batch settings as the test config', () => {
			const consumers = ctIndexConfig.queues?.consumers ?? [];
			expect(consumers.map((c) => c.queue)).toEqual([
				'bv-ct-index-entries',
				'bv-ct-index-compact',
				'bv-ct-index-tail',
				'bv-ct-index-tail-b',
				'bv-ct-index-tail-c',
				'bv-ct-index-catchup',
			]);
			expect([...cfConsumers.keys()]).toEqual(consumers.map((c) => c.queue));
			for (const consumer of consumers) {
				const cfConsumer = cfConsumers.get(consumer.queue) ?? '';
				expect(consumer.max_batch_size, consumer.queue).toBeGreaterThan(0);
				expect(consumer.max_batch_timeout, consumer.queue).toBeGreaterThan(0);
				expect(consumerField(cfConsumer, 'maxBatchSize'), consumer.queue).toBe(consumer.max_batch_size);
				expect(consumerField(cfConsumer, 'maxBatchTimeout'), consumer.queue).toBe(consumer.max_batch_timeout);
				expect(consumerField(cfConsumer, 'maxRetries'), consumer.queue).toBe(consumer.max_retries);
				if (consumer.max_concurrency !== undefined)
					expect(consumerField(cfConsumer, 'maxConcurrency'), consumer.queue).toBe(consumer.max_concurrency);
				else expect(cfConsumer, consumer.queue).not.toMatch(/maxConcurrency/);
			}
			// Contract v2 pins the indexer's batch size: each invocation writes exactly one T0 run.
			expect(consumers[0]?.max_batch_size).toBe(100);
			// One tailer shard per invocation, never retried: a retry would overlap the next minute's tick.
			for (const queue of consumers.slice(2, 5)) expect(queue).toMatchObject({ max_batch_size: 1, max_batch_timeout: 1, max_retries: 0 });
			// Catch-up rows run ~2 min each on their own queue, so the tailer's shards (dropped when 50 s old) never wait behind them;
			// a dispatch is at most two rows, so two consumers at most.
			expect(consumers[5]).toMatchObject({ queue: 'bv-ct-index-catchup', max_batch_size: 1, max_retries: 0, max_concurrency: 2 });
		});

		it('fans the tailer out over a queue, not a service binding (a bound Worker shares the caller connection limit)', () => {
			expect(ctIndexConfig.services).toBeUndefined();
			expect(src).not.toMatch(/bindings\.worker\(/);
		});

		it('requires the CT_INDEX_ADMIN_KEY secret in both configs', () => {
			expect(ctIndexConfig.secrets?.required).toEqual(['CT_INDEX_ADMIN_KEY']);
			expect(src).toMatch(/\bCT_INDEX_ADMIN_KEY:\s*bindings\.secret\(\)/);
		});

		it('stays off workers.dev, preview URLs and routes', () => {
			expect(ctIndexConfig.workers_dev).toBe(false);
			expect(ctIndexConfig.preview_urls).toBe(false);
			expect(ctIndexConfig.routes).toBeUndefined();
			expect(ctIndexConfig.route).toBeUndefined();
			expect(src).toMatch(/\bworkersDev:\s*false\b/);
			expect(src).toMatch(/\bpreviewUrls:\s*false\b/);
			expect(src).not.toMatch(/\b(routes|domains)\s*:/);
		});

		it('points at the same entry as the test config', () => {
			expect(ctIndexConfig.main).toBe('src/index.ts');
			expect(src).toMatch(/\bentrypoint:\s*['"]src\/index\.ts['"]/);
		});

		it('uploads source maps via the wrangler tooling config', () => {
			expect(ctIndexWranglerToolingSource).toMatch(/\buploadSourceMaps:\s*true\b/);
		});

		// Same constraint as bv-whois: cf finds wrangler only at <package>/node_modules/wrangler.
		it('keeps a nested wrangler install so cf can discover it', () => {
			expect(packageLockSource).toContain('"packages/bv-ct-index/node_modules/wrangler"');
		});
	});

	// Until #717/#718 this test pinned the infra-probe deploy INSIDE publish.yml's
	// `deploy-cloudflare` job, and asserted it sat after that job's `exit 1`
	// guard — i.e. it pinned a step that could never run, which is why the claim
	// "publish.yml deploys the probe worker before the main one" was false for as
	// long as it was written down. The step now lives on the one deploy path that
	// actually ships (deploy-prod.yml), so the ordering is a real invariant:
	// the main Worker's BV_INFRA_PROBE service binding targets `bv-infra-probe`
	// by name, so that Worker must exist before the binding can resolve.
	it('deploys the infra probe worker before the main Worker on the authoritative deploy path', () => {
		// Anchor on the `run:` step bodies, not bare command text — the file's
		// header comment also names `npm run deploy:prod`, and matching that
		// would compare a comment's position against a step's.
		const infraDeployIndex = deployWorkflowSource.indexOf('run: npm run deploy:infra-probe');
		const mainDeployIndex = deployWorkflowSource.indexOf('run: npm run deploy:prod');

		expect(infraDeployIndex, 'deploy-prod.yml must deploy the infra probe worker via the gated npm script').toBeGreaterThan(-1);
		expect(mainDeployIndex, 'deploy-prod.yml must deploy the main Worker via deploy:prod').toBeGreaterThan(-1);
		expect(infraDeployIndex, 'the infra probe must be deployed BEFORE the Worker that binds to it').toBeLessThan(mainDeployIndex);
	});

	it('does not ship the infra probe worker via a raw wrangler call, bypassing the gated npm script', () => {
		expect(deployWorkflowSource, 'deploy-prod.yml must use npm run deploy:infra-probe, not a bare wrangler deploy').not.toContain(
			'run: npx wrangler deploy -c wrangler.infra-probe.jsonc',
		);
	});

	// The removed jobs were reachable-looking dead ends: `exit 1` as step one,
	// under `environment: production`, so each tag queued an approval that could
	// only fail. Re-adding one is a regression, not a rollback.
	it('keeps the fenced-off "CI deploy is not supported" stub out of the tree', () => {
		expect(deployWorkflowSource, 'deploy-prod.yml must be a real deploy, not a fenced-off stub').not.toContain(
			'CI deploy is not supported',
		);
	});
});
