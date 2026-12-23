// SPDX-License-Identifier: BUSL-1.1

/**
 * Integration (real pipeline, queue consumer, reaper and report tools on a real D1; stubbed discovery, registrar and
 * queues): a failed lookup never reads as a change on a watch, and a failed second pass never costs the first result.
 */

import { env } from 'cloudflare:test';
import { beforeAll, describe, expect, it } from 'vitest';
import { runBrandAuditPipeline } from '../src/lib/brand-audit-pipeline';
import { BRAND_AUDIT_TARGET_DEADLINE_MS, reapStuckBrandAudits, STUCK_TARGET_THRESHOLD_MS } from '../src/lib/brand-audit-reaper';
import { buildCheckResult, createFinding, type CheckResult } from '../src/lib/scoring';
import { processBrandAuditMessage, type BrandAuditConsumerDeps, type BrandAuditQueueMessage } from '../src/queue/brand-audit-consumer';
import { brandAuditGetReport } from '../src/tools/brand-audit-get-report';
import { brandAuditStatus } from '../src/tools/brand-audit-status';

const db = (env as unknown as { BRAND_AUDIT_DB: D1Database }).BRAND_AUDIT_DB;
const BRAND = 'example.com';
const OWNER = 'owner-1';
const NOW = 1_800_000_000_000;

// Mirrors the production tables (src/lib/db/brand-audit-schema.ts).
const SCHEMA = [
	'CREATE TABLE IF NOT EXISTS brand_audits (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, status TEXT NOT NULL, total_targets INTEGER NOT NULL, completed_targets INTEGER NOT NULL DEFAULT 0, format TEXT NOT NULL, results_json TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, completed_at INTEGER)',
	'CREATE TABLE IF NOT EXISTS brand_audit_targets (audit_id TEXT NOT NULL REFERENCES brand_audits(id), target TEXT NOT NULL, status TEXT NOT NULL, result_json TEXT, pdf_r2_key TEXT, error TEXT, created_at INTEGER NOT NULL, completed_at INTEGER, PRIMARY KEY (audit_id, target))',
	'CREATE TABLE IF NOT EXISTS brand_audit_steps (audit_id TEXT NOT NULL, target TEXT NOT NULL, step TEXT NOT NULL, status TEXT NOT NULL, payload_json TEXT, error TEXT, updated_at INTEGER NOT NULL, PRIMARY KEY (audit_id, target, step))',
	'CREATE TABLE IF NOT EXISTS brand_audit_watches (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, domain TEXT NOT NULL, interval TEXT NOT NULL, webhook_url TEXT, last_run_at INTEGER, last_classification_hash TEXT, last_classification_result_json TEXT, pending_webhook_json TEXT, active INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL)',
];

beforeAll(async () => {
	for (const statement of SCHEMA) await db.prepare(statement).run();
});

type Statuses = Record<string, string>;
type Candidate = { domain: string; signals: string[]; tier?: number };

const ANSWERED: Statuses = { san: 'ok', san_recursive: 'ok', ns: 'ok', http_redirect: 'ok', app_links: 'ok' };

/** A discovery answer in the shape `discoverBrandDomains` gives it, including its verdict on a failed primary lookup. */
function discovery(candidates: Candidate[], statuses: Statuses = {}, tiers?: Record<string, string>): CheckResult {
	const signalStatus = Object.fromEntries(Object.entries({ ...ANSWERED, ...statuses }).map(([name, status]) => [name, { status }]));
	const degradedPrimarySignals = ['san', 'san_recursive'].filter((s) =>
		['failed', 'error', 'timeout', 'rate_limited'].includes(signalStatus[s].status),
	);
	const failed = degradedPrimarySignals.length > 0;
	const result = buildCheckResult('brand_discovery', [
		createFinding('brand_discovery', 'Discovery', 'info', '', {
			summary: true,
			signalStatus,
			...(tiers ? { discoveryPerformance: { tiers } } : {}),
			...(failed ? { inconclusive: true, errorKind: 'dns_error', degradedPrimarySignals } : {}),
		}),
		...candidates.map(({ domain, signals, tier }) =>
			createFinding('brand_discovery', `Discovered candidate: ${domain}`, 'info', '', {
				candidate: domain,
				signals,
				combinedConfidence: 0.9,
				evidenceObservations: signals.map((signal) => ({ signal, confidence: 0.9, metadata: tier === undefined ? {} : { tier } })),
			}),
		),
	]);
	return failed ? { ...result, score: 0, passed: false, checkStatus: 'error', partial: true } : result;
}

const ALL_FAILED: Statuses = Object.fromEntries(Object.keys(ANSWERED).map((name) => [name, 'failed']));
const SHOP: Candidate = { domain: 'shop.net', signals: ['http_redirect'] };
const STORE: Candidate = { domain: 'store.net', signals: ['ns', 'san'] };

function registrar(failing: string[] = []) {
	return async (domain: string) =>
		buildCheckResult('brand_discovery', [
			createFinding(
				'brand_discovery',
				'RDAP registrar',
				'info',
				'',
				failing.includes(domain)
					? { registrarSource: 'lookup_failed', registrarFailureReason: 'whois_timeout' }
					: { registrar: 'Registrar One', registrarIanaId: '1', registrarSource: 'rdap', registrant: null },
			),
		]);
}

type Single = NonNullable<BrandAuditConsumerDeps['brandAuditSingle']>;

function pipeline(found: CheckResult, failingRegistrars: string[] = []): Single {
	return (target, options) =>
		runBrandAuditPipeline(target, options, { discoverBrandDomains: async () => found, checkRdapLookup: registrar(failingRegistrars) });
}

async function seedAudit(format: 'json' | 'both', total = 1): Promise<string> {
	const id = `aud-${crypto.randomUUID()}`;
	await db
		.prepare(
			"INSERT INTO brand_audits (id, owner_id, status, total_targets, format, created_at, updated_at) VALUES (?, ?, 'queued', ?, ?, ?, ?)",
		)
		.bind(id, OWNER, total, format, NOW, NOW)
		.run();
	await db
		.prepare("INSERT INTO brand_audit_targets (audit_id, target, status, created_at) VALUES (?, ?, 'queued', ?)")
		.bind(id, BRAND, NOW)
		.run();
	return id;
}

async function targetRow(id: string) {
	const row = await db
		.prepare('SELECT status, result_json, error FROM brand_audit_targets WHERE audit_id = ?')
		.bind(id)
		.first<{ status: string; result_json: string | null; error: string | null }>();
	return { ...row!, result: row!.result_json ? (JSON.parse(row!.result_json) as CheckResult) : null };
}

const completedTargets = async (id: string) =>
	(await db.prepare('SELECT completed_targets FROM brand_audits WHERE id = ?').bind(id).first<{ completed_targets: number }>())!
		.completed_targets;

const domains = (result: CheckResult | null) =>
	(result?.findings ?? []).flatMap((f) => (f.metadata?.candidate as string | undefined) ?? []).sort();

/** One watch and its history. `run` is one scheduled audit and returns the changes its webhooks announced. */
async function watchHistory() {
	const watchId = `w-${crypto.randomUUID()}`;
	await db
		.prepare(
			"INSERT INTO brand_audit_watches (id, owner_id, domain, interval, webhook_url, created_at) VALUES (?, ?, ?, 'daily', 'https://hooks.example.com/w', ?)",
		)
		.bind(watchId, OWNER, BRAND, NOW)
		.run();
	return {
		async run(found: CheckResult) {
			const sent: Array<{ added: string[]; removed: string[]; modified: string[] }> = [];
			const auditId = await seedAudit('json');
			await processBrandAuditMessage(
				{ auditId, target: BRAND, format: 'json', watchId, ownerId: OWNER },
				{
					db,
					now: () => NOW,
					brandAuditSingle: pipeline(found),
					deliverWebhook: async (_url, payload) => {
						const { changes } = payload as { changes: Record<'added' | 'removed' | 'modified', Array<{ domain: string }>> };
						const list = (kind: keyof typeof changes) => changes[kind].map(({ domain }) => domain);
						sent.push({ added: list('added'), removed: list('removed'), modified: list('modified') });
						return true;
					},
				},
			);
			return sent;
		},
		baseline: async () =>
			(await db
				.prepare('SELECT last_classification_hash AS hash FROM brand_audit_watches WHERE id = ?')
				.bind(watchId)
				.first<{ hash: string | null }>())!.hash,
	};
}

const added = (...names: string[]) => [{ added: names, removed: [], modified: [] }];
const removed = (...names: string[]) => [{ added: [], removed: names, modified: [] }];

describe('brand watch: a lookup that failed is not a change', () => {
	it('sends nothing and keeps the baseline when the run measured nothing, then still reports a real removal', async () => {
		const watch = await watchHistory();
		expect(await watch.run(discovery([SHOP, STORE]))).toEqual(added('shop.net', 'store.net'));
		const baseline = await watch.baseline();

		expect(await watch.run(discovery([], ALL_FAILED))).toEqual([]);
		expect(await watch.baseline()).toBe(baseline);
		expect(await watch.run(discovery([SHOP, STORE]))).toEqual([]);

		// Control: with every lookup answered, the domain is really gone.
		await watch.run(discovery([], ALL_FAILED));
		expect(await watch.run(discovery([SHOP]))).toEqual(removed('store.net'));
	});

	it('does not take a run whose primary lookup failed as its first baseline', async () => {
		const watch = await watchHistory();
		expect(await watch.run(discovery([SHOP], { san: 'error' }))).toEqual([]);
		expect(await watch.baseline()).toBeNull();
		expect(await watch.run(discovery([SHOP, STORE]))).toEqual(added('shop.net', 'store.net'));
	});

	it('reports what a partly failed run found, never a removal, and reports the removal once the lookup answers', async () => {
		const watch = await watchHistory();
		await watch.run(discovery([SHOP, STORE]));
		const fresh: Candidate = { domain: 'fresh.net', signals: ['http_redirect'] };
		// The certificate search is down. Neither known domain shows up, one of them for a reason that would be real.
		expect(await watch.run(discovery([fresh], { san: 'error' }))).toEqual(added('fresh.net'));
		expect(await watch.run(discovery([SHOP, STORE, fresh]))).toEqual([]);

		await watch.run(discovery([], { san: 'timeout' }));
		expect(await watch.run(discovery([SHOP, fresh]))).toEqual(removed('store.net'));
	});

	it.each(['failed', 'partial', 'timeout', 'skipped_deadline'])(
		'holds a removal while a side lookup that found the domain is %s',
		async (status) => {
			const watch = await watchHistory();
			await watch.run(discovery([SHOP, STORE]));
			expect(await watch.run(discovery([SHOP], { ns: status }))).toEqual([]);
			expect(await watch.run(discovery([SHOP, STORE]))).toEqual([]);
			await watch.run(discovery([SHOP], { ns: status }));
			expect(await watch.run(discovery([SHOP]))).toEqual(removed('store.net'));
		},
	);

	it('still reports a removal when the only failing lookup never found the domain', async () => {
		const watch = await watchHistory();
		const blocked = { app_links: 'failed' };
		await watch.run(discovery([SHOP, STORE], blocked));
		expect(await watch.run(discovery([SHOP], blocked))).toEqual(removed('store.net'));
	});

	it('judges a domain from a stored tier by that tier, not by the live lookups it skipped', async () => {
		const watch = await watchHistory();
		const skipped = Object.fromEntries(['san', 'san_recursive', 'ns', 'http_redirect'].map((name) => [name, 'skipped_tiered']));
		const tiers = (tier0Status: string) => ({ tier0Status, tier1Status: 'ok', tier2Status: 'ok' });
		const declared: Candidate = { domain: 'declared.net', signals: ['san'], tier: 0 };
		const other: Candidate = { domain: 'other.net', signals: ['san'], tier: 0 };
		await watch.run(discovery([declared, other], skipped, tiers('ok')));
		expect(await watch.run(discovery([], skipped, tiers('degraded')))).toEqual([]);
		expect(await watch.run(discovery([declared], skipped, tiers('ok')))).toEqual(removed('other.net'));
	});
});

describe('brand audit with a failed primary lookup', () => {
	it('says it is incomplete and keeps the domains it found', async () => {
		const id = await seedAudit('json');
		await processBrandAuditMessage(
			{ auditId: id, target: BRAND, format: 'json' },
			{ db, now: () => NOW, brandAuditSingle: pipeline(discovery([SHOP], { san: 'error' })) },
		);
		const { result } = await targetRow(id);
		expect(result).toMatchObject({ checkStatus: 'error', passed: false, partial: true, verdict: 'not_assessed' });
		const summary = result!.findings.find((f) => f.metadata?.summary === true)!;
		expect(summary.title).toContain('(incomplete)');
		expect(summary.detail).toContain('the primary discovery lookup failed (san)');
		expect(summary.metadata).toMatchObject({ inconclusive: true, degradedPrimarySignals: ['san'], total: 1 });
		expect(domains(result)).toEqual(['shop.net']);

		// The audit-level report gives no score for it, and still says that a domain was found.
		const aggregate = await brandAuditGetReport({ auditId: id }, OWNER, { db, now: () => NOW });
		expect(aggregate.checkStatus).toBe('error');
		expect(aggregate.findings[0].metadata?.targets).toMatchObject([{ target: BRAND, measured: false, total: 1, indeterminate: 1 }]);
	});

	it('is a normal result when a side lookup failed', async () => {
		const result = await runBrandAuditPipeline(
			BRAND,
			{},
			{ discoverBrandDomains: async () => discovery([SHOP], { ns: 'failed' }), checkRdapLookup: registrar() },
		);
		expect(result.checkStatus).toBeUndefined();
		expect(result.passed).toBe(true);
		expect(result.findings[0].title).not.toContain('incomplete');
	});
});

describe('brand audit second pass', () => {
	/** Run the first pass with failed registrar lookups and return the queued second pass. */
	async function firstPass(found = discovery([SHOP, STORE]), failing = ['shop.net']) {
		const id = await seedAudit('both');
		const pdfs: unknown[] = [];
		const queued: BrandAuditQueueMessage[] = [];
		const deps = (brandAuditSingle: Single, now = NOW): BrandAuditConsumerDeps => ({
			db,
			now: () => now,
			brandAuditSingle,
			pdfQueue: { send: async (message) => void pdfs.push(message) },
			brandAuditQueue: { send: async (message) => void queued.push(message) },
		});
		await processBrandAuditMessage({ auditId: id, target: BRAND, format: 'both' }, deps(pipeline(found, failing)));
		expect(queued.length, 'control: the second pass is queued').toBe(1);
		expect(pdfs, 'control: the PDF waits for the second pass').toEqual([]);
		return { id, pdfs, second: queued[0], deps, first: (await targetRow(id)).result_json };
	}
	const pdfFor = (id: string) => [{ auditId: id, target: BRAND, format: 'both' }];

	it('repeats only the registrar lookups, and its better result replaces the first', async () => {
		const { id, pdfs, second, deps } = await firstPass();
		// A discovery that would now fail is not asked again.
		await processBrandAuditMessage(second, deps(pipeline(discovery([], ALL_FAILED))));
		const { status, result } = await targetRow(id);
		expect(status).toBe('completed');
		expect(domains(result)).toEqual(['shop.net', 'store.net']);
		expect(result!.findings.find((f) => f.metadata?.candidate === 'shop.net')!.metadata!.registrarSource).toBe('rdap');
		expect(pdfs).toEqual(pdfFor(id));
		expect(await completedTargets(id)).toBe(1);
	});

	it('asks the discovery again when the first one did not complete', async () => {
		const { id, second, deps } = await firstPass(discovery([SHOP], { san: 'error' }));
		await processBrandAuditMessage(second, deps(pipeline(discovery([SHOP, STORE]))));
		const { result } = await targetRow(id);
		expect(result!.checkStatus).toBeUndefined();
		expect(domains(result)).toEqual(['shop.net', 'store.net']);
	});

	const measured = async (found: CheckResult, failing: string[] = []) =>
		runBrandAuditPipeline(BRAND, {}, { discoverBrandDomains: async () => found, checkRdapLookup: registrar(failing) });
	it.each<[string, Single]>([
		['throws', async () => Promise.reject(new Error('brand_audit_single budget exceeded after 270000ms'))],
		['measured nothing', () => measured(discovery([], ALL_FAILED))],
		['lost a domain', () => measured(discovery([SHOP]))],
		['failed more registrar lookups', () => measured(discovery([SHOP, STORE]), ['shop.net', 'store.net'])],
		['lost the registrar of the brand itself', () => measured(discovery([SHOP, STORE]), [BRAND])],
	])('keeps the first result and queues its PDF when the second pass %s', async (_case, single) => {
		const { id, pdfs, second, deps, first } = await firstPass();
		expect(await processBrandAuditMessage(second, deps(single))).toBe('ack');
		const row = await targetRow(id);
		expect(row.status).toBe('completed');
		expect(row.result_json).toBe(first);
		expect(pdfs).toEqual(pdfFor(id));
		expect(await completedTargets(id)).toBe(1);
	});

	it('sends the watch webhook of the first result when the second pass fails', async () => {
		const watchId = `w-${crypto.randomUUID()}`;
		await db
			.prepare(
				"INSERT INTO brand_audit_watches (id, owner_id, domain, interval, webhook_url, created_at) VALUES (?, ?, ?, 'daily', 'https://hooks.example.com/w', ?)",
			)
			.bind(watchId, OWNER, BRAND, NOW)
			.run();
		const { second, deps } = await firstPass();
		const sent: unknown[] = [];
		await processBrandAuditMessage(
			{ ...second, watchId, ownerId: OWNER },
			{ ...deps(async () => Promise.reject(new Error('boom'))), deliverWebhook: async (_url, payload) => sent.push(payload) > 0 },
		);
		expect(sent).toMatchObject([{ changes: { added: [{ domain: 'shop.net' }, { domain: 'store.net' }] } }]);
	});

	it('restores the first result and queues its PDF when the second pass was killed', async () => {
		const { id, pdfs, second, deps, first } = await firstPass();
		// A killed worker never gets to its final write.
		void processBrandAuditMessage(
			second,
			deps(() => new Promise<never>(() => {})),
		);
		await expect.poll(async () => (await targetRow(id)).status).toBe('running');

		// Before the cron comes by, a reader sees the first result, and the row is left for the cron.
		const reading = { db, now: () => NOW + BRAND_AUDIT_TARGET_DEADLINE_MS + 1 };
		expect((await brandAuditStatus(id, OWNER, reading)).findings[0].metadata?.targets).toMatchObject([
			{ status: 'completed', error: null },
		]);
		const report = await brandAuditGetReport({ auditId: id, target: BRAND }, OWNER, reading);
		expect(report.findings[0].metadata).toMatchObject({ status: 'completed', error: null, pdfPending: true });
		expect((await targetRow(id)).status).toBe('running');

		const cron = { db, now: () => NOW + STUCK_TARGET_THRESHOLD_MS + 1 };
		// The queue is down: nothing is lost, the next tick tries again.
		const down = await reapStuckBrandAudits({ ...cron, pdfQueue: { send: async () => Promise.reject(new Error('queue down')) } });
		expect(down).toMatchObject({ restoredTargets: 0, reapedTargets: 0 });
		expect((await targetRow(id)).status).toBe('running');

		const pdfQueue = { send: async (message: unknown) => void pdfs.push(message) };
		expect(await reapStuckBrandAudits({ ...cron, pdfQueue })).toMatchObject({ restoredTargets: 1, reapedTargets: 0 });
		const row = await targetRow(id);
		expect(row).toMatchObject({ status: 'completed', result_json: first, error: null });
		expect(pdfs).toEqual(pdfFor(id));
		expect(await completedTargets(id)).toBe(1);
	});

	it('reports a multi-domain audit as completed when its only finished domain lost the second pass', async () => {
		const { id, second, deps } = await firstPass();
		await db.prepare("UPDATE brand_audits SET status = 'running', total_targets = 2 WHERE id = ?").bind(id).run();
		await db
			.prepare("INSERT INTO brand_audit_targets (audit_id, target, status, created_at) VALUES (?, 'other.example.com', 'failed', ?)")
			.bind(id, NOW)
			.run();
		void processBrandAuditMessage(
			second,
			deps(() => new Promise<never>(() => {})),
		);
		await expect.poll(async () => (await targetRowFor(id, BRAND)).status).toBe('running');
		const report = await brandAuditGetReport({ auditId: id }, OWNER, { db, now: () => NOW + BRAND_AUDIT_TARGET_DEADLINE_MS + 1 });
		expect(report.findings[0].metadata).toMatchObject({ status: 'completed', aggregate: { measuredTargets: 1, totalTargets: 2 } });
	});
});

async function targetRowFor(id: string, target: string) {
	return (await db
		.prepare('SELECT status FROM brand_audit_targets WHERE audit_id = ? AND target = ?')
		.bind(id, target)
		.first<{ status: string }>())!;
}
