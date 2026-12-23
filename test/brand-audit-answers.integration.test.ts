// SPDX-License-Identifier: BUSL-1.1

/**
 * Integration (tool dispatch, queue consumer, cron and report tools on a real D1; stubbed audits and queue): the text of
 * the brand-audit readers names what was found and takes the verdict of the stored result, never of its own wrapper.
 */

import { env } from 'cloudflare:test';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { BRAND_AUDIT_TARGET_DEADLINE_MS } from '../src/lib/brand-audit-reaper';
import { buildCheckResult, createFinding, withVerdict, type CheckResult, type Severity } from '../src/lib/scoring';
import { processBrandAuditMessage, processDiscoverOnlyMessage, type BrandAuditQueueMessage } from '../src/queue/brand-audit-consumer';

const db = (env as unknown as { BRAND_AUDIT_DB: D1Database }).BRAND_AUDIT_DB;
const OWNER = 'owner-1';

// Mirrors the production tables (src/lib/db/brand-audit-schema.ts).
const SCHEMA = [
	'CREATE TABLE brand_audits (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, status TEXT NOT NULL, total_targets INTEGER NOT NULL, completed_targets INTEGER NOT NULL DEFAULT 0, format TEXT NOT NULL, results_json TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, completed_at INTEGER)',
	'CREATE TABLE brand_audit_targets (audit_id TEXT NOT NULL REFERENCES brand_audits(id), target TEXT NOT NULL, status TEXT NOT NULL, result_json TEXT, pdf_r2_key TEXT, error TEXT, created_at INTEGER NOT NULL, completed_at INTEGER, PRIMARY KEY (audit_id, target))',
	'CREATE TABLE brand_audit_steps (audit_id TEXT NOT NULL, target TEXT NOT NULL, step TEXT NOT NULL, status TEXT NOT NULL, payload_json TEXT, error TEXT, updated_at INTEGER NOT NULL, PRIMARY KEY (audit_id, target, step))',
	'CREATE TABLE brand_audit_watches (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, domain TEXT NOT NULL, interval TEXT NOT NULL, webhook_url TEXT, last_run_at INTEGER, last_classification_hash TEXT, last_classification_result_json TEXT, pending_webhook_json TEXT, active INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL, quota_principal_id TEXT, quota_tier TEXT, quota_resume_at INTEGER)',
];
const TABLES = ['brand_audit_steps', 'brand_audit_targets', 'brand_audits', 'brand_audit_watches'];

beforeAll(async () => {
	for (const table of TABLES) await db.prepare(`DROP TABLE IF EXISTS ${table}`).run();
	for (const statement of SCHEMA) await db.prepare(statement).run();
});
beforeEach(async () => {
	for (const table of TABLES) await db.prepare(`DELETE FROM ${table}`).run();
});

const SEVERITY: Record<string, Severity> = { impersonation: 'high', shadowIt: 'medium', indeterminate: 'low', consolidated: 'info' };

/** A classified audit result in the shape the pipeline stores. */
function audited(target: string, candidates: [domain: string, bucket: string][]): CheckResult {
	const count = (bucket: string) => candidates.filter(([, b]) => b === bucket).length;
	return buildCheckResult('brand_discovery', [
		createFinding('brand_discovery', `Brand audit: ${candidates.length} candidate(s) classified`, 'info', '', {
			summary: true,
			target,
			total: candidates.length,
			...Object.fromEntries(Object.keys(SEVERITY).map((bucket) => [bucket, count(bucket)])),
		}),
		...candidates.map(([candidate, bucket]) =>
			createFinding('brand_discovery', `Brand candidate: ${candidate}`, SEVERITY[bucket], '', { candidate, bucket, signals: ['san'] }),
		),
	]);
}

/** The same result after a failed primary lookup, marked the way the pipeline marks it. */
function incomplete(result: CheckResult): CheckResult {
	Object.assign(result.findings[0].metadata!, { inconclusive: true, errorKind: 'dns_error', degradedPrimarySignals: ['san'] });
	return withVerdict({ ...result, score: 0, passed: false, checkStatus: 'error', partial: true });
}

async function seedAudit(targets: string[]): Promise<string> {
	const id = `aud-${crypto.randomUUID()}`;
	const now = Date.now();
	await db
		.prepare(
			"INSERT INTO brand_audits (id, owner_id, status, total_targets, format, created_at, updated_at) VALUES (?, ?, 'queued', ?, 'json', ?, ?)",
		)
		.bind(id, OWNER, targets.length, now, now)
		.run();
	for (const target of targets) {
		await db
			.prepare("INSERT INTO brand_audit_targets (audit_id, target, status, created_at) VALUES (?, ?, 'queued', ?)")
			.bind(id, target, now)
			.run();
	}
	return id;
}

const run = (message: BrandAuditQueueMessage, result: CheckResult | Error, extra: Record<string, unknown> = {}) =>
	processBrandAuditMessage(message, {
		db,
		brandAuditSingle: async () => {
			if (result instanceof Error) throw result;
			return result;
		},
		...extra,
	});

async function call(name: string, args: Record<string, unknown>) {
	const { handleToolsCall } = await import('../src/handlers/tools');
	const out = await handleToolsCall({ name, arguments: args }, undefined, {
		brandAuditDb: db,
		principalId: OWNER,
		authTier: 'developer',
	} as never);
	return { text: (out.content[0] as { text: string }).text, data: out.structuredContent as unknown as CheckResult };
}
const FORMATS = ['full', 'compact'] as const;

describe('brand audit report and status', () => {
	it('names the domains by group and takes the verdict of the stored result', async () => {
		const stored = audited('example.com', [
			['brand-login.net', 'impersonation'],
			['shop.net', 'indeterminate'],
			['example.net', 'consolidated'],
		]);
		const auditId = await seedAudit(['example.com']);
		await run({ auditId, target: 'example.com', format: 'json' }, stored);

		for (const format of FORMATS) {
			const report = await call('brand_audit_get_report', { auditId, target: 'example.com', format });
			expect(report.text).toContain('**Verdict:** Findings');
			expect(report.text).toContain(`**Score:** ${stored.score}/100`);
			expect(report.text).toMatch(/## Impersonation candidates .*\(1\)\n\n- \*\*brand-login\.net\*\*/);
			expect(report.text).toMatch(/## Indeterminate .*\(1\)\n\n- \*\*shop\.net\*\*/);
			expect(report.text).toMatch(/## Consolidated .*\(1\)\n\n- \*\*example\.net\*\*/);
			expect(report.data).toMatchObject({ score: stored.score, passed: stored.passed, verdict: 'findings' });

			for (const [name, args] of [
				['brand_audit_get_report', { auditId, format }],
				['brand_audit_status', { auditId, format }],
			] as const) {
				const { text } = await call(name, args);
				expect(text, name).toContain('**Verdict:** Findings');
				expect(text, name).toContain(`**Score:** ${stored.score}/100`);
				expect(text, name).toContain('possible impersonation (1): brand-login.net');
				expect(text, name).toContain('needs review (1): shop.net');
				expect(text, name).toContain('  - owned (1): example.net');
			}
		}
	});

	it('stays Clean for an audit that measured and found nothing', async () => {
		const auditId = await seedAudit(['example.com']);
		await run({ auditId, target: 'example.com', format: 'json' }, audited('example.com', []));
		const report = await call('brand_audit_get_report', { auditId, target: 'example.com' });
		expect(report.text).toContain('**Verdict:** Clean');
		expect(report.text).toContain('No related domains were found above the confidence threshold.');
		expect((await call('brand_audit_status', { auditId })).text).toContain('example.com: completed, no related domains found');
	});

	it('gives an incomplete audit no score and still names what it found', async () => {
		const auditId = await seedAudit(['example.com']);
		await run({ auditId, target: 'example.com', format: 'json' }, incomplete(audited('example.com', [['shop.net', 'indeterminate']])));
		const report = await call('brand_audit_get_report', { auditId, target: 'example.com' });
		expect(report.text).toContain('**Verdict:** Not assessed');
		expect(report.text).toContain('the primary discovery lookup failed (san), so related domains may be missing from this list');
		expect(report.text).toContain('**shop.net**');
		for (const name of ['brand_audit_get_report', 'brand_audit_status']) {
			const { text } = await call(name, { auditId });
			expect(text, name).not.toContain('**Score:**');
			expect(text, name).toContain('example.com: finished, but could not look everywhere, so it has no score');
			expect(text, name).toContain('shop.net');
		}
	});

	it('says failed for a failed audit', async () => {
		const auditId = await seedAudit(['example.com']);
		await run({ auditId, target: 'example.com', format: 'json' }, new Error('brand_audit_single budget exceeded after 270000ms'));
		for (const [name, args] of [
			['brand_audit_get_report', { auditId, target: 'example.com' }],
			['brand_audit_get_report', { auditId }],
			['brand_audit_status', { auditId }],
			['discover_brand_domains_status', { operationId: auditId }],
		] as const) {
			const { text, data } = await call(name, args);
			expect(text, name).toContain('**Verdict:** Not assessed');
			expect(text, name).not.toContain('**Score:**');
			expect(text, name).toContain('failed');
			expect(text, name).toContain('Audit target exceeded its deadline.');
			expect(data.findings[0].metadata?.status, name).toBe('failed');
		}
		expect((await call('brand_audit_status', { auditId })).data.findings[0]).toMatchObject({
			title: `Brand audit ${auditId}: failed (0/1)`,
		});
	});

	it('is not Clean while one domain of the audit has no result', async () => {
		const auditId = await seedAudit(['example.com', 'example.org']);
		await run({ auditId, target: 'example.com', format: 'json' }, audited('example.com', []));
		await run({ auditId, target: 'example.org', format: 'json' }, new Error('boom'));
		for (const name of ['brand_audit_get_report', 'brand_audit_status']) {
			const { text } = await call(name, { auditId });
			expect(text, name).toContain('**Verdict:** Not assessed');
			expect(text, name).toContain('- example.org: failed. Audit target processing failed.');
		}
	});

	it('gives a queued job no score and no severity', async () => {
		const auditId = await seedAudit(['example.com']);
		for (const [name, args] of [
			['brand_audit_get_report', { auditId, target: 'example.com' }],
			['brand_audit_get_report', { auditId }],
			['brand_audit_status', { auditId }],
			['discover_brand_domains_findings', { operationId: auditId }],
		] as const) {
			const { text, data } = await call(name, args);
			expect(text, name).toContain('queued');
			expect(text, name).toContain('**Status:** not measured');
			expect(text, name).not.toContain('**Score:**');
			expect(data.findings[0].severity, name).toBe('info');
		}
	});
});

describe('stored discovery', () => {
	it('names the domains and returns the stored evidence unchanged', async () => {
		const evidence = [{ signal: 'http_redirect', confidence: 0.9, metadata: { chain: { from: 'shop.net', to: 'example.com' } } }];
		const signalStatus = { san: { status: 'ok' }, ns: { status: 'failed', error: 'timeout' } };
		const stored = buildCheckResult('brand_discovery', [
			createFinding('brand_discovery', 'Brand-domain discovery: 1 candidate(s)', 'info', 'Seed=example.com', {
				summary: true,
				signalStatus,
			}),
			createFinding('brand_discovery', 'Discovered candidate: shop.net', 'low', '', {
				candidate: 'shop.net',
				signals: ['http_redirect'],
				combinedConfidence: 0.9,
				evidenceObservations: evidence,
			}),
		]);
		const operationId = await seedAudit(['example.com']);
		await processDiscoverOnlyMessage({ auditId: operationId, target: 'example.com', phase: 'discover_only' }, {
			db,
			discoverBrandDomains: async () => stored,
		} as never);

		const { text, data } = await call('discover_brand_domains_findings', { operationId, format: 'compact' });
		expect(text).toContain('**Verdict:** Findings');
		expect(text).toContain('shop.net (conf=0.90, signals=http_redirect)');
		const result = data.findings[0].metadata?.result as CheckResult;
		expect(result.findings[0].metadata?.signalStatus).toEqual(signalStatus);
		expect(result.findings[1].metadata?.evidenceObservations).toEqual(evidence);
	});
});

describe('watch list', () => {
	async function addWatch(id: string, domain: string, webhook: string | null = null): Promise<void> {
		await db
			.prepare("INSERT INTO brand_audit_watches (id, owner_id, domain, interval, webhook_url, created_at) VALUES (?, ?, ?, 'weekly', ?, ?)")
			.bind(id, OWNER, domain, webhook, Date.now())
			.run();
	}
	/** Queue every due watch through the real cron handler. */
	async function tick(): Promise<BrandAuditQueueMessage[]> {
		const { handleBrandAuditWatches } = await import('../src/scheduled');
		const sent: BrandAuditQueueMessage[] = [];
		await handleBrandAuditWatches(
			{ BRAND_AUDIT_DB: db, BRAND_AUDIT_QUEUE: { send: async (message: BrandAuditQueueMessage) => void sent.push(message) } } as never,
			{} as never,
		);
		return sent;
	}
	const line = (text: string, domain: string) => text.split('\n').find((l) => l.startsWith(`- ${domain} (`)) ?? '';

	it('names each domain, its interval, the outcome of its last run and a waiting delivery', async () => {
		await addWatch('w-ok', 'ok.example.com');
		await addWatch('w-fail', 'fail.example.com');
		await addWatch('w-part', 'part.example.com');
		await addWatch('w-wait', 'wait.example.com');
		await addWatch('w-hook', 'hook.example.com', 'https://hooks.example.com/x');
		await db.prepare("UPDATE brand_audit_watches SET last_run_at = 1 WHERE id = 'w-ok'").run();
		const messages = await tick();
		expect(messages, 'control: every watch was queued').toHaveLength(5);
		await addWatch('w-new', 'new.example.com');

		const found: [string, string][] = [['shop.net', 'indeterminate']];
		for (const message of messages) {
			if (message.watchId === 'w-wait') continue;
			const result = audited(message.target, found);
			const outcome = message.watchId === 'w-fail' ? new Error('boom') : message.watchId === 'w-part' ? incomplete(result) : result;
			await run(message, outcome, { deliverWebhook: async () => false });
		}

		const { text, data } = await call('list_brand_audit_watches', {});
		const auditOf = (watchId: string) => messages.find((m) => m.watchId === watchId)!.auditId;
		expect(line(text, 'ok.example.com')).toMatch(/\(weekly\): last run \d{4}-\d\d-\d\d completed /);
		expect(line(text, 'ok.example.com')).toContain(`(auditId ${auditOf('w-ok')})`);
		expect(line(text, 'ok.example.com')).not.toContain('webhook');
		expect(line(text, 'fail.example.com')).toMatch(/last run \S+ failed /);
		expect(line(text, 'part.example.com')).toMatch(/last run \S+ finished, but could not look everywhere /);
		expect(line(text, 'wait.example.com')).toMatch(/last run \S+ waiting to start /);
		expect(line(text, 'new.example.com')).toContain('has not run yet');
		expect(line(text, 'hook.example.com')).toContain('A change report has not reached the webhook yet');
		// A list measures nothing, so it does not say that something is clean.
		expect(text).not.toMatch(/Verdict|Score/);

		const watches = data.findings[0].metadata?.watches as Record<string, unknown>[];
		expect(watches.find((w) => w.watchId === 'w-fail')).toMatchObject({
			lastRun: { auditId: auditOf('w-fail'), status: 'failed' },
			deliveryPending: false,
		});
		expect(watches.find((w) => w.watchId === 'w-hook')).toMatchObject({ lastRun: { status: 'completed' }, deliveryPending: true });
		expect(JSON.stringify(data)).not.toContain('hooks.example.com');
	});

	it('shows the run that was sent, not a newer audit of the same domain, and calls a stuck run failed', async () => {
		await addWatch('w-1', 'example.com');
		const [message] = await tick();
		await db
			.prepare("UPDATE brand_audit_targets SET status = 'running', completed_at = ? WHERE audit_id = ?")
			.bind(Date.now() - BRAND_AUDIT_TARGET_DEADLINE_MS - 1000, message.auditId)
			.run();
		// An audit the owner started by hand is not a run of the watch.
		await run({ auditId: await seedAudit(['example.com']), target: 'example.com', format: 'json' }, audited('example.com', []));

		const { data } = await call('list_brand_audit_watches', {});
		expect((data.findings[0].metadata?.watches as Record<string, unknown>[])[0].lastRun).toEqual({
			auditId: message.auditId,
			status: 'failed',
		});
	});
});
