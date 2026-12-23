// SPDX-License-Identifier: BUSL-1.1

/**
 * Brand audit watches: the active-watch limit counts per quota identity, and
 * each scheduled run is charged once to that identity's monthly budget.
 *
 * Runs on real D1 and the real QuotaCoordinator. The table starts in its old
 * shape and the shipped migration file is applied to it.
 */

import { env } from 'cloudflare:test';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import migrationSql from '../scripts/brand-audit/sql/0002_watch_quota_identity.sql?raw';
import { resetQuotaCoordinatorState } from '../src/lib/quota-coordinator';

const db = (env as unknown as { BRAND_AUDIT_DB: D1Database }).BRAND_AUDIT_DB;

const OLD_SCHEMA = [
	'DROP TABLE IF EXISTS brand_audit_targets',
	'DROP TABLE IF EXISTS brand_audits',
	'DROP TABLE IF EXISTS brand_audit_watches',
	'CREATE TABLE brand_audits (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, status TEXT NOT NULL, total_targets INTEGER NOT NULL, completed_targets INTEGER NOT NULL DEFAULT 0, format TEXT NOT NULL, results_json TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, completed_at INTEGER)',
	'CREATE TABLE brand_audit_targets (audit_id TEXT NOT NULL REFERENCES brand_audits(id), target TEXT NOT NULL, status TEXT NOT NULL, result_json TEXT, pdf_r2_key TEXT, error TEXT, created_at INTEGER NOT NULL, completed_at INTEGER, PRIMARY KEY (audit_id, target))',
	'CREATE TABLE brand_audit_watches (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, domain TEXT NOT NULL, interval TEXT NOT NULL, webhook_url TEXT, last_run_at INTEGER, last_classification_hash TEXT, last_classification_result_json TEXT, pending_webhook_json TEXT, active INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL)',
];
const MIGRATION = migrationSql
	.replace(/^--.*$/gm, '')
	.split(';')
	.map((statement) => statement.trim())
	.filter(Boolean);

const MID_MONTH = Date.UTC(2030, 4, 15, 12);
const NEXT_MONTH = Date.UTC(2030, 5, 1);
const TICK_MS = 15 * 60 * 1000;
const DAY_MS = 24 * 60 * 60 * 1000;

const ORG = { quotaPrincipalId: 'org-1', authTier: 'developer' };

async function createTables(migrated: boolean) {
	for (const sql of [...OLD_SCHEMA, ...(migrated ? MIGRATION : [])]) await db.prepare(sql).run();
}

/** Register through the registry entry, so the runtime wiring is covered too. */
async function register(principalId: string, domain: string, extra: Record<string, unknown> = {}) {
	const { TOOL_REGISTRY } = await import('../src/handlers/tool-registry');
	const result = await TOOL_REGISTRY.register_brand_audit_watch.execute(domain, { interval: 'daily' }, {
		brandAuditDb: db,
		principalId,
		...extra,
	} as never);
	return result.findings[0];
}

async function activeWatches(where = '1 = 1'): Promise<number> {
	return (await db.prepare(`SELECT COUNT(*) AS n FROM brand_audit_watches WHERE active = 1 AND ${where}`).first<{ n: number }>())!.n;
}

/** A watch from before the quota columns: neither identity nor tier. */
async function seedOldWatch(id: string, ownerId: string) {
	await db
		.prepare("INSERT INTO brand_audit_watches (id, owner_id, domain, interval, active, created_at) VALUES (?, ?, ?, 'daily', 1, 1)")
		.bind(id, ownerId, `${id}.example.com`)
		.run();
}

const reads = new Map<string, string>();
const kv = {
	get: async (key: string) => reads.get(key) ?? null,
	put: async (key: string, value: string) => void reads.set(key, value),
};
const send = vi.fn(async (_message: unknown) => undefined);

async function tick(over: Record<string, unknown> = {}) {
	const { handleBrandAuditWatches } = await import('../src/scheduled');
	await handleBrandAuditWatches(
		{
			BRAND_AUDIT_DB: db,
			BRAND_AUDIT_QUEUE: { send },
			RATE_LIMIT: kv,
			QUOTA_COORDINATOR: env.QUOTA_COORDINATOR,
			...over,
		},
		{} as ExecutionContext,
	);
}

const sentTargets = () => send.mock.calls.map(([message]) => (message as { target: string }).target);

/** Budget units used this month by a principal, as mirrored after each charge. */
const used = (principalId: string, month = Date.UTC(2030, 4, 1)) => Number(reads.get(`brand_audit:${principalId}:${month}`) ?? 0);

async function spendBudget(principalId: string, tier: 'developer', count: number) {
	const { enforceBrandAuditQuota } = await import('../src/lib/brand-audit-quota');
	const verdict = await enforceBrandAuditQuota({ kv, quotaCoordinator: env.QUOTA_COORDINATOR, principalId, tier, count });
	expect(verdict.allowed).toBe(true);
}

beforeEach(async () => {
	await createTables(true);
	reads.clear();
	send.mockReset();
	send.mockResolvedValue(undefined);
	vi.useFakeTimers({ toFake: ['Date'], now: MID_MONTH });
});

afterEach(async () => {
	vi.useRealTimers();
	await resetQuotaCoordinatorState(env.QUOTA_COORDINATOR);
});

describe('active-watch limit', () => {
	it('is shared by two people of one organisation who register at the same time', async () => {
		const findings = await Promise.all(
			Array.from({ length: 40 }, (_, i) => register(i % 2 ? 'person-a' : 'person-b', `brand-${i}.example.com`, ORG)),
		);
		expect(await activeWatches()).toBe(20);
		const refused = findings.filter((f) => f.metadata?.watchLimitExceeded === true);
		expect(refused).toHaveLength(20);
		expect(refused[0].detail).toMatch(/^Your organization shares a limit of 20 active watches/);
	});

	it('stays separate for two people without an organisation', async () => {
		for (const person of ['person-a', 'person-b']) {
			await Promise.all(Array.from({ length: 22 }, (_, i) => register(person, `brand-${i}.example.com`, { authTier: 'developer' })));
		}
		expect(await activeWatches("owner_id = 'person-a'")).toBe(20);
		expect(await activeWatches("owner_id = 'person-b'")).toBe(20);
		expect((await register('person-a', 'one-more.example.com')).detail).toMatch(/^Per-principal cap of 20/);
	});

	it('counts watches from before the change under their owner', async () => {
		for (let i = 0; i < 20; i++) await seedOldWatch(`old-${i}`, 'person-a');
		expect((await register('person-a', 'new.example.com', ORG)).metadata?.watchLimitExceeded).toBe(true);
		expect((await register('person-b', 'new.example.com', ORG)).metadata?.watchLimitExceeded).toBeUndefined();
	});

	it('refuses with an allowlisted error prefix and the shared wording', async () => {
		for (let i = 0; i < 20; i++) await register('person-a', `brand-${i}.example.com`, ORG);
		const { handleToolsCall } = await import('../src/handlers/tools');
		const out = await handleToolsCall(
			{ name: 'register_brand_audit_watch', arguments: { domain: 'example.com', interval: 'daily' } },
			undefined,
			{ brandAuditDb: db, principalId: 'person-b', ...ORG } as never,
		);
		expect(out.isError).toBe(true);
		expect(out.content[0]).toMatchObject({
			text: expect.stringMatching(/^Error: Rate limit exceeded: Your organization shares a limit of 20 active watches/),
		});
	});

	it('keeps listing and deleting per person', async () => {
		const { deleteBrandAuditWatch, listBrandAuditWatches } = await import('../src/tools/brand-audit-watch');
		const watchId = (await register('person-a', 'example.com', ORG)).metadata?.watchId as string;
		expect((await listBrandAuditWatches('person-b', { db })).findings[0].metadata?.count).toBe(0);
		expect((await deleteBrandAuditWatch({ watchId }, 'person-b', { db })).findings[0].metadata?.notFound).toBe(true);
		expect((await deleteBrandAuditWatch({ watchId }, 'person-a', { db })).findings[0].metadata?.deleted).toBe(true);
	});
});

describe('monthly budget for scheduled runs', () => {
	it("charges the organisation's budget once per run", async () => {
		await register('person-a', 'a.example.com', ORG);
		await register('person-b', 'b.example.com', ORG);
		await tick();
		expect(sentTargets().sort()).toEqual(['a.example.com', 'b.example.com']);
		expect(used('org-1')).toBe(2);

		vi.setSystemTime(MID_MONTH + TICK_MS);
		await tick();
		expect(send).toHaveBeenCalledTimes(2);
		vi.setSystemTime(MID_MONTH + DAY_MS);
		await tick();
		expect(send).toHaveBeenCalledTimes(4);
		expect(used('org-1')).toBe(4);
	});

	it('does not charge again when the same run is retried', async () => {
		await register('person-a', 'a.example.com', { authTier: 'developer' });
		send.mockRejectedValueOnce(new Error('queue unavailable'));
		await tick();
		expect(used('person-a')).toBe(1);

		vi.setSystemTime(MID_MONTH + TICK_MS);
		await tick();
		const auditIds = send.mock.calls.map(([message]) => (message as { auditId: string }).auditId);
		expect(auditIds).toHaveLength(2);
		expect(auditIds[0]).toBe(auditIds[1]);
		expect(used('person-a')).toBe(1);
	});

	it('parks a watch whose budget is spent, runs the others, and resumes next month', async () => {
		await register('person-a', 'spent.example.com', ORG);
		await register('person-c', 'other.example.com', { authTier: 'developer' });
		await spendBudget('org-1', 'developer', 50);
		const log = vi.spyOn(console, 'log').mockImplementation(() => undefined);
		await tick();
		const logged = log.mock.calls.flat().join('\n');
		log.mockRestore();
		expect(sentTargets()).toEqual(['other.example.com']);
		expect(logged).toContain('brand_watch_budget_spent');
		expect(await db.prepare("SELECT last_run_at, quota_resume_at FROM brand_audit_watches WHERE owner_id = 'person-a'").first()).toEqual({
			last_run_at: null,
			quota_resume_at: NEXT_MONTH,
		});
		// Nothing is left behind that would mark the refused run as charged.
		expect((await db.prepare("SELECT COUNT(*) AS n FROM brand_audits WHERE owner_id = 'person-a'").first<{ n: number }>())?.n).toBe(0);

		send.mockClear();
		vi.setSystemTime(NEXT_MONTH - 1);
		await tick();
		expect(sentTargets()).not.toContain('spent.example.com');

		send.mockClear();
		vi.setSystemTime(NEXT_MONTH);
		await tick();
		expect(sentTargets()).toContain('spent.example.com');
		expect(used('org-1', NEXT_MONTH)).toBe(1);
	});

	it('does not let a full page of parked watches starve another watch', async () => {
		const { MAX_WATCHES_PER_TICK } = await import('../src/scheduled');
		const park = db.prepare(
			"INSERT INTO brand_audit_watches (id, owner_id, domain, interval, active, created_at, quota_principal_id, quota_tier, quota_resume_at) VALUES (?, 'person-a', 'parked.example.com', 'daily', 1, 1, 'org-1', 'developer', ?)",
		);
		await db.batch(Array.from({ length: MAX_WATCHES_PER_TICK }, (_, i) => park.bind(`a-${i}`, NEXT_MONTH)));
		await seedOldWatch('z-other', 'person-c');
		await tick();
		expect(sentTargets()).toEqual(['z-other.example.com']);
	});

	it.each([
		['the counter has no binding', { QUOTA_COORDINATOR: undefined }],
		['the mirror cannot be read', { RATE_LIMIT: { ...kv, get: async () => Promise.reject(new Error('KV down')) } }],
	])('tries again on the next tick when %s', async (_label, broken) => {
		await register('person-a', 'a.example.com', ORG);
		const log = vi.spyOn(console, 'log').mockImplementation(() => undefined);
		await tick(broken);
		const logged = log.mock.calls.flat().join('\n');
		log.mockRestore();
		expect(send).not.toHaveBeenCalled();
		expect(logged).toContain('brand_watch_budget_unavailable');

		vi.setSystemTime(MID_MONTH + TICK_MS);
		await tick();
		expect(sentTargets()).toEqual(['a.example.com']);
		expect(used('org-1')).toBe(1);
	});

	it('treats more use than the stored tier allows as spent, not as a broken counter', async () => {
		await register('person-a', 'a.example.com', ORG);
		reads.set(`brand_audit:org-1:${Date.UTC(2030, 4, 1)}`, '120');
		await tick();
		expect(send).not.toHaveBeenCalled();
		expect(await db.prepare('SELECT quota_resume_at FROM brand_audit_watches').first()).toEqual({ quota_resume_at: NEXT_MONTH });
	});

	it('charges one unit and enqueues nothing refused when two ticks overlap', async () => {
		await register('person-a', 'a.example.com', ORG);
		await Promise.all([tick(), tick()]);
		expect(send).toHaveBeenCalledTimes(1);
		expect(used('org-1')).toBe(1);
	});

	it('leaves owner tier and watches from before the change uncharged', async () => {
		await register('person-o', 'owner.example.com', { authTier: 'owner' });
		await seedOldWatch('old', 'person-a');
		// Charging either would fail here: no budget state is bound.
		await tick({ RATE_LIMIT: undefined, QUOTA_COORDINATOR: undefined });
		expect(sentTargets().sort()).toEqual(['old.example.com', 'owner.example.com']);
	});
});

describe('before the migration is applied', () => {
	beforeEach(() => createTables(false));

	it('registers, limits, lists, deletes and runs watches', async () => {
		const { deleteBrandAuditWatch, listBrandAuditWatches } = await import('../src/tools/brand-audit-watch');
		const findings = await Promise.all(Array.from({ length: 22 }, (_, i) => register('person-a', `brand-${i}.example.com`, ORG)));
		expect(findings.filter((f) => f.metadata?.watchLimitExceeded === true)).toHaveLength(2);
		expect((await listBrandAuditWatches('person-a', { db })).findings[0].metadata?.count).toBe(20);

		const watchId = findings.find((f) => f.metadata?.watchId)?.metadata?.watchId as string;
		expect((await deleteBrandAuditWatch({ watchId }, 'person-a', { db })).findings[0].metadata?.deleted).toBe(true);

		await tick();
		expect(send).toHaveBeenCalledTimes(19);
		expect(used('org-1')).toBe(0);
	});
});
