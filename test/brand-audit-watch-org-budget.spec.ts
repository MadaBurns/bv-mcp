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
const THIS_MONTH = Date.UTC(2030, 4, 1);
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

const RECEIVER = 'https://www.blackveilsecurity.com/api/webhooks/brand-drift';

/** Register with a webhook, as the first-party door does when `firstParty` is set. */
async function registerWebhook(domain: string, webhookUrl: string | undefined, firstParty: boolean, authTier = 'developer') {
	const { TOOL_REGISTRY } = await import('../src/handlers/tool-registry');
	const result = await TOOL_REGISTRY.register_brand_audit_watch.execute(domain, { interval: 'daily', webhook_url: webhookUrl }, {
		brandAuditDb: db,
		principalId: 'person-a',
		authTier,
		allowBrandDriftReceiver: firstParty,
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

const sentAuditIds = () => send.mock.calls.map(([message]) => (message as { auditId: string }).auditId);

/** A database whose nth `batch()` or whose audit re-read fails without reaching D1. */
function faultyDb(fault: { batch?: number; read?: boolean }) {
	let batches = 0;
	return {
		prepare(sql: string) {
			if (fault.read && sql.includes('JOIN brand_audit_targets')) throw new Error('D1 lost');
			return db.prepare(sql);
		},
		batch: async (statements: D1PreparedStatement[]) => {
			if (++batches === fault.batch) throw new Error('D1_ERROR: Network connection lost.');
			return db.batch(statements);
		},
	};
}

/** The real coordinator, but every answer is lost after it has committed. */
const answerLost = {
	getByName: (name: string) => ({
		dispatch: async (payload: never) => {
			await env.QUOTA_COORDINATOR.getByName(name).dispatch(payload);
			throw new Error('Network connection lost.');
		},
	}),
};

/** Units the coordinator itself has counted: ask for the whole budget and read back what was used. */
async function counted(principalId: string, month: number): Promise<number> {
	const { reserveBudgetWithCoordinator } = await import('../src/lib/quota-coordinator');
	const probe = await reserveBudgetWithCoordinator(
		`brand_audit:${principalId}:${month}`,
		51,
		50,
		Date.now() + DAY_MS,
		env.QUOTA_COORDINATOR,
	);
	return probe!.used;
}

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
		const auditIds = sentAuditIds();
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

	it('charges one unit, or sends nothing on a spent budget, when two ticks overlap', async () => {
		await register('person-a', 'a.example.com', ORG);
		await register('person-c', 'spent.example.com', { authTier: 'developer' });
		await spendBudget('person-c', 'developer', 50);
		await Promise.all([tick(), tick()]);
		expect(new Set(sentTargets())).toEqual(new Set(['a.example.com']));
		expect(new Set(sentAuditIds()).size).toBe(1);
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

describe('a run is charged exactly once under faults', () => {
	beforeEach(async () => {
		await register('person-a', 'a.example.com', { authTier: 'developer' });
	});

	it('when the counter commits but its answer is lost', async () => {
		await tick({ QUOTA_COORDINATOR: answerLost });
		expect(send).not.toHaveBeenCalled();
		vi.setSystemTime(MID_MONTH + TICK_MS);
		await tick();
		expect(send).toHaveBeenCalledTimes(1);
		expect(await counted('person-a', THIS_MONTH)).toBe(1);
	});

	it('when the tick stops between staging and charging', async () => {
		await tick({ BRAND_AUDIT_DB: faultyDb({ read: true }) });
		expect(send).not.toHaveBeenCalled();
		vi.setSystemTime(MID_MONTH + TICK_MS);
		await tick();
		expect(send).toHaveBeenCalledTimes(1);
		expect(await counted('person-a', THIS_MONTH)).toBe(1);
	});

	it('and never sent when the budget is spent and unstaging fails', async () => {
		await spendBudget('person-a', 'developer', 50);
		await tick({ BRAND_AUDIT_DB: faultyDb({ batch: 2 }) });
		vi.setSystemTime(MID_MONTH + TICK_MS);
		await tick();
		expect(send).not.toHaveBeenCalled();
		expect(await db.prepare('SELECT quota_resume_at FROM brand_audit_watches').first()).toEqual({ quota_resume_at: NEXT_MONTH });
	});

	it('when the last unit is spent on the run and the queue fails', async () => {
		await spendBudget('person-a', 'developer', 49);
		send.mockRejectedValueOnce(new Error('queue unavailable'));
		await tick();
		vi.setSystemTime(MID_MONTH + TICK_MS);
		await tick();
		expect(send).toHaveBeenCalledTimes(2);
		expect(await counted('person-a', THIS_MONTH)).toBe(50);
	});

	it.each([
		['was charged but the answer was lost', { QUOTA_COORDINATOR: answerLost }, [1, 0]],
		['stopped before the charge', { BRAND_AUDIT_DB: faultyDb({ read: true }) }, [0, 1]],
		['found no counter', { QUOTA_COORDINATOR: undefined }, [0, 1]],
	])('when the retry falls in the next month and the first attempt %s', async (_label, fault, [before, after]) => {
		vi.setSystemTime(NEXT_MONTH - 1000);
		await tick(fault);
		expect(await counted('person-a', THIS_MONTH)).toBe(before);
		// The first answer of the new month is lost as well.
		vi.setSystemTime(NEXT_MONTH + TICK_MS);
		await tick({ QUOTA_COORDINATOR: answerLost });
		expect(send).not.toHaveBeenCalled();
		vi.setSystemTime(NEXT_MONTH + 2 * TICK_MS);
		await tick();
		expect(send).toHaveBeenCalledTimes(1);
		expect(await counted('person-a', NEXT_MONTH)).toBe(after);
	});

	it('or not again once an old charge can no longer be ruled out', async () => {
		vi.setSystemTime(NEXT_MONTH - 1000);
		await tick({ QUOTA_COORDINATOR: answerLost });
		vi.setSystemTime(NEXT_MONTH + 3 * DAY_MS);
		await tick();
		expect(send).toHaveBeenCalledTimes(1);
		expect(await counted('person-a', NEXT_MONTH)).toBe(0);
	});

	it('when the month ends while the counter is being asked', async () => {
		vi.setSystemTime(NEXT_MONTH - 1);
		const slow = {
			getByName: (name: string) => ({
				dispatch: async (payload: never) => {
					vi.setSystemTime(NEXT_MONTH + 5);
					return env.QUOTA_COORDINATOR.getByName(name).dispatch(payload);
				},
			}),
		};
		await tick({ QUOTA_COORDINATOR: slow });
		expect(send).not.toHaveBeenCalled();
		vi.setSystemTime(NEXT_MONTH + TICK_MS);
		await tick();
		expect(send).toHaveBeenCalledTimes(1);
		expect(await counted('person-a', NEXT_MONTH)).toBe(1);
	});

	it('and is not lost when a tick of the new month sends it before an old refusal is stored', async () => {
		await spendBudget('person-a', 'developer', 50);
		vi.setSystemTime(NEXT_MONTH - 1);
		let batches = 0;
		const overtaken = {
			prepare: (sql: string) => db.prepare(sql),
			batch: async (statements: D1PreparedStatement[]) => {
				if (++batches === 2) {
					vi.setSystemTime(NEXT_MONTH);
					await tick();
				}
				return db.batch(statements);
			},
		};
		await tick({ BRAND_AUDIT_DB: overtaken });
		expect(batches).toBe(2);
		expect(send).toHaveBeenCalledTimes(1);
		expect(await counted('person-a', NEXT_MONTH)).toBe(1);
		// The consumer drops a message whose rows are gone, and the watch must not stay parked.
		const rows = await db.prepare('SELECT a.id, t.target FROM brand_audits a JOIN brand_audit_targets t ON t.audit_id = a.id').all();
		expect(rows.results).toEqual([{ id: sentAuditIds()[0], target: 'a.example.com' }]);
		expect(await db.prepare('SELECT last_run_at, quota_resume_at FROM brand_audit_watches').first()).toEqual({
			last_run_at: NEXT_MONTH,
			quota_resume_at: null,
		});
	});

	it('and waits while the counter still runs the previous version', async () => {
		const kinds: string[] = [];
		const previous = {
			getByName: () => ({
				dispatch: async (payload: { kind: string }) => {
					kinds.push(payload.kind);
					throw new TypeError(`Invalid payload: unknown kind "${payload.kind}"`);
				},
			}),
		};
		await tick({ QUOTA_COORDINATOR: previous });
		expect(send).not.toHaveBeenCalled();
		// Never the unmarked kind, which that version would count on every retry.
		expect(kinds).toEqual(['reserve-budget-once']);
	});
});

describe('watches registered by the first-party website', () => {
	it('run with the budget spent and leave the counter unchanged', async () => {
		await registerWebhook('website.example.com', `${RECEIVER}?t=token`, true);
		await registerWebhook('other-webhook.example.com', 'https://hooks.example.com/a', true);
		await registerWebhook('no-webhook.example.com', undefined, true);
		await spendBudget('person-a', 'developer', 49);
		await tick();
		// One unit was left, so exactly one of the two charged watches ran.
		expect(sentTargets()).toHaveLength(2);
		expect(sentTargets()).toContain('website.example.com');
		expect(await counted('person-a', THIS_MONTH)).toBe(50);

		send.mockClear();
		vi.setSystemTime(MID_MONTH + DAY_MS);
		await tick();
		expect(sentTargets()).toEqual(['website.example.com']);
		expect(await counted('person-a', THIS_MONTH)).toBe(50);
	});

	it('still share the limit of 20', async () => {
		const findings = await Promise.all(Array.from({ length: 22 }, (_, i) => registerWebhook(`b${i}.example.com`, RECEIVER, true)));
		expect(findings.filter((f) => f.metadata?.watchLimitExceeded === true)).toHaveLength(2);
		expect(await activeWatches("quota_principal_id = 'person-a' AND quota_tier IS NULL")).toBe(20);
		expect((await registerWebhook('more.example.com', 'https://hooks.example.com/a', false)).metadata?.watchLimitExceeded).toBe(true);
	});

	it('are not refused for a tier without a budget, unlike other watches', async () => {
		expect((await registerWebhook('website.example.com', RECEIVER, true, 'free')).metadata?.watchId).toBeDefined();
		expect((await registerWebhook('other.example.com', 'https://hooks.example.com/a', true, 'free')).metadata?.quotaExceeded).toBe(true);
	});

	it.each([
		RECEIVER,
		`${RECEIVER}?t=token`,
		`${RECEIVER}#x`,
		`${RECEIVER}/`,
		`${RECEIVER}/x`,
		RECEIVER.replace('www.', ''),
		RECEIVER.replace('www', 'WWW'),
		RECEIVER.replace('.com', '.com:443'),
		RECEIVER.replace('.com', '.com:8443'),
		RECEIVER.replace('.com', '.com.'),
		RECEIVER.replace('https://', 'https://user@'),
		RECEIVER.replace('https:', 'http:'),
		RECEIVER.replace('brand-drift', 'brand%2Ddrift'),
		'https://hooks.example.com/api/webhooks/brand-drift',
	])('a public caller gets no uncharged watch with %s', async (webhookUrl) => {
		await registerWebhook('a.example.com', webhookUrl, false);
		expect(await activeWatches('quota_tier IS NULL')).toBe(0);
	});
});

describe('a tier without a monthly budget', () => {
	it.each(['free', 'agent'])('%s cannot register a watch', async (authTier) => {
		const { handleToolsCall } = await import('../src/handlers/tools');
		const out = await handleToolsCall(
			{ name: 'register_brand_audit_watch', arguments: { domain: 'example.com', interval: 'daily' } },
			undefined,
			{ brandAuditDb: db, principalId: 'person-a', authTier } as never,
		);
		expect(out.isError).toBe(true);
		expect(out.content[0]).toMatchObject({
			text: expect.stringMatching(/^Error: Rate limit exceeded: Your plan includes no monthly brand audit budget/),
		});
		expect(await activeWatches()).toBe(0);
	});
});

describe('list_brand_audit_watches', () => {
	const listed = async () => {
		const { listBrandAuditWatches } = await import('../src/tools/brand-audit-watch');
		return ((await listBrandAuditWatches('person-a', { db })).findings[0].metadata?.watches as Record<string, unknown>[])[0];
	};

	it('shows until when a watch is paused by a spent budget, and stops when the month starts', async () => {
		await register('person-a', 'a.example.com', { authTier: 'developer' });
		expect(await listed()).toMatchObject({ active: true, pausedReason: null, pausedUntil: null });
		await spendBudget('person-a', 'developer', 50);
		await tick();
		expect(await listed()).toMatchObject({ active: true, lastRunAt: null, pausedReason: 'monthly_budget_spent', pausedUntil: NEXT_MONTH });
		vi.setSystemTime(NEXT_MONTH);
		expect(await listed()).toMatchObject({ active: true, pausedReason: null, pausedUntil: null });
	});

	it('names paused watches and the end date in the text, and keeps the sentence otherwise', async () => {
		const { handleToolsCall } = await import('../src/handlers/tools');
		const text = async (format: 'full' | 'compact') => {
			const out = await handleToolsCall({ name: 'list_brand_audit_watches', arguments: { format } }, undefined, {
				brandAuditDb: db,
				principalId: 'person-a',
				authTier: 'developer',
			} as never);
			return (out.content[0] as { text: string }).text;
		};
		await register('person-a', 'a.example.com', { authTier: 'developer' });
		await seedOldWatch('old', 'person-a');
		for (const format of ['full', 'compact'] as const) {
			expect(await text(format)).toContain('2 watch(es) for principal.');
			expect(await text(format)).not.toContain('Paused');
		}
		await spendBudget('person-a', 'developer', 50);
		await tick();
		for (const format of ['full', 'compact'] as const) {
			expect(await text(format)).toContain(
				'2 watch(es) for principal. Paused because the monthly budget of the watch\'s plan is spent: a.example.com (until 2030-06-01 UTC). After a plan change, delete the watch and register it again.',
			);
		}
	});

	it('keeps every existing field without the quota columns', async () => {
		await createTables(false);
		await seedOldWatch('old', 'person-a');
		expect(await listed()).toEqual({
			watchId: 'old',
			domain: 'old.example.com',
			interval: 'daily',
			hasWebhook: false,
			webhookTokenFingerprint: null,
			lastRunAt: null,
			lastRun: null,
			deliveryPending: false,
			lastClassificationHash: null,
			active: true,
			createdAt: 1,
			budgetPlan: null,
			pausedReason: null,
			pausedUntil: null,
		});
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
