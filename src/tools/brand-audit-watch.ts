// SPDX-License-Identifier: BUSL-1.1

/**
 * Brand-audit watch tools — register / list / delete recurring brand-audit watches.
 *
 * Originally a single `action`-discriminated `brand_audit_watch` tool; split
 * into three single-purpose MCP tools (`register_brand_audit_watch`,
 * `list_brand_audit_watches`, `delete_brand_audit_watch`) so that read and
 * destructive operations live in separate tools per the Anthropic Directory
 * review criteria. Owner-scoped: a caller's principalId is bound at every
 * operation, and any cross-owner attempt surfaces as `notFound` (never
 * `accessDenied`) to defend against ID enumeration.
 *
 * Watch storage: `brand_audit_watches` in BRAND_AUDIT_DB. The cron tick in
 * `src/scheduled.ts` enumerates active rows, enqueues
 * `brand_audit_batch_start` for each due watch, and POSTs a diff webhook on
 * classification drift.
 *
 * SSRF defense at register time: `validateOutboundUrl` rejects private-IP
 * targets, userinfo-bearing URLs, non-https schemes (Cloudflare browser
 * rendering quirk aside, we don't accept http for webhooks). Re-validated at
 * delivery time in `src/scheduled.ts:handleBrandAuditWatches` via safeFetch.
 *
 * Cap: 20 active watches per quota identity. That is the organisation for people
 * who sign in through one, else the caller. Prevents one customer from
 * scheduling unbounded recurring cost. Ownership stays per person.
 */

import { logError } from '../lib/log';
import { buildCheckResult, createFinding, type CheckResult, type CheckStatus } from '../lib/scoring';
import { validateOutboundUrl, validateDomain, sanitizeDomain } from '../lib/sanitize';
import { createRejectedRequestBuilder } from './async-start-error-result';
import { deriveWatchWebhookSecret } from '../lib/watch-webhook-signing';
import { isBrandDriftReceiverTarget } from '../lib/brand-drift-receiver';
import { isMissingWatchQuotaColumn } from '../lib/brand-audit-watch-columns';
import { BRAND_AUDIT_TARGET_DEADLINE_MS, targetRunningSince } from '../lib/brand-audit-reaper';
import { isCompletedCheck } from '../lib/ungraded-display';
import type { BrandAuditStatus, BrandAuditWatchInterval, BrandAuditWatchRow } from '../lib/db/brand-audit-schema';

import { BRAND_DISCOVERY_CATEGORY as CATEGORY } from '../lib/brand-audit-category';

/** Hard cap on active watches per quota identity. */
const MAX_ACTIVE_WATCHES = 20;

export interface RegisterBrandAuditWatchArgs {
	/** Domain to watch. */
	domain?: string;
	/** Recurrence interval. */
	interval?: BrandAuditWatchInterval;
	/** Optional webhook URL; null/undefined → logging-only watch. */
	webhook_url?: string;
}

export interface DeleteBrandAuditWatchArgs {
	/** Watch ID returned by register_brand_audit_watch. */
	watchId?: string;
}

export interface BrandAuditWatchDeps {
	db: D1Database;
	/** UUID generator override for deterministic tests. */
	generateId?: () => string;
	/** Clock override for tests (epoch ms). */
	now?: () => number;
	/** Validated server secret for webhook signing. Unset = feature off; register returns no secret. */
	signingSecret?: string;
	/**
	 * True only on the authenticated internal tool door, where the first-party
	 * service registers watches that deliver to BlackVeil's own Brand Drift
	 * receiver. Unset everywhere else, so a public caller cannot point a watch
	 * at that receiver and have the internal webhook key attached to it.
	 */
	allowBrandDriftReceiver?: boolean;
	/** Counts the watch limit and the runs' monthly budget when that is not the owner (see TierAuthResult.quotaPrincipal). */
	quotaPrincipalId?: string;
	/** Caller's tier, stored so the cron can charge each run. Unset, or a first-party watch = runs are not charged. */
	quotaTier?: string;
}

const SIGNING_SECRET_NOTE =
	"signingSecret verifies the X-Blackveil-Signature header on this watch's webhook deliveries; it is shown only at registration, so store it now.";

/** Per-watch signing secret fields for the registration result: only for a webhook watch with signing enabled. */
async function signingSecretFields(
	watchId: string,
	webhookUrl: string | undefined,
	serverSecret: string | undefined,
): Promise<{ signingSecret?: string; signingSecretNote?: string }> {
	if (!webhookUrl || !serverSecret) return {};
	return { signingSecret: await deriveWatchWebhookSecret(serverSecret, watchId), signingSecretNote: SIGNING_SECRET_NOTE };
}

const errorResult = createRejectedRequestBuilder<
	'invalidInput' | 'notFound' | 'quotaExceeded' | 'watchLimitExceeded' | 'persistenceFailure'
>(CATEGORY, 'Brand audit watch');

function checkDomainPresent(args: RegisterBrandAuditWatchArgs): CheckResult | undefined {
	if (!args.domain || typeof args.domain !== 'string') return errorResult('invalidInput', 'domain is required.');
	return undefined;
}

function checkIntervalValid(args: RegisterBrandAuditWatchArgs): CheckResult | undefined {
	if (!args.interval || !['daily', 'weekly', 'monthly'].includes(args.interval)) {
		return errorResult('invalidInput', 'interval must be one of daily|weekly|monthly.');
	}
	return undefined;
}

// SSRF/blocklist guard at register time. The watched domain is scanned on a
// recurring cron cadence, so reject reserved/IP/blocklisted targets here
// rather than storing a row that fails every cycle (#198).
function checkDomainAllowed(domain: string): CheckResult | undefined {
	const domainValidation = validateDomain(domain);
	if (domainValidation.valid) return undefined;
	return errorResult('invalidInput', `Invalid domain: ${domainValidation.error ?? 'not allowed'}`);
}

function checkWebhookUrl(webhookUrl: string | undefined, allowBrandDriftReceiver: boolean): CheckResult | undefined {
	if (!webhookUrl) return undefined;
	// Delivery to this receiver carries the internal webhook key, so only the
	// first-party door may target it — whatever query string the caller adds.
	if (!allowBrandDriftReceiver && isBrandDriftReceiverTarget(webhookUrl)) {
		return errorResult('invalidInput', 'Invalid webhook_url: this BlackVeil endpoint is reserved and cannot be used as a watch webhook.');
	}
	const v = validateOutboundUrl(webhookUrl);
	if (v.valid) return undefined;
	return errorResult('invalidInput', `webhook_url failed SSRF validation: ${v.error ?? 'invalid URL'}`);
}

/**
 * Pure input validation for {@link registerBrandAuditWatch}: the first failing
 * check wins, in the original order (domain, interval, domain policy, webhook).
 * Returns `undefined` when the input is acceptable. Never touches D1.
 */
function validateRegisterInput(args: RegisterBrandAuditWatchArgs, allowBrandDriftReceiver: boolean): CheckResult | undefined {
	return (
		checkDomainPresent(args) ??
		checkIntervalValid(args) ??
		checkDomainAllowed(args.domain as string) ??
		checkWebhookUrl(args.webhook_url, allowBrandDriftReceiver)
	);
}

/**
 * Keep the cap check and mutation in one SQLite statement. D1 serializes
 * statements for a database, so concurrent registrations cannot all pass a
 * stale preflight COUNT before inserting. A row without a quota identity
 * (registered before the column existed) counts under its owner.
 */
const INSERT_WATCH_SQL = `INSERT INTO brand_audit_watches (id, owner_id, domain, interval, webhook_url, active, created_at, quota_principal_id, quota_tier)
	SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?
	WHERE (
	  SELECT COUNT(*)
	  FROM brand_audit_watches
	  WHERE active = 1 AND (quota_principal_id = ? OR (quota_principal_id IS NULL AND owner_id = ?))
	) < ?`;

/** Same statement for a database without the quota columns: the cap is per owner. */
const INSERT_WATCH_WITHOUT_QUOTA_SQL = `INSERT INTO brand_audit_watches (id, owner_id, domain, interval, webhook_url, active, created_at)
	SELECT ?, ?, ?, ?, ?, ?, ?
	WHERE (
	  SELECT COUNT(*)
	  FROM brand_audit_watches
	  WHERE owner_id = ? AND active = 1
	) < ?`;

/** Run the capped insert. `meta.changes` is 0 when the cap was reached as the statement ran. */
async function insertWatch(
	args: RegisterBrandAuditWatchArgs,
	ownerId: string,
	deps: BrandAuditWatchDeps,
	row: { watchId: string; domain: string; now: number },
): Promise<D1Result> {
	const values = [row.watchId, ownerId, row.domain, args.interval, args.webhook_url ?? null, 1, row.now];
	const quotaId = deps.quotaPrincipalId ?? ownerId;
	try {
		return await deps.db
			.prepare(INSERT_WATCH_SQL)
			.bind(...values, quotaId, deps.quotaTier ?? null, quotaId, ownerId, MAX_ACTIVE_WATCHES)
			.run();
	} catch (err) {
		if (!isMissingWatchQuotaColumn(err)) throw err;
		return deps.db
			.prepare(INSERT_WATCH_WITHOUT_QUOTA_SQL)
			.bind(...values, ownerId, MAX_ACTIVE_WATCHES)
			.run();
	}
}

/**
 * Insert the watch row. Returns an error result when the quota identity is at
 * the cap or D1 throws, `undefined` on success.
 */
async function persistWatch(
	args: RegisterBrandAuditWatchArgs,
	ownerId: string,
	deps: BrandAuditWatchDeps,
	row: { watchId: string; domain: string; now: number },
): Promise<CheckResult | undefined> {
	try {
		const insertResult = await insertWatch(args, ownerId, deps, row);
		if (insertResult.meta.changes !== 0) return undefined;
		const shared = deps.quotaPrincipalId !== undefined && deps.quotaPrincipalId !== ownerId;
		return errorResult(
			'watchLimitExceeded',
			shared
				? `Your organization shares a limit of ${MAX_ACTIVE_WATCHES} active watches and has reached it. You or a colleague must delete a watch before another can be registered.`
				: `Per-principal cap of ${MAX_ACTIVE_WATCHES} active watches reached. Delete an existing watch before registering another.`,
			{ current: MAX_ACTIVE_WATCHES, limit: MAX_ACTIVE_WATCHES },
		);
	} catch (err) {
		logError(err instanceof Error ? err : String(err), { category: 'brand_audit_watch', details: { stage: 'register' } });
		return errorResult('persistenceFailure', 'Failed to register watch.');
	}
}

async function registeredResult(
	args: RegisterBrandAuditWatchArgs,
	row: { watchId: string; domain: string; now: number },
	serverSecret: string | undefined,
	budgetPlan: string | null,
): Promise<CheckResult> {
	const signing = await signingSecretFields(row.watchId, args.webhook_url, serverSecret);
	return buildCheckResult(CATEGORY, [
		createFinding(
			CATEGORY,
			`Brand audit watch registered: ${row.domain} (${args.interval})`,
			'info',
			`watchId=${row.watchId} interval=${args.interval} webhook=${args.webhook_url ? 'set' : 'none'}${budgetPlan ? ` budgetPlan=${budgetPlan}` : ''}`,
			{
				summary: true,
				watchId: row.watchId,
				domain: row.domain,
				interval: args.interval,
				hasWebhook: Boolean(args.webhook_url),
				createdAt: row.now,
				budgetPlan,
				...signing,
			},
		),
	]);
}

/**
 * A watch the first-party service registers for its own receiver. Its runs are
 * not charged; it still counts towards the active-watch limit. Both conditions
 * are needed: the door alone also serves watches with other webhooks, and the
 * URL alone is caller input.
 */
function isFirstPartyWatch(args: RegisterBrandAuditWatchArgs, deps: BrandAuditWatchDeps): boolean {
	return deps.allowBrandDriftReceiver === true && !!args.webhook_url && isBrandDriftReceiverTarget(args.webhook_url) !== null;
}

/** True when scheduled runs at this tier can ever be paid for. Imported on use: the quota module needs the Workers runtime. */
async function tierHasBudget(tier: string): Promise<boolean> {
	const { BRAND_AUDIT_QUOTAS } = await import('../lib/brand-audit-quota');
	return (BRAND_AUDIT_QUOTAS[tier as keyof typeof BRAND_AUDIT_QUOTAS] ?? 0) > 0;
}

/** Create a new recurring brand-audit watch. */
export async function registerBrandAuditWatch(
	args: RegisterBrandAuditWatchArgs,
	ownerId: string,
	deps: BrandAuditWatchDeps,
): Promise<CheckResult> {
	const invalid = validateRegisterInput(args, deps.allowBrandDriftReceiver === true);
	if (invalid) return invalid;

	const quotaTier = isFirstPartyWatch(args, deps) ? undefined : deps.quotaTier;
	if (quotaTier !== undefined && !(await tierHasBudget(quotaTier))) {
		return errorResult(
			'quotaExceeded',
			'Your plan includes no monthly brand audit budget, so this watch would never run. Nothing was registered.',
			{
				limit: 0,
			},
		);
	}

	const watchId = (deps.generateId ?? defaultGenerateId)();
	const now = (deps.now ?? Date.now)();
	// validateRegisterInput proved args.domain is a non-empty string.
	const row = { watchId, domain: sanitizeDomain(args.domain as string), now };

	const failure = await persistWatch(args, ownerId, { ...deps, quotaTier }, row);
	return failure ?? (await registeredResult(args, row, deps.signingSecret, quotaTier ?? null));
}

/**
 * One-way correlation for bv-web's high-entropy callback credential. This lets
 * entitlement cleanup identify a registration whose success response was lost
 * without returning the webhook URL or its bearer token from the list tool.
 */
async function webhookTokenFingerprint(webhookUrl: string | null): Promise<string | null> {
	if (!webhookUrl) return null;
	try {
		const token = new URL(webhookUrl).searchParams.get('t');
		// Only fingerprint high-entropy URL-safe tokens; do not make low-entropy
		// customer query values available to offline guessing through this field.
		if (!token || !/^[A-Za-z0-9_-]{20,128}$/.test(token)) return null;
		const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(token)));
		return Array.from(digest, (byte) => byte.toString(16).padStart(2, '0')).join('');
	} catch {
		return null;
	}
}

type ListedWatchRow = Omit<BrandAuditWatchRow, 'quota_resume_at'> & { quota_resume_at?: number | null; delivery_pending: number };

/** The owner's rows, without the quota fields on a database that lacks the quota columns. */
async function selectWatches(db: D1Database, ownerId: string): Promise<ListedWatchRow[]> {
	const select = async (extraColumn: string) => {
		const rows = await db
			.prepare(
				`SELECT id, owner_id, domain, interval, webhook_url, last_run_at, last_classification_hash, active, created_at, pending_webhook_json IS NOT NULL AS delivery_pending${extraColumn} FROM brand_audit_watches WHERE owner_id = ? ORDER BY created_at DESC`,
			)
			.bind(ownerId)
			.all<ListedWatchRow>();
		return rows.results ?? [];
	};
	try {
		return await select(', quota_resume_at, quota_tier');
	} catch (err) {
		if (!isMissingWatchQuotaColumn(err)) throw err;
		return select('');
	}
}

interface LastRunRow {
	watch_id: string;
	audit_id: string;
	status: BrandAuditStatus;
	created_at: number;
	completed_at: number | null;
	has_result: number;
	check_status: CheckStatus | null;
}

interface LastRun {
	auditId: string;
	/** `incomplete` = the run ended, but a lookup it depends on failed, so it has no verdict. */
	status: BrandAuditStatus | 'incomplete';
}

/**
 * The audit of each watch's last run. A watch row does not store it, so take the owner's newest scheduled
 * audit of that domain that existed when the run was sent (`last_run_at`). Two watches on one domain that
 * ran in the same tick can show each other's audit; both audited the same domain at the same moment.
 */
const LAST_RUNS_SQL = `SELECT w.id AS watch_id, t.audit_id, t.status, t.created_at, t.completed_at, t.result_json IS NOT NULL AS has_result,
	  CASE WHEN json_valid(t.result_json) THEN json_extract(t.result_json, '$.checkStatus') END AS check_status
	FROM brand_audit_watches w
	JOIN brand_audit_targets t ON t.target = w.domain AND t.audit_id = (
	  SELECT a.id
	  FROM brand_audits a
	  JOIN brand_audit_targets run ON run.audit_id = a.id AND run.target = w.domain
	  WHERE a.owner_id = w.owner_id AND substr(a.id, 1, 6) = 'watch_' AND a.created_at <= w.last_run_at
	  ORDER BY a.created_at DESC
	  LIMIT 1
	)
	WHERE w.owner_id = ?`;

function lastRunStatus(row: LastRunRow, now: number): LastRun['status'] {
	const stuck = row.status === 'running' && now - targetRunningSince(row) > BRAND_AUDIT_TARGET_DEADLINE_MS;
	// A stuck second pass leaves the first result standing, as in `brand_audit_status`.
	const status = stuck ? (row.has_result ? 'completed' : 'failed') : row.status;
	return status === 'completed' && !isCompletedCheck({ checkStatus: row.check_status ?? undefined }) ? 'incomplete' : status;
}

/** Last run per watch id. Empty when it cannot be read: the list itself still answers, and says that no outcome is known. */
async function selectLastRuns(db: D1Database, ownerId: string, now: number): Promise<Map<string, LastRun>> {
	try {
		const rows = await db.prepare(LAST_RUNS_SQL).bind(ownerId).all<LastRunRow>();
		return new Map((rows.results ?? []).map((row) => [row.watch_id, { auditId: row.audit_id, status: lastRunStatus(row, now) }]));
	} catch (err) {
		logError(err instanceof Error ? err : String(err), { category: 'brand_audit_watch', details: { stage: 'list_last_runs' } });
		return new Map();
	}
}

/** Whether scheduled runs wait for the next month's budget, and until when (epoch ms). Both null when they do not. */
function pauseFields(row: ListedWatchRow, now: number): { pausedReason: 'monthly_budget_spent' | null; pausedUntil: number | null } {
	const paused = Boolean(row.active) && typeof row.quota_resume_at === 'number' && row.quota_resume_at > now;
	return { pausedReason: paused ? 'monthly_budget_spent' : null, pausedUntil: paused ? (row.quota_resume_at as number) : null };
}

/** Readable counterpart of {@link pauseFields}: names each paused watch and its end date. Empty when none is paused. */
function pausedText(watches: Array<{ domain: string; pausedUntil: number | null }>): string {
	const paused = watches.flatMap(({ domain, pausedUntil }) =>
		pausedUntil === null ? [] : [`${domain} (until ${new Date(pausedUntil).toISOString().slice(0, 10)} UTC)`],
	);
	return paused.length === 0 ? '' : ` Paused because the monthly budget of the watch's plan is spent: ${paused.join(', ')}. After a plan change, delete the watch and register it again.`;
}

/** List the caller's recurring brand-audit watches. */
export async function listBrandAuditWatches(ownerId: string, deps: BrandAuditWatchDeps): Promise<CheckResult> {
	const rows = await selectWatches(deps.db, ownerId);
	const now = (deps.now ?? Date.now)();
	const lastRuns = rows.some((r) => r.last_run_at !== null) ? await selectLastRuns(deps.db, ownerId, now) : new Map<string, LastRun>();
	const watches = await Promise.all(
		rows.map(async (r) => ({
			watchId: r.id,
			domain: r.domain,
			interval: r.interval,
			hasWebhook: r.webhook_url !== null,
			webhookTokenFingerprint: await webhookTokenFingerprint(r.webhook_url),
			lastRunAt: r.last_run_at,
			lastRun: lastRuns.get(r.id) ?? null,
			deliveryPending: r.webhook_url !== null && Boolean(r.delivery_pending),
			lastClassificationHash: r.last_classification_hash,
			active: Boolean(r.active),
			createdAt: r.created_at,
			// The plan whose monthly budget the runs use, as it was at registration. Null = runs are not charged.
			budgetPlan: r.quota_tier ?? null,
			...pauseFields(r, now),
		})),
	);

	return buildCheckResult(CATEGORY, [
		createFinding(
			CATEGORY,
			`Brand audit watches: ${watches.length}`,
			'info',
			`${watches.length} watch(es) for principal.${pausedText(watches)}`,
			{
				summary: true,
				count: watches.length,
				watches,
			},
		),
	]);
}

/** Delete a recurring brand-audit watch the caller owns. */
export async function deleteBrandAuditWatch(
	args: DeleteBrandAuditWatchArgs,
	ownerId: string,
	deps: BrandAuditWatchDeps,
): Promise<CheckResult> {
	if (!args.watchId || typeof args.watchId !== 'string') {
		return errorResult('invalidInput', 'watchId is required.');
	}

	const existing = (await deps.db.prepare('SELECT owner_id FROM brand_audit_watches WHERE id = ? LIMIT 1').bind(args.watchId).first()) as {
		owner_id: string;
	} | null;

	if (!existing || existing.owner_id !== ownerId) {
		// notFound — never confirm existence of a row the caller doesn't own.
		return errorResult('notFound', `No watch with id ${args.watchId}.`, { watchId: args.watchId });
	}

	await deps.db.prepare('DELETE FROM brand_audit_watches WHERE id = ? AND owner_id = ?').bind(args.watchId, ownerId).run();

	return buildCheckResult(CATEGORY, [
		createFinding(CATEGORY, `Brand audit watch deleted: ${args.watchId}`, 'info', '', {
			summary: true,
			deleted: true,
			watchId: args.watchId,
		}),
	]);
}

function defaultGenerateId(): string {
	return crypto.randomUUID();
}
