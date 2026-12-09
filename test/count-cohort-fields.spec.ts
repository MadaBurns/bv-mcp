// SPDX-License-Identifier: BUSL-1.1

// count_cohort_fields: counts DMARC policy, inbound mail provider and DNSSEC state across the stored
// results of finished batch_scan_start jobs. It reads KV and scans nothing.

import { describe, expect, it, vi } from 'vitest';
import { compactBatchScanResults, type BatchScanResultItem } from '../src/tools/batch-scan';
import { evaluateToolPolicy } from '../src/lib/config';
import type { AsyncBatchJob, AsyncBatchStatus } from '../src/tools/batch-scan-async';

type Field = { status: 'assessed'; value: unknown } | { status: 'not_assessed'; reason: string };
type Row = Record<string, unknown> & { domain: string };

const hex = (n: number) => `bs_${n.toString(16).padStart(40, '0')}`;

function memoryKv(): KVNamespace & { values: Map<string, string> } {
	const values = new Map<string, string>();
	return {
		values,
		get: vi.fn(async (key: string, type?: string) => {
			const value = values.get(key) ?? null;
			return type === 'json' && value ? JSON.parse(value) : value;
		}),
		put: vi.fn(async (key: string, value: string) => {
			values.set(key, value);
		}),
	} as unknown as KVNamespace & { values: Map<string, string> };
}

const assessed = (value: unknown): Field => ({ status: 'assessed', value });
const notAssessed = (reason: string): Field => ({ status: 'not_assessed', reason });

/** A scanned domain row as the queue job now stores it. */
function row(domain: string, fields: { dmarc?: Field; mail?: Field; dnssec?: Field }, extra: Record<string, unknown> = {}): Row {
	return {
		domain,
		score: 70,
		grade: 'B',
		measured: true,
		findingCounts: { critical: 0, high: 0, medium: 0, low: 0 },
		categoryScores: {},
		scoringProfile: 'mail_enabled',
		evidence: { attempted: 5, completed: 5, ratio: 1 },
		dmarcPolicy: fields.dmarc ?? assessed('reject'),
		mailProvider: fields.mail ?? assessed({ kind: 'detected', providers: ['Google Workspace'] }),
		dnssecState: fields.dnssec ?? assessed('unsigned'),
		...extra,
	};
}

function seedJob(
	kv: KVNamespace & { values: Map<string, string> },
	n: number,
	rows: Row[] | undefined,
	opts: { status?: AsyncBatchStatus; principalId?: string; hash?: string; model?: string } = {},
): string {
	const jobId = hex(n);
	const job = {
		jobId,
		principalId: opts.principalId ?? 'principal-a',
		status: opts.status ?? 'completed',
		domains: (rows ?? []).map((r) => r.domain),
		forceRefresh: false,
		createdAt: 1,
		updatedAt: Date.now(),
		expiresAt: Date.now() + 1_000_000,
		scoringModelVersion: opts.model ?? '2.0.0',
		dnsChecksPackageVersion: '1.0.0',
		scoringConfigHash: opts.hash ?? 'hash-a',
		...(rows ? { result: { results: rows, incomplete: false, unscanned: [] } } : {}),
	} as unknown as AsyncBatchJob;
	kv.values.set(`async-batch:v1:${jobId}`, JSON.stringify(job));
	return jobId;
}

async function call(kv: KVNamespace, args: Record<string, unknown>, principalId = 'principal-a') {
	const { handleToolsCall } = await import('../src/handlers/tools');
	return handleToolsCall({ name: 'count_cohort_fields', arguments: args }, undefined, {
		principalId,
		asyncBatchKv: kv,
		authTier: 'owner',
	} as never);
}

interface FieldCounts {
	assessed: number;
	notAssessed: { total: number; byReason: Record<string, number> };
	buckets: Array<{ value: string; count: number; share: number | null; meaning?: string }>;
	shareComputable: boolean;
}
interface Counts {
	jobsCounted: string[];
	jobsNotCounted: Array<{ jobId: string; status: string }>;
	domainsSubmitted: number;
	duplicatesIgnored: number;
	domainsCounted: number;
	apart: { doesNotExist: number; brokenDelegation: number; notScanned: number };
	domainsInShares: number;
	mixedVersions: boolean;
	dmarcPolicy: FieldCounts;
	dmarcAmongInboundMail: FieldCounts & { domains: number };
	mailProvider: FieldCounts & {
		byProvider: Array<{ provider: string; count: number; share: number | null }>;
		multipleProviders: number;
	};
	dnssecState: FieldCounts;
}

async function counts(kv: KVNamespace, jobIds: string[]): Promise<Counts> {
	const result = await call(kv, { job_ids: jobIds });
	expect(result.isError, JSON.stringify(result.content)).not.toBe(true);
	return result.structuredContent as unknown as Counts;
}

const bucket = (f: FieldCounts, value: string) => f.buckets.find((b) => b.value === value);

describe('count_cohort_fields: counting', () => {
	it('counts per value, adds up, and counts the three apart groups separately', async () => {
		const kv = memoryKv();
		const a = seedJob(kv, 1, [
			row('a.example', { dmarc: assessed('reject'), dnssec: assessed('signed') }),
			row('b.example', { dmarc: assessed('quarantine'), dnssec: assessed('unsigned') }),
			row('c.example', { dmarc: assessed('none'), dnssec: assessed('not_validating') }),
			row('d.example', { dmarc: assessed('invalid'), dnssec: assessed('unsigned') }),
			row('gone.example', { dmarc: notAssessed('check_not_run') }, { resolves: false, measured: false, score: null, grade: null }),
			row('broken.example', {}, { resolves: 'broken', measured: false, score: null, grade: null }),
			row('late.example', { dmarc: notAssessed('check_not_run') }, { error: 'batch_budget_exceeded', measured: false }),
		]);

		const out = await counts(kv, [a]);

		expect(out.domainsCounted).toBe(7);
		expect(out.apart).toEqual({ doesNotExist: 1, brokenDelegation: 1, notScanned: 1 });
		expect(out.domainsInShares).toBe(4);
		const d = out.dmarcPolicy;
		expect(d.assessed).toBe(4);
		expect(d.buckets.map((b) => [b.value, b.count])).toEqual(
			expect.arrayContaining([
				['reject', 1],
				['quarantine', 1],
				['none', 1],
				['invalid', 1],
			]),
		);
		expect(d.buckets.reduce((s, b) => s + b.count, 0) + d.notAssessed.total).toBe(out.domainsInShares);
		expect(bucket(d, 'reject')?.share).toBeCloseTo(0.25, 4);
		expect(out.dnssecState.assessed).toBe(4);
		expect(bucket(out.dnssecState, 'unsigned')?.count).toBe(2);
		expect(bucket(out.dnssecState, 'signed')?.count).toBe(1);
		expect(bucket(out.dnssecState, 'not_validating')?.count).toBe(1);
	});

	it('does not read the scan again: no write to KV', async () => {
		const kv = memoryKv();
		const a = seedJob(kv, 1, [row('a.example', {})]);
		await counts(kv, [a]);
		expect(kv.put).not.toHaveBeenCalled();
	});

	it('counts a domain repeated across jobs once and reports how many were ignored', async () => {
		const kv = memoryKv();
		const a = seedJob(kv, 1, [row('a.example', {}), row('b.example', {})]);
		const b = seedJob(kv, 2, [row('A.example', {}), row('c.example', {})]);

		const out = await counts(kv, [a, b]);

		expect(out.domainsSubmitted).toBe(4);
		expect(out.duplicatesIgnored).toBe(1);
		expect(out.domainsCounted).toBe(3);
	});

	it('keeps the scanned row when a repeated domain was unscanned in an earlier job', async () => {
		const kv = memoryKv();
		const a = seedJob(kv, 1, [row('a.example', {}, { error: 'batch_budget_exceeded', measured: false })]);
		const b = seedJob(kv, 2, [row('a.example', { dmarc: assessed('reject') })]);

		const out = await counts(kv, [a, b]);

		expect(out.apart.notScanned).toBe(0);
		expect(bucket(out.dmarcPolicy, 'reject')?.count).toBe(1);
	});

	it('states the duplicate rule and counts the scanned row when job 1 had the domain as not existing and job 2 scanned it', async () => {
		const kv = memoryKv();
		const a = seedJob(kv, 1, [row('a.example', {}, { resolves: false, measured: false })]);
		const b = seedJob(kv, 2, [row('a.example', { dmarc: assessed('reject') })]);

		const out = (await counts(kv, [a, b])) as Counts & { duplicateRule: string };

		expect(out.duplicatesIgnored).toBe(1);
		expect(out.apart.doesNotExist).toBe(1);
		expect(out.domainsInShares).toBe(0);
		expect(out.duplicateRule).toMatch(/scanned row replaces a not-scanned one/);
		expect(out.duplicateRule).toMatch(/first job in the order given wins/);
	});

	it('says brokenDelegation includes domains whose DNSSEC validation failed', async () => {
		const kv = memoryKv();
		const a = seedJob(kv, 1, [row('a.example', {}, { resolves: 'broken', measured: false })]);

		const out = (await counts(kv, [a])) as Counts & { apartMeaning: Record<string, string> };

		expect(out.apart.brokenDelegation).toBe(1);
		expect(out.apartMeaning.brokenDelegation).toMatch(/DNSSEC validation/);
	});

	it('gives a malformed stored value its own reason, distinct from not recorded', async () => {
		const kv = memoryKv();
		const a = seedJob(kv, 1, [row('a.example', { mail: assessed({ kind: 'detected', providers: [] }) })]);

		const out = await counts(kv, [a]);

		expect(out.mailProvider.notAssessed.byReason).toEqual({ malformed_value: 1 });
	});

	it('lists a completed job with no stored result under a status that says the result is missing', async () => {
		const kv = memoryKv();
		const a = seedJob(kv, 1, undefined, { status: 'completed' });

		const out = await counts(kv, [a]);

		expect(out.jobsNotCounted).toEqual([{ jobId: a, status: 'completed_result_missing' }]);
	});

	it('a not-assessed domain is broken down by reason and never changes an adoption share', async () => {
		const kv = memoryKv();
		const a = seedJob(kv, 1, [
			row('a.example', { dmarc: assessed('reject') }),
			row('b.example', { dmarc: assessed('none') }),
			row('c.example', { dmarc: notAssessed('timeout') }),
			row('d.example', { dmarc: notAssessed('error') }),
			row('e.example', { dmarc: notAssessed('timeout') }),
		]);

		const out = await counts(kv, [a]);

		expect(out.dmarcPolicy.assessed).toBe(2);
		expect(out.dmarcPolicy.notAssessed).toEqual({ total: 3, byReason: { timeout: 2, error: 1 } });
		expect(bucket(out.dmarcPolicy, 'reject')?.share).toBeCloseTo(0.5, 4);
	});

	it('gives invalid and not_validating a meaning that cannot be read as no record or unsigned', async () => {
		const kv = memoryKv();
		const a = seedJob(kv, 1, [row('a.example', { dmarc: assessed('invalid'), dnssec: assessed('not_validating') })]);

		const out = await counts(kv, [a]);

		expect(bucket(out.dmarcPolicy, 'invalid')?.meaning).toMatch(/not the same as no record/i);
		expect(bucket(out.dnssecState, 'not_validating')?.meaning).toMatch(/not the same as unsigned/i);
	});

	it('reports a share with no assessed domains as not computable, never 0% or 100%', async () => {
		const kv = memoryKv();
		const a = seedJob(kv, 1, [row('a.example', { dmarc: notAssessed('timeout') }), row('b.example', { dmarc: notAssessed('error') })]);

		const out = await counts(kv, [a]);

		expect(out.dmarcPolicy.assessed).toBe(0);
		expect(out.dmarcPolicy.shareComputable).toBe(false);
		for (const b of out.dmarcPolicy.buckets) expect(b.share).toBeNull();
	});

	it('counts a domain with several providers once under each and states how many such domains', async () => {
		const kv = memoryKv();
		const a = seedJob(kv, 1, [
			row('a.example', { mail: assessed({ kind: 'detected', providers: ['Google Workspace', 'Proofpoint'] }) }),
			row('b.example', { mail: assessed({ kind: 'detected', providers: ['Google Workspace'] }) }),
			row('c.example', { mail: assessed({ kind: 'unrecognized' }) }),
			row('d.example', { mail: assessed({ kind: 'no_inbound_mail' }) }),
			row('e.example', { mail: notAssessed('provider_detection_failed') }),
		]);

		const out = await counts(kv, [a]);
		const m = out.mailProvider;

		expect(m.assessed).toBe(4);
		expect(m.notAssessed.byReason).toEqual({ provider_detection_failed: 1 });
		expect(bucket(m, 'detected')?.count).toBe(2);
		expect(bucket(m, 'unrecognized')?.count).toBe(1);
		expect(bucket(m, 'no_inbound_mail')?.count).toBe(1);
		expect(m.multipleProviders).toBe(1);
		const google = m.byProvider.find((p) => p.provider === 'Google Workspace');
		const proof = m.byProvider.find((p) => p.provider === 'Proofpoint');
		expect(google?.count).toBe(2);
		expect(proof?.count).toBe(1);
		expect(google?.share).toBeCloseTo(0.5, 4);
	});

	it('also gives DMARC among domains that receive mail', async () => {
		const kv = memoryKv();
		const a = seedJob(kv, 1, [
			row('a.example', { dmarc: assessed('reject'), mail: assessed({ kind: 'detected', providers: ['X'] }) }),
			row('b.example', { dmarc: assessed('none'), mail: assessed({ kind: 'unrecognized' }) }),
			row('c.example', { dmarc: assessed('no_record'), mail: assessed({ kind: 'no_inbound_mail' }) }),
			row('d.example', { dmarc: assessed('reject'), mail: notAssessed('error') }),
		]);

		const out = await counts(kv, [a]);

		expect(out.dmarcAmongInboundMail.domains).toBe(2);
		expect(out.dmarcAmongInboundMail.assessed).toBe(2);
		expect(bucket(out.dmarcAmongInboundMail, 'reject')?.share).toBeCloseTo(0.5, 4);
		expect(bucket(out.dmarcAmongInboundMail, 'no_record')?.count).toBe(0);
		expect(out.dmarcPolicy.assessed).toBe(4);
	});

	it('flags mixed scoring versions across jobs', async () => {
		const kv = memoryKv();
		const a = seedJob(kv, 1, [row('a.example', {})], { hash: 'hash-a' });
		const b = seedJob(kv, 2, [row('b.example', {})], { hash: 'hash-b' });
		const c = seedJob(kv, 3, [row('c.example', {})], { hash: 'hash-a' });

		expect((await counts(kv, [a, c])).mixedVersions).toBe(false);
		expect((await counts(kv, [a, b])).mixedVersions).toBe(true);
	});

	it('lists a job that is not finished and does not count it', async () => {
		const kv = memoryKv();
		const a = seedJob(kv, 1, [row('a.example', {})]);
		const b = seedJob(kv, 2, undefined, { status: 'running' });
		const c = seedJob(kv, 3, undefined, { status: 'failed' });

		const out = await counts(kv, [a, b, c]);

		expect(out.jobsCounted).toEqual([a]);
		expect(out.jobsNotCounted).toEqual([
			{ jobId: b, status: 'running' },
			{ jobId: c, status: 'failed' },
		]);
		expect(out.domainsCounted).toBe(1);
	});

	it('counts a result stored before the fields existed as not assessed with its own reason, never as a value', async () => {
		const kv = memoryKv();
		const legacy = row('old.example', {});
		delete legacy.dmarcPolicy;
		delete legacy.mailProvider;
		delete legacy.dnssecState;
		const a = seedJob(kv, 1, [legacy, row('new.example', { dmarc: assessed('reject') })]);

		const out = await counts(kv, [a]);

		expect(out.dmarcPolicy.assessed).toBe(1);
		expect(out.dmarcPolicy.notAssessed).toEqual({ total: 1, byReason: { not_recorded: 1 } });
		expect(out.mailProvider.notAssessed.byReason).toEqual({ not_recorded: 1 });
		expect(out.dnssecState.notAssessed.byReason).toEqual({ not_recorded: 1 });
		expect(bucket(out.dmarcPolicy, 'reject')?.share).toBeCloseTo(1, 4);
		expect(out.dmarcAmongInboundMail.domains).toBe(1);
	});
});

describe('count_cohort_fields: what batch jobs now store', () => {
	it('compactBatchScanResults keeps the three fields and resolves per domain', () => {
		const item = {
			domain: 'x.example',
			score: null,
			grade: null,
			measured: false,
			findingCounts: { critical: 0, high: 0, medium: 0, low: 0 },
			categoryScores: {},
			scoringProfile: null,
			evidence: { attempted: 0, completed: 0, ratio: 0 },
			dmarcPolicy: assessed('reject'),
			mailProvider: assessed({ kind: 'unrecognized' }),
			dnssecState: assessed('signed'),
			resolves: 'broken',
		} as unknown as BatchScanResultItem;

		const [out] = compactBatchScanResults([item]).results as unknown as Row[];

		expect(out.dmarcPolicy).toEqual(assessed('reject'));
		expect(out.mailProvider).toEqual(assessed({ kind: 'unrecognized' }));
		expect(out.dnssecState).toEqual(assessed('signed'));
		expect(out.resolves).toBe('broken');
	});

	it('omits resolves when the scan did not report it', () => {
		const item = {
			domain: 'x.example',
			score: 1,
			grade: 'A',
			measured: true,
			findingCounts: { critical: 0, high: 0, medium: 0, low: 0 },
			categoryScores: {},
			scoringProfile: null,
			evidence: { attempted: 1, completed: 1, ratio: 1 },
			dmarcPolicy: assessed('none'),
			mailProvider: assessed({ kind: 'unrecognized' }),
			dnssecState: assessed('signed'),
		} as unknown as BatchScanResultItem;

		const [out] = compactBatchScanResults([item]).results as unknown as Row[];

		expect('resolves' in out).toBe(false);
	});
});

describe('count_cohort_fields: refusals', () => {
	it('refuses more than 50 job ids with a plain message', async () => {
		const kv = memoryKv();
		const ids = Array.from({ length: 51 }, (_, i) => hex(i + 1));
		const result = await call(kv, { job_ids: ids });
		expect(result.isError).toBe(true);
		expect(JSON.stringify(result.content)).toMatch(/50/);
	});

	it('refuses a malformed job id', async () => {
		const result = await call(memoryKv(), { job_ids: ['not-a-job'] });
		expect(result.isError).toBe(true);
		expect(JSON.stringify(result.content)).toMatch(/job/i);
	});

	it('refuses an empty list', async () => {
		const result = await call(memoryKv(), { job_ids: [] });
		expect(result.isError).toBe(true);
	});

	it("refuses another owner's job exactly as reading a job does, and counts nothing", async () => {
		const kv = memoryKv();
		const mine = seedJob(kv, 1, [row('a.example', {})]);
		const theirs = seedJob(kv, 2, [row('b.example', {})], { principalId: 'principal-b' });

		const result = await call(kv, { job_ids: [mine, theirs] });
		const single = await (async () => {
			const { handleToolsCall } = await import('../src/handlers/tools');
			return handleToolsCall({ name: 'batch_scan_findings', arguments: { job_id: theirs } }, undefined, {
				principalId: 'principal-a',
				asyncBatchKv: kv,
				authTier: 'owner',
			} as never);
		})();

		expect(result.isError).toBe(true);
		expect(single.isError).toBe(true);
		expect(JSON.stringify(result.content)).toContain('Batch scan job not found');
		expect(result.structuredContent).toBeUndefined();
	});

	it('refuses a job id that does not exist the same way', async () => {
		const result = await call(memoryKv(), { job_ids: [hex(9)] });
		expect(result.isError).toBe(true);
		expect(JSON.stringify(result.content)).toContain('Batch scan job not found');
	});

	it('is not available when async batch storage is not provisioned', async () => {
		const { handleToolsCall } = await import('../src/handlers/tools');
		const result = await handleToolsCall({ name: 'count_cohort_fields', arguments: { job_ids: [hex(1)] } }, undefined, {
			principalId: 'principal-a',
			authTier: 'owner',
		} as never);
		expect(result.isError).toBe(true);
	});
});

describe('count_cohort_fields: paid-only gate', () => {
	it('refuses anonymous, free and agent callers like the other multi-domain tools', () => {
		for (const tool of ['count_cohort_fields', 'batch_scan_findings']) {
			expect(evaluateToolPolicy({ surface: 'public', tool, authenticated: false, tier: null })).toEqual({ allowed: false, block: 'paid_only' });
			for (const tier of ['free', 'agent'] as const) {
				expect(evaluateToolPolicy({ surface: 'public', tool, authenticated: true, tier })).toEqual({ allowed: false, block: 'paid_only' });
			}
		}
	});

	it('allows a developer-tier caller', () => {
		expect(evaluateToolPolicy({ surface: 'public', tool: 'count_cohort_fields', authenticated: true, tier: 'developer' })).toEqual({
			allowed: true,
		});
	});
});
