// SPDX-License-Identifier: BUSL-1.1

/**
 * Integration (real pipeline + real queue consumer, stubbed discovery, registrar, probe and D1): a nameserver
 * check that could not run never raises a watch alert, and never hides a change that has another cause.
 *
 * Rows of one watch are kept across runs, so each case reads as a history of scheduled audits.
 */

import { describe, expect, it, vi } from 'vitest';
import { MAX_NAMESERVER_PROBES } from '../src/lib/brand-nameserver-verification';
import { runBrandAuditPipeline } from '../src/lib/brand-audit-pipeline';
import { computeClassificationHash } from '../src/lib/brand-audit-classification-diff';
import type { CheckResult, Finding } from '../src/lib/scoring';
import { processBrandAuditMessage, type BrandAuditConsumerDeps } from '../src/queue/brand-audit-consumer';

const BRAND = 'example.com';
const BRAND_NS = ['ns1.example.com', 'ns2.example.com'];

type Probe = 'up' | 'down' | 'moved' | 'gone';

interface Run {
	/** Domains that claim the brand's nameservers. */
	claims: string[];
	/** Domains found some other way, with the signals they carry. */
	others?: Record<string, string[]>;
	/** Domains that claim the brand's nameservers and also carry these signals. `tenant` is the tenant's own declaration. */
	both?: Record<string, string[]>;
	probe: Probe;
}

function finding(domain: string, signals: string[], claimsNs: boolean): Finding {
	return {
		category: 'brand_discovery',
		title: `Discovered candidate: ${domain}`,
		severity: 'low',
		detail: '',
		metadata: {
			candidate: domain,
			signals: signals.map((signal) => (signal === 'tenant' ? 'san' : signal)),
			combinedConfidence: 0.95,
			evidenceObservations: signals.map((signal) => {
				if (signal === 'tenant') return { signal: 'san', metadata: { tier: 0 } };
				return claimsNs && signal === 'ns' ? { signal, metadata: { matchType: 'in_bailiwick' } } : { signal };
			}),
		},
	};
}

function result(findings: Finding[]): CheckResult {
	return { category: 'brand_discovery', passed: true, score: 100, findings };
}

function probeBinding(state: Probe): { fetch: typeof fetch } {
	return {
		fetch: async (_url: RequestInfo | URL, init?: RequestInit) => {
			if (state === 'down') return new Response('unavailable', { status: 502 });
			const { hostname } = JSON.parse(String(init?.body)) as { hostname: string };
			// `gone`: the parent zone says the name does not exist.
			const gone = state === 'gone';
			const ns = gone ? [] : state === 'up' ? BRAND_NS : ['ns1.other.example', 'ns2.other.example'];
			return Response.json({
				hostname,
				parentZone: 'net',
				checkedAt: '2026-01-01T00:00:00.000Z',
				parentNameservers: [],
				parentDelegationNs: ns,
				parentObservations: [{ nameserver: 'a.parent.example', delegationNs: ns, rcode: gone ? 3 : 0 }],
				childObservations: ns.map((nameserver) => ({ nameserver, aaFlag: true, publishedNs: ns, rcode: 0 })),
				glue: [],
			});
		},
	};
}

/** One watch and its history. `audit` runs one scheduled audit and returns the webhook changes it sent. */
function watchHistory() {
	const watch = {
		id: 'w-1',
		owner_id: 'owner-1',
		domain: BRAND,
		interval: 'daily',
		webhook_url: 'https://hooks.example.com/w',
		last_classification_hash: null as string | null,
		last_classification_result_json: null as string | null,
		pending_webhook_json: null as string | null,
	};
	const db = {
		prepare(sql: string) {
			let binds: unknown[] = [];
			const statement = {
				bind(...args: unknown[]) {
					binds = args;
					return statement;
				},
				async first() {
					if (sql.includes('FROM brand_audit_watches')) return { ...watch };
					if (sql.includes('SELECT status, completed_at')) return { status: 'queued', completed_at: null };
					return null;
				},
				async run() {
					if (sql.includes('SET pending_webhook_json = ?')) watch.pending_webhook_json = binds[0] as string;
					if (sql.includes('brand_audit_watches SET last_classification_hash')) {
						watch.last_classification_hash = binds[0] as string;
						watch.last_classification_result_json = binds[1] as string;
						watch.pending_webhook_json = null;
					}
					return { success: true, meta: { changes: 1 } };
				},
				async all() {
					return { results: [], success: true, meta: {} };
				},
			};
			return statement;
		},
	} as unknown as D1Database;

	let runs = 0;
	let report: CheckResult | undefined;
	async function audit({ claims, others = {}, both = {}, probe }: Run) {
		const deliverWebhook = vi.fn(async (_url: string, _payload: unknown) => true);
		const discovery = result([
			{ category: 'brand_discovery', title: 'Discovery', severity: 'info', detail: '', metadata: { summary: true } },
			...claims.map((domain) => finding(domain, ['ns'], true)),
			...Object.entries(others).map(([domain, signals]) => finding(domain, signals, false)),
			...Object.entries(both).map(([domain, signals]) => finding(domain, ['ns', ...signals], true)),
		]);
		const registrar = result([
			{
				category: 'brand_discovery',
				title: 'RDAP registrar',
				severity: 'info',
				detail: '',
				metadata: { registrar: 'Registrar One', registrarIanaId: '1', registrarSource: 'rdap', registrant: null },
			},
		]);
		const verdict = await processBrandAuditMessage(
			{ auditId: `aud-${++runs}`, target: BRAND, format: 'json', watchId: watch.id, ownerId: watch.owner_id },
			{
				db,
				now: () => 1_800_000_000_000,
				deliverWebhook,
				brandAuditSingle: async (target: string) =>
					(report = await runBrandAuditPipeline(
						target,
						{ auditId: `aud-${runs}` },
						{ discoverBrandDomains: async () => discovery, checkRdapLookup: async () => registrar, infraProbe: probeBinding(probe) },
					)),
			} as unknown as BrandAuditConsumerDeps,
		);
		expect(verdict).toBe('ack');
		return deliverWebhook.mock.calls.map(([, payload]) => {
			const { changes } = payload as { changes: Record<'added' | 'removed' | 'modified', Array<{ domain: string; bucket: string }>> };
			const list = (kind: keyof typeof changes) => changes[kind].map(({ domain, bucket }) => `${domain}:${bucket}`);
			return { added: list('added'), removed: list('removed'), modified: list('modified') };
		});
	}

	return {
		audit,
		watch,
		reported: (domain: string) => report!.findings.find((f) => f.metadata?.candidate === domain)!.metadata!,
	};
}

const CLAIMS = ['a.net', 'b.net', 'c.net'];

describe('brand-audit watch: a nameserver check that could not run', () => {
	it('stays silent through an outage of any length, and the report still says what was not checked', async () => {
		const history = watchHistory();
		expect(await history.audit({ claims: CLAIMS, probe: 'up' })).toEqual([
			{ added: ['a.net:consolidated', 'b.net:consolidated', 'c.net:consolidated'], removed: [], modified: [] },
		]);
		const { last_classification_hash: baseline } = history.watch;

		for (let day = 0; day < 3; day++) expect(await history.audit({ claims: CLAIMS, probe: 'down' })).toEqual([]);
		expect(history.reported('a.net')).toMatchObject({ bucket: 'indeterminate', nameserverCheck: 'unavailable' });
		expect(history.reported('a.net').reasons).toContain('the nameserver delegation could not be checked at its source');
		expect(history.watch.last_classification_hash).toBe(baseline);

		expect(await history.audit({ claims: CLAIMS, probe: 'up' })).toEqual([]);
	});

	it('alerts on a definite negative answer, also as the first answer after an outage', async () => {
		const history = watchHistory();
		await history.audit({ claims: ['a.net'], probe: 'up' });
		expect(await history.audit({ claims: ['a.net'], probe: 'down' })).toEqual([]);
		expect(await history.audit({ claims: ['a.net'], probe: 'moved' })).toEqual([
			{ added: [], removed: [], modified: ['a.net:indeterminate'] },
		]);
		expect(await history.audit({ claims: ['a.net'], probe: 'up' })).toEqual([{ added: [], removed: [], modified: ['a.net:consolidated'] }]);
	});

	it('alerts when the parent zone no longer knows an owned domain', async () => {
		const history = watchHistory();
		await history.audit({ claims: ['a.net'], probe: 'up' });
		expect(await history.audit({ claims: ['a.net'], probe: 'gone' })).toEqual([
			{ added: [], removed: [], modified: ['a.net:indeterminate'] },
		]);
	});

	it.each(['app_links', 'bounty_scope', 'tenant'])('alerts when the evidence that owned a domain (%s) goes during an outage', async (signal) => {
		const history = watchHistory();
		// Control: the domain is owned with the probe down, so the nameserver check did not decide it.
		expect(await history.audit({ claims: [], both: { 'a.net': [signal] }, probe: 'down' })).toEqual([
			{ added: ['a.net:consolidated'], removed: [], modified: [] },
		]);
		expect(history.reported('a.net')).not.toHaveProperty('nameserverCheck');
		expect(await history.audit({ claims: ['a.net'], probe: 'down' })).toEqual([
			{ added: [], removed: [], modified: ['a.net:indeterminate'] },
		]);
		expect(await history.audit({ claims: ['a.net'], probe: 'down' })).toEqual([]);
		// The nameservers turn out to be the brand's: the baseline takes that over without an alert.
		expect(await history.audit({ claims: ['a.net'], probe: 'up' })).toEqual([]);
	});

	it('keeps an owned domain silent in an outage after its other evidence went and the check took over', async () => {
		const history = watchHistory();
		await history.audit({ claims: [], both: { 'a.net': ['app_links'] }, probe: 'up' });
		expect(await history.audit({ claims: ['a.net'], probe: 'up' })).toEqual([]);
		expect(await history.audit({ claims: ['a.net'], probe: 'down' })).toEqual([]);
		expect(await history.audit({ claims: ['a.net'], probe: 'up' })).toEqual([]);
	});

	it('alerts in an outage when evidence that came after a verified check goes again', async () => {
		const history = watchHistory();
		await history.audit({ claims: ['a.net'], probe: 'up' });
		expect(await history.audit({ claims: [], both: { 'a.net': ['app_links'] }, probe: 'up' })).toEqual([]);
		expect(await history.audit({ claims: ['a.net'], probe: 'down' })).toEqual([
			{ added: [], removed: [], modified: ['a.net:indeterminate'] },
		]);
	});

	it('sends the right alerts in every history of four runs', async () => {
		// One run: is the brand's other evidence there, where do the nameservers point, does the probe answer.
		const inputs = [true, false].flatMap((evidence) =>
			(['up', 'moved', 'gone'] as const).flatMap((ns) => [true, false].map((probeAnswers) => ({ evidence, ns, probeAnswers }))),
		);
		type Input = (typeof inputs)[number];
		type Stored = { hash: string | null; json: string | null; bucket: string; check: string };

		// A run depends on its input and the stored baseline only, so each such pair runs once, for real.
		const history = watchHistory();
		const seen = new Map<string, { stored: Stored; sent: string }>();
		const run = async (from: Stored, input: Input) => {
			const key = JSON.stringify([from.bucket, from.check, input]);
			const known = seen.get(key);
			if (known) return known;
			history.watch.last_classification_hash = from.hash;
			history.watch.last_classification_result_json = from.json;
			history.watch.pending_webhook_json = null;
			const alerts = await history.audit({
				claims: input.evidence ? [] : ['a.net'],
				both: input.evidence ? { 'a.net': ['app_links'] } : {},
				probe: input.probeAnswers ? input.ns : 'down',
			});
			const { last_classification_hash: hash, last_classification_result_json: json } = history.watch;
			const { metadata } = (JSON.parse(json!) as CheckResult).findings.find((f) => f.metadata?.candidate === 'a.net')!;
			const stored = { hash, json, bucket: String(metadata!.bucket), check: String(metadata!.nameserverCheck) };
			const next = { stored, sent: alerts.flatMap(({ added, removed, modified }) => [...added, ...removed, ...modified]).join() };
			seen.set(key, next);
			return next;
		};

		/** What the watch may rely on, worked out from the inputs alone. */
		type Known = { owned: boolean; by: 'evidence' | 'check' | 'nothing' };
		const expected = (before: Known | null, { evidence, ns, probeAnswers }: Input): { known: Known; sent: boolean } => {
			if (evidence) return { known: { owned: true, by: 'evidence' }, sent: before?.owned !== true };
			if (probeAnswers) {
				const owned = ns === 'up';
				// A domain that was open because of an outage becomes owned without an alert.
				const silent = before !== null && (before.owned === owned || before.by === 'nothing');
				return { known: { owned, by: 'check' }, sent: !silent };
			}
			// No answer: the last answer of the check stands. Without one, the domain is open.
			if (before && before.by !== 'evidence') return { known: before, sent: false };
			return { known: { owned: false, by: 'nothing' }, sent: true };
		};

		let histories = 0;
		const wrong: string[] = [];
		const walk = async (stored: Stored, known: Known | null, path: Input[]): Promise<void> => {
			if (path.length === 4) {
				histories++;
				return;
			}
			for (const input of inputs) {
				const actual = await run(stored, input);
				const want = expected(known, input);
				const sent = want.sent ? `a.net:${want.known.owned ? 'consolidated' : 'indeterminate'}` : '';
				if (actual.sent !== sent) wrong.push(`${JSON.stringify([...path, input])}: sent "${actual.sent}", expected "${sent}"`);
				await walk(actual.stored, want.known, [...path, input]);
			}
		};
		await walk({ hash: null, json: null, bucket: '', check: '' }, null, []);

		expect(histories).toBe(12 ** 4);
		expect(wrong.slice(0, 5)).toEqual([]);
	});

	it('sends only the unrelated change of an outage run, and keeps the owned baseline', async () => {
		const history = watchHistory();
		await history.audit({ claims: ['a.net', 'b.net'], probe: 'up' });
		// `b.net` is gone and `new.net` is declared by the brand while the probe is down.
		expect(await history.audit({ claims: ['a.net'], others: { 'new.net': ['app_links'] }, probe: 'down' })).toEqual([
			{ added: ['new.net:consolidated'], removed: ['b.net:consolidated'], modified: [] },
		]);
		expect(await history.audit({ claims: ['a.net'], others: { 'new.net': ['app_links'] }, probe: 'up' })).toEqual([]);
		expect(await history.audit({ claims: ['a.net'], others: { 'new.net': ['app_links'] }, probe: 'moved' })).toEqual([
			{ added: [], removed: [], modified: ['a.net:indeterminate'] },
		]);
	});

	describe('on the run that sets the baseline', () => {
		/** A watch from before results carried a rule version: the next result becomes its baseline silently. */
		async function olderWatch() {
			const history = watchHistory();
			const old = result([
				{ category: 'brand_discovery', title: '', severity: 'info', detail: '', metadata: { candidate: 'a.net', bucket: 'consolidated' } },
			]);
			history.watch.last_classification_hash = await computeClassificationHash(old);
			history.watch.last_classification_result_json = JSON.stringify(old);
			expect(await history.audit({ claims: ['a.net'], probe: 'down' })).toEqual([]);
			return history;
		}

		it('takes the verified bucket silently, then alerts on a change', async () => {
			const history = await olderWatch();
			expect(await history.audit({ claims: ['a.net'], probe: 'up' })).toEqual([]);
			expect(history.watch.last_classification_result_json).toContain('"bucket":"consolidated"');
			expect(await history.audit({ claims: ['a.net'], probe: 'moved' })).toEqual([
				{ added: [], removed: [], modified: ['a.net:indeterminate'] },
			]);
		});

		it('takes a negative answer silently, then alerts when the brand serves the domain', async () => {
			const history = await olderWatch();
			expect(await history.audit({ claims: ['a.net'], probe: 'moved' })).toEqual([]);
			expect(await history.audit({ claims: ['a.net'], probe: 'up' })).toEqual([
				{ added: [], removed: [], modified: ['a.net:consolidated'] },
			]);
		});

		it('alerts when the bucket moves for a reason other than the check', async () => {
			const history = await olderWatch();
			expect(await history.audit({ claims: [], others: { 'a.net': ['app_links'] }, probe: 'down' })).toEqual([
				{ added: [], removed: [], modified: ['a.net:consolidated'] },
			]);
		});
	});

	it('alerts once for a domain first seen while its check is unavailable', async () => {
		const history = watchHistory();
		await history.audit({ claims: ['a.net'], probe: 'up' });
		expect(await history.audit({ claims: ['a.net', 'b.net'], probe: 'down' })).toEqual([
			{ added: ['b.net:indeterminate'], removed: [], modified: [] },
		]);
		expect(await history.audit({ claims: ['a.net', 'b.net'], probe: 'down' })).toEqual([]);
		expect(await history.audit({ claims: ['a.net', 'b.net'], probe: 'up' })).toEqual([]);
		expect(await history.audit({ claims: ['a.net', 'b.net'], probe: 'moved' })).toEqual([
			{ added: [], removed: [], modified: ['a.net:indeterminate', 'b.net:indeterminate'] },
		]);
	});

	it('does not alert for a domain that another one pushed past the probe limit', async () => {
		const history = watchHistory();
		const claims = Array.from({ length: MAX_NAMESERVER_PROBES }, (_, index) => `d${String(index).padStart(2, '0')}.net`);
		await history.audit({ claims, probe: 'up' });
		expect(await history.audit({ claims: [...claims, 'a.net'], probe: 'up' })).toEqual([
			{ added: ['a.net:consolidated'], removed: [], modified: [] },
		]);
		expect(history.reported(claims.at(-1)!)).toMatchObject({ bucket: 'indeterminate', nameserverCheck: 'unavailable' });
		expect(await history.audit({ claims, probe: 'up' })).toEqual([{ added: [], removed: ['a.net:consolidated'], modified: [] }]);
	});
});
