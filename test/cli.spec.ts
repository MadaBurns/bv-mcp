// SPDX-License-Identifier: BUSL-1.1

import { describe, expect, it } from 'vitest';
import { combineBatchExitCodes, runCli, type CliIo } from '../src/cli/command';
import { createEvidenceSnapshot } from '../src/cli/evidence';
import {defaults} from '../src/cli/response-policy';
import { incidentBytes, type Incident } from '../src/cli/incident-format';
import { changeBytes, type Change } from '../src/cli/change-format';
import {operationsBytes,type Operations} from '../src/cli/operations-format';
import { controlReadiness, correctiveActions, type VaultRecord, hashBytes, manifestDigest, signingBytes, type EvidencePack } from '../src/cli/vault-format';

const timestamp = '2026-09-05T00:00:00.000Z';

function scan(domain: string, overrides: Record<string, unknown> = {}): Record<string, unknown> {
	return {
		domain,
		score: 92,
		grade: 'A',
		passed: true,
		measured: true,
		categoryScores: { dnssec: 100 },
		findings: [],
		checkStatuses: { dnssec: 'completed' },
		notApplicableCategories: [],
		inconclusiveCategories: [],
		evidence: { attempted: 1, completed: 1, ratio: 1 },
		evidenceInsufficient: false,
		timestamp,
		scoringModelVersion: '1',
		dnsChecksPackageVersion: '1',
		scoringConfigHash: 'abc',
		...overrides,
	};
}

function rpc(result: unknown, headers: HeadersInit = {}, id = 1): Response {
	return new Response(JSON.stringify({ jsonrpc: '2.0', id, result }), { status: 200, headers });
}

const initialized = { protocolVersion: '2025-06-18', serverInfo: { name: 'blackveil-dns-mcp', version: '1.2.3' } };

function harness(files: Record<string, string> = {}, toolResults: unknown[] = []) {
	const stdout: string[] = [];
	const stderr: string[] = [];
	const writes = new Map<string, string>();
	const calls: Array<Record<string, unknown>> = [];
	const responses = [
		rpc(initialized, { 'mcp-session-id': 'session-1' }),
		new Response('', { status: 202 }),
		...toolResults.map((result, index) => rpc(result, {}, index + 2)),
	];
	const io: CliIo = {
		readTextFile: async (path) => {
			if (!(path in files)) throw new Error('ENOENT');
			return files[path]!;
		},
		writeTextFile: async (path, content, overwrite) => {
			if (!overwrite && writes.has(path)) throw new Error('EEXIST');
			writes.set(path, content);
		},
		stdout: (text) => stdout.push(text),
		stderr: (text) => stderr.push(text),
	};
	const fetchFn = (async (_url, init) => {
		if (init?.body) calls.push(JSON.parse(String(init.body)) as Record<string, unknown>);
		const response = responses.shift();
		if (!response) throw new Error('Unexpected request');
		return response;
	}) as typeof fetch;
	return { io, stdout, stderr, writes, calls, fetchFn };
}

function toolResult(structuredContent: Record<string, unknown>, text = 'ok') {
	return { content: [{ type: 'text', text }], structuredContent };
}

async function baselineEvidence(overrides: Record<string, unknown> = {}): Promise<string> {
	return JSON.stringify(
		await createEvidenceSnapshot({
			capturedAt: timestamp,
			serverName: 'synthetic-server',
			serverVersion: '1',
			endpointOrigin: 'https://example.test',
			tool: 'scan_domain',
			result: scan('example.com', overrides),
		}),
	);
}

it('creates portable response policies and simulates customised routing without live sends', async () => {
	const h = harness();
	expect(await runCli(['response-policy', 'init', '--out', 'policy.json'], h)).toBe(0);
	expect(JSON.parse(h.writes.get('policy.json')!)).toEqual(defaults());
	const p = defaults();
	p.team = ['first', 'backup'];
	p.slack = p.sms = p.teams = true;
	p.rotation = 'weekly';
	p.critical.acknowledge = 7;
	p.guides.identity.contain = 'Contact the duty lead';
	const deps = harness({ good: JSON.stringify(p), bad: JSON.stringify({ ...p, required: 2, approvers: ['one'] }) });
	expect(await runCli(['response-policy', 'check', 'bad'], deps)).toBe(2);
	expect(
		await runCli(['response-policy', 'simulate', 'good', 'credential_breach'], { ...deps, now: () => new Date('2027-01-04T00:00:00Z') }),
	).toBe(0);
	expect(JSON.parse(deps.stdout.at(-1)!)).toMatchObject({
		critical: { ackBy: '2027-01-04T00:07:00.000Z', channels: ['in-app','email','slack','teams','sms'],unanswered:[{afterMinutes:5}] },
		high: { admitted: false },
		playbook: { contain: 'Contact the duty lead' },
	});
	expect(deps.calls).toHaveLength(0);
});

it('verifies private handoffs, computes overdue stages and rejects edited timelines', async () => {
	const at = Date.UTC(2027, 0, 1);
	const pair = (await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify'])) as CryptoKeyPair;
	const pub = new Uint8Array((await crypto.subtle.exportKey('spki', pair.publicKey)) as ArrayBuffer);
	const env = { BLACKVEIL_VAULT_PUBLIC_KEY: btoa(String.fromCharCode(...pub)) };
	const incident: Incident = {
		id: 'alert',
		eventType: 'credential_breach',
		workspace: 'example.test',
		responder: 'lead',
		opened: at - 1200000,
		due: at - 300000,
		history: [],
		escalated: null,
		stage: 'acknowledge',
		revision: 0,
	};
	async function sign(value: Incident) {
		const snapshot = { version: 1 as const, at, incident: value };
		return {
			snapshot,
			keyId: await hashBytes(pub),
			signature: btoa(
				String.fromCharCode(...new Uint8Array(await crypto.subtle.sign('Ed25519', pair.privateKey, incidentBytes(snapshot)))),
			),
		};
	}
	const signed = await sign(incident);
	const closed = await sign({
		...incident,
		stage: 'closed',
		due: null,
		history: [
			{
				action: 'review',
				by: 'lead',
				at,
				note: 'Cause agreed',
				impact: 'Service unavailable',
				followUp: 'Test recovery',
				owner: 'staff',
				due: '2027-01-08',
			},
		],
	});
	const h = harness({
		valid: JSON.stringify(signed),
		closed: JSON.stringify(closed),
		bad: JSON.stringify({ ...signed, snapshot: closed.snapshot }),
	});
	const deps = { ...h, env, now: () => new Date(at) };
	expect(await runCli(['incidents', 'valid', '--out', 'response.txt'], deps)).toBe(4);
	expect(h.writes.get('response.txt')).toContain('OVERDUE');
	expect(h.writes.get('response.txt')).toContain('Identity compromise');
	expect(await runCli(['incidents', 'bad'], deps)).toBe(1);
	expect(await runCli(['incidents', 'closed', '--out', 'review.txt'], deps)).toBe(0);
	expect(h.writes.get('review.txt')).toContain('Test recovery');
});

it('verifies signed operations snapshots, escapes workspace names and flags stale reports', async () => {
	const at = Date.UTC(2026, 11, 26);
	const snapshot: Operations = {
		version: 1,
		workspace: '<script>',
		at,
		controls: [
			{ source: 'm365', checked: 48, failed: 3, unknown: 0, observed: at - 900000, current: true, proof: true, unresolved: 2 },
			{ source: 'psa', checked: 16, failed: 0, unknown: 0, observed: at - 1200000, current: true, proof: true, unresolved: 0 },
			{ source: 'remediation', checked: 22, failed: 2, unknown: 0, observed: at - 3600000, current: true, proof: true, unresolved: 2 },
		],
		changes: { requests: 2, rollbacks: 1, exceptions: 0, tickets: 1, expired: 0 },
		calendar: { overdue: 0, unassigned: 0, suppliers: 4, insurance: 2, covered: 1, next: '2027-01-18', signoffs: 1 },
		work: { open: 22, overdue: 2 },
		vendors: { total: 36, elevated: 3, watch: 8 },
		drafts: [{ name: 'AIG', answered: 8, total: 12, at }],
		scenario: { currency: 'NZD', hourly: 4500, hours: 8, recovery: 12000, updated: at },
		review: { month: '2026-11', recorded: 30, days: 30, score: 87, scoreChange: 4, open: 18, fixes: 13, status: 'Awaiting sign-off' },
	};
	const pair = (await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify'])) as CryptoKeyPair;
	const pub = new Uint8Array((await crypto.subtle.exportKey('spki', pair.publicKey)) as ArrayBuffer);
	const env = { BLACKVEIL_VAULT_PUBLIC_KEY: btoa(String.fromCharCode(...pub)) };
	const receipt = {
		snapshot,
		keyId: await hashBytes(pub),
		signature: btoa(
			String.fromCharCode(...new Uint8Array(await crypto.subtle.sign('Ed25519', pair.privateKey, operationsBytes(snapshot)))),
		),
	};
	const h = harness({ good: JSON.stringify(receipt), bad: JSON.stringify({ ...receipt, snapshot: { ...snapshot, scenario: null } }) });
	const deps = { ...h, env, now: () => new Date(at) };
	expect(await runCli(['operations', 'good', '--out', 'brief.html'], deps)).toBe(0);
	expect(h.writes.get('brief.html')).toContain('NZD 48,000');
	expect(h.writes.get('brief.html')).not.toContain('<script>');
	expect(await runCli(['operations', 'bad'], deps)).toBe(1);
	expect(await runCli(['operations', 'good'], { ...deps, now: () => new Date(at + 86400001) })).toBe(4);
});
describe('monthly business security review', () => {
	const args = ['evidence', 'review', '2026-09', '--out', 'review.html'];
	const now = () => new Date('2026-10-01T00:00:00Z');
	it('uses observation time and breaks exact ties conservatively in either input order', () => {
		for (const delta of [-1, 0, 1]) {
			const clear = capture(-2, 'clear');
			const failed = capture(delta - 2, 'failed');
			// The failure was uploaded first, even when observed last.
			failed.submittedAt -= 1;
			for (const records of [[clear, failed], [failed, clear]]) {
				const ids = new Set(records.map((r) => r.id));
				const at = now().getTime();
				expect(controlReadiness(records, at)[0]?.ready).toBe(delta < 0);
				expect(correctiveActions(records, ids, at, '2026-10-01')[0]?.verified).toBe(delta < 0);
			}
		}
	});

	it('keeps supplier and insurance observations separate when their IDs coincide', () => {
		const supplier = capture(-3, 'failed');
		const insurance = capture(-1, 'clear');
		const older = capture(-4, 'clear');
		supplier.subject = older.subject = { kind: 'supplier', id: 'shared', title: 'Supplier', assignedTo: null };
		insurance.subject = { ...supplier.subject, kind: 'insurance' };
		const controls = controlReadiness([older, insurance, supplier], now().getTime());
		expect(controls.map((c) => [c.subjectKind, c.ready])).toEqual([['supplier', false], ['insurance', true]]);
	});

	it('requires embedded corrections to remain current through the review date', () => {
		for (const days of [30, 42]) {
			const record = capture(-days * 86400000, 'clear');
			const at = now().getTime();
			record.control!.observedAt = at;
			for (const through of ['2026-10-01', '2026-10-02']) {
				const current = days === 30 && through === '2026-10-01';
				expect(controlReadiness([record], at, through)[0]?.ready).toBe(current);
				expect(correctiveActions([record], new Set([record.id]), at, through)[0]?.verified).toBe(current);
			}
		}
	});

	it('keeps monthly reviews incomplete until a later observation resolves the overdue action', async () => {
		const { renderMonthlyReview } = await import('../src/cli/monthly-review');
		const at = now().getTime();
		for (const resolved of [true, false]) {
			const failed = capture(-2, 'failed');
			const latest = capture(-1, 'clear');
			if (!resolved) delete latest.control!.actions;
			const records = [failed, latest];
			const pack: EvidencePack = {
				manifest: {
					version: 'blackveil-vault/v2', tenantId: 'demo', month: '2026-09', subjectId: null, generatedAt: at,
					generatedBy: 'manager', volume: 1, volumes: 1, review: null, records,
				},
				digest: '0'.repeat(64),
				files: records.map(({ id }) => ({ id, base64: 'YQ==' })),
			};
			const review = await renderMonthlyReview('2026-09', [], [], undefined, undefined, pack, at);
			expect(review.html).toContain(resolved ? 'Proof verified' : 'Correct the source record');
			expect(review.incomplete).toBe(!resolved);
		}
	});

	it.each(['scan', 'decision'] as const)('waits for the %s timestamp before accepting proof', (field) => {
		const at = now().getTime();
		const record = capture(0, 'clear');
		record[field]!.at = at + 3600000;
		for (const time of [at, at + 3600000]) {
			expect(controlReadiness([record], time)[0]?.ready).toBe(time > at);
			expect(correctiveActions([record], new Set([record.id]), time, '2026-10-01')[0]?.verified).toBe(time > at);
		}
	});

	function capture(delta: number, result: 'clear' | 'failed'): VaultRecord {
		const submittedAt = now().getTime();
		const observedAt = submittedAt + delta;
		const failed = Number(result === 'failed');
		return {
			id: 'EV-12345678-0000-4444-8000-00000000000' + failed,
			label: 'Proof', month: '2026-09', subject: null, format: 'txt', size: 1, sha256: '0'.repeat(64),
			submittedBy: 'owner', submittedAt, expires: '2026-11-01',
			scan: { result: 'clean', at: submittedAt, engine: 'test' },
			decision: { by: 'reviewer', at: submittedAt, note: 'checked', result: 'verified' },
			control: {
				source: 'm365', observedAt, checked: 1, failed, unknown: 0, issues: [],
				actions: [{
					id: '12345678-0000-4444-8000-000000000002', owner: 'owner', code: 'test', due: '2026-10-01',
					failedAt: observedAt - 1, observedAt, result,
				}],
			},
		};
	}

	it('checks private evidence volumes before extracting or rendering records', async () => {
		const id = 'EV-12345678-0000-4444-8000-000000000001';
		const bytes = new TextEncoder().encode('proof');
		const at = Date.UTC(2026, 8, 30);
		const manifest: EvidencePack['manifest'] = {
			version: 'blackveil-vault/v2', tenantId: 'demo', month: '2026-09', subjectId: null, generatedAt: at,
			generatedBy: 'manager', volume: 1, volumes: 1, review: null,
			records: [{ id, label: '<Private>', month: '2026-09', subject: null, format: 'txt', size: bytes.length,
				sha256: await hashBytes(bytes), submittedAt: at, submittedBy: 'owner', expires: '2026-10-01',
				scan: { engine: 'ClamAV', result: 'clean', at }, decision: { by: 'manager', at, result: 'verified', note: 'Inspected' } }],
		};
		const digest = await manifestDigest(manifest);
		const pair = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']) as CryptoKeyPair;
		const publicKey = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey) as ArrayBuffer);
		const env = { BLACKVEIL_VAULT_PUBLIC_KEY: btoa(String.fromCharCode(...publicKey)) };
		const change: Change = {
			version: 'blackveil-change/v1',
			id: crypto.randomUUID(),
			workspace: 'demo',
			task: 'fix/' + id.slice(3),
			org: crypto.randomUUID(),
			client: crypto.randomUUID(),
			policy: 'tenant-create-allowed',
			field: 'defaultUserRolePermissions.allowedToCreateTenants',
			before: 'true',
			after: 'false',
			requested: { by: 'owner', at: at - 100 },
			approved: { by: 'manager', at: at - 50 },
			declined: null,
			restoreRequested: null,
			restoreApproved: null,
			state: 'verified',
			checkedAt: at,
			verifiedAt: at,
			ticket: 'none',
			ticketId: null,
			provider: null,
			destination: null,
		};
		const receipt = async (c: Change) => ({
			change: c,
			keyId: await hashBytes(publicKey),
			signature: btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.sign('Ed25519', pair.privateKey, changeBytes(c))))),
		});
		const good = await receipt(change);
		const results = harness({
			valid: JSON.stringify(good),
			tampered: JSON.stringify({ ...good, change: { ...change, workspace: 'other' } }),
			uncertain: JSON.stringify(await receipt({ ...change, state: 'uncertain' })),
		});
		for (const [name, code] of [
			['valid', 0],
			['tampered', 1],
			['uncertain', 4],
		] as const)
			expect(await runCli(['vault', 'change', name], { ...results, env, now })).toBe(code);
		const sign = async (value: string) => ({
			algorithm: 'Ed25519',
			keyId: await hashBytes(publicKey),
			value: btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.sign('Ed25519', pair.privateKey, signingBytes(value))))),
		});
		const pack = { manifest, digest, signature: await sign(digest), files: [{ id, base64: btoa('proof') }] };
		const changeProof = async (owner: string, failedAt = at - 120, observedAt = at) => {
			const m: EvidencePack['manifest'] = {
				...manifest,
				records: [
					{
						...manifest.records[0]!,
						control: {
							source: 'm365',
							checked: 1,
							failed: 0,
							unknown: 0,
							issues: [],
							observedAt: at,
							actions: [
								{ id: id.slice(3), owner, code: change.policy, failedAt, observedAt, due: '2026-10-01', result: 'clear' },
							],
						},
					},
				],
			};
			const hash = await manifestDigest(m);
			return JSON.stringify({ ...pack, manifest: m, digest: hash, signature: await sign(hash) });
		};
		const linked = harness({ receipt: JSON.stringify(good), match: await changeProof('owner'), other: await changeProof('different'),
			early: await changeProof('owner', at - 120, at - 10),
			lateFailure: await changeProof('owner', at - 40),
			bothAfterApproval: await changeProof('owner', at - 40, at - 10),
		});
		for (const [name, code] of [
			['match', 0],
			['other', 4],
			['early', 4],
			['lateFailure', 4],
			['bothAfterApproval', 4],
		] as const)
			expect(await runCli(['vault', 'change', 'receipt', '--pack', name], { ...linked, now, env })).toBe(code);
		const h = harness({ pack: JSON.stringify(pack), bad: JSON.stringify({ ...pack, files: [{ id, base64: btoa('other') }] }),
			current: await baselineEvidence() });
		const deps = { ...h, now, env };
		expect(await runCli(['vault','controls','pack'],deps)).toBe(4);
		const collected = async (failed: number,unknown=0,result?:'failed'|'clear'|'unknown',owner='<operator>') => {
			const m: EvidencePack['manifest'] = {...manifest,records:[{...manifest.records[0]!,expires:'2026-10-30',
				control:{source:'m365',observedAt:at,failed,unknown,checked:2,issues:failed?['failed:test']:[],
					actions:result?[{id:id.slice(3),code:'test',due:'2026-09-29',owner,failedAt:at-86400000,observedAt:at,result}]:undefined}}]};
			const sum=await manifestDigest(m);
			return {...harness({current:await baselineEvidence(),observed:JSON.stringify({...pack,manifest:m,digest:sum,signature:await sign(sum)})}),now,env};
		};
		const clean=await collected(0);
		const remediation=['vault','remediation','observed'];
		expect(await runCli(remediation,clean)).toBe(4);
		expect(await runCli(remediation,await collected(1,0,'failed'))).toBe(4);
		expect(await runCli(remediation,await collected(0,0,'unknown'))).toBe(4);
		expect(await runCli(remediation,await collected(0,0,'clear','manager'))).toBe(4);
		const proof=await collected(0,0,'clear');
		const shared = JSON.parse(await proof.io.readTextFile('observed'));
		shared.manifest.disclosure = { audience: 'auditor', expiresAt: Date.UTC(2026, 9, 11), shareId: crypto.randomUUID() };
		shared.digest = await manifestDigest(shared.manifest);
		shared.signature = await sign(shared.digest);
		const external = { ...harness({ observed: JSON.stringify(shared) }), now, env };
		for (const mode of ['controls', 'remediation']) {
			const command = ['vault', mode, 'observed', '--through'];
			expect(await runCli([...command, '2026-10-10'], external)).toBe(0);
			expect(await runCli([...command, '2026-10-11'], external)).toBe(4);
			expect(await runCli([...command, '2026-10-22'], external)).toBe(4);
		}
		expect(await runCli(remediation,proof)).toBe(0);
		expect(await runCli([...remediation,'--through','2026-11-01'],proof)).toBe(4);
		expect(await runCli([...args,'current','--pack','observed'],proof)).toBe(0);
		expect(proof.writes.get('review.html')).toContain('&lt;operator&gt;');
		expect(proof.writes.get('review.html')).toContain('Proof verified');
		for (const [evidence, state, subject, matched] of [
			[id, 'clear', '', true],
			['EV-incorrect', 'clear', '', false],
			[id, 'failed', '', false],
			[id, 'unknown', '', false],
			[id, 'clear', 'different', false],
		] as const) {
			const calendar=JSON.stringify({version:'blackveil-renewals/v1',events:[],accountability:{
				policy:{leadDays:7,overdueDays:1,ackDays:1},tasks:[{id:'fix/'+id.slice(3),kind:'remediation',title:'Resolve check',due:'2026-09-29',
					assignee:'<operator>',assignedBy:'owner',assignedAt:at-100,ackAt:at,completedAt:at+100,endedAt:at+100,evidence,
					corrective:{source:'m365',subject,key:'0'.repeat(64),code:'test',failedAt:at-86400000,state}}]}});
			const report=harness({calendar,current:await baselineEvidence(),observed:await proof.io.readTextFile('observed')});
			expect(await runCli([...args,'current','--pack','observed','--calendar','calendar'],{...report,now,env})).toBe(matched ? 0:4);
			expect(report.writes.get('review.html')).toContain(matched ? 'Signed proof matched':'Proof missing or inconsistent');
		}
		const controls=['vault','controls','observed','--require','m365'];
		expect(await runCli([...controls,'--through','2026-10-30'],clean)).toBe(0);
		expect(await runCli([...controls,'--through','2026-10-31'],clean)).toBe(4);
		expect(await runCli([...controls,'--through','2026-02-30'],clean)).toBe(2);
		expect(await runCli(['vault','controls','observed','--require','m365,psa'],clean)).toBe(4);
		expect(await runCli(controls,await collected(0,1))).toBe(4);
		const failed=await collected(1);
		expect(await runCli(controls,failed)).toBe(4);
		expect(await runCli([...args,'current','--pack','observed'],failed)).toBe(4);
		expect(failed.writes.get('review.html')).toContain('1 failed');
		expect(await runCli(['vault', 'verify', 'pack'], { ...deps, env: {} })).toBe(2);
		expect(await runCli(['vault', 'scan', 'pack'], { ...deps, scanFile: async () => false })).toBe(1);
		expect(await runCli(['vault', 'scan', 'pack'], { ...deps, scanFile: async () => true })).toBe(0);
		expect(await runCli(['vault', 'verify', 'pack', '--sha256', digest], deps)).toBe(0);
		expect(await runCli(['vault', 'verify', 'pack', 'pack'], deps)).toBe(1);
		const multiple = { ...manifest, volumes: 2, records: Array.from({ length: 5 }, (_, i) => ({
			...manifest.records[0]!, id: id.slice(0, -1) + i,
		})) };
		const part = async (volume: number) => {
			const m = { ...multiple, volume };
			return JSON.stringify({ manifest: m, digest: await manifestDigest(m), signature: await sign(await manifestDigest(m)),
				files: m.records.slice((volume - 1) * 4, volume * 4).map((r) => ({ id: r.id, base64: btoa('proof') })) });
		};
		const volumes = harness({ a: await part(1), b: await part(2) });
		expect(await runCli(['vault', 'verify', 'a'], { ...volumes, now, env })).toBe(4);
		expect(await runCli(['vault', 'verify', 'b', 'a'], { ...volumes, now, env })).toBe(0);
		expect(await runCli(['vault', 'verify', 'pack', '--sha256', '0'.repeat(64)], deps)).toBe(1);
		expect(await runCli(['vault', 'verify', 'bad'], deps)).toBe(1);
		const later = { ...deps, now: () => new Date('2026-10-02T00:00:00Z') };
		expect(await runCli(['vault', 'verify', 'pack'], later)).toBe(4);
		let extracted = '';
		h.io.writePrivateFile = async (_path, content) => { extracted = new TextDecoder().decode(content); };
		const extract = ['vault', 'extract', 'pack', id, '--out', 'evidence.bin'];
		expect(await runCli(extract, later)).toBe(1);
		expect(extracted).toBe('');
		expect(await runCli(extract, deps)).toBe(0);
		expect(extracted).toBe('proof');
		expect(await runCli([...args, 'current', '--pack', 'pack'], deps)).toBe(0);
		expect(h.writes.get('review.html')).toContain('&lt;Private&gt;');
		expect(h.writes.get('review.html')).not.toContain(btoa('proof'));
		expect(h.calls).toHaveLength(0);
	});
	it('applies acknowledgement deadlines and renders only the requested month of evidence', async () => {
		const event = { id: 'item', title: '<Renewal>', kind: 'insurance', due: '2026-11-10', owner: 'Finance' };
		const task = { ...event, assignee: 'member', assignedBy: 'admin', assignedAt: Date.UTC(2026, 7, 1),
			ackAt: null, completedAt: null, endedAt: null, evidence: null };
		const receipt = (month: number) => ({ ...task, id: 'past-' + month, ackAt: task.assignedAt,
			completedAt: Date.UTC(2026, month, 3), endedAt: Date.UTC(2026, month, 3), evidence: 'DOC-' + month });
		const source = { version: 'blackveil-renewals/v1', events: [event], accountability: {
			policy: { leadDays: 5, ackDays: 2, overdueDays: 4 }, tasks: [task, receipt(8), receipt(7)] } };
		const h = harness({ file: JSON.stringify(source), current: await baselineEvidence() });
		expect(await runCli(['renewals', 'reminders', '--file', 'file'], { ...h, now })).toBe(0);
		expect(JSON.parse(h.stdout.join(''))).toMatchObject({ managementEscalations: ['item'],
			reminders: [{ assignee: 'member', acknowledgementOverdue: true }] });
		expect(await runCli([...args, 'current', '--calendar', 'file'], { ...h, now })).toBe(0);
		const html = h.writes.get('review.html')!;
		expect(html).toContain('DOC-8');
		expect(html).not.toContain('DOC-7');
		expect(html).toContain('&lt;Renewal&gt;');
	});
	it('reads the private feed only on request, escalates yesterday and never prints its secret', async () => {
		const url = 'https://www.blackveilsecurity.com/renewals/demo/' + 'a'.repeat(48) + '/calendar.ics';
		const h = harness({ current: await baselineEvidence() });
		const events = ['2026-09-30', '2026-10-01', null].map((due, i) => ({
			id: String(i), kind: 'remediation', due, owner: '', title: 'Item ' + i,
		}));
		let calls = 0;
		const fetchFn = (async (_url, init) => {
			calls++;
			expect(init?.redirect).toBe('error');
			expect(init?.headers).toEqual({ Accept: 'application/vnd.blackveil.renewals+json' });
			return Response.json({ version: 'blackveil-renewals/v1', events });
		}) as typeof fetch;
		const deps = { ...h, now, env: { BLACKVEIL_RENEWALS_URL: url }, fetchFn };
		const command = ['renewals', 'reminders', '--live'];
		expect(await runCli([...command, '--file', 'current'], deps)).toBe(2);
		expect(await runCli(command, { ...deps, env: { BLACKVEIL_RENEWALS_URL: url + '?redirect=1' } })).toBe(2);
		expect(calls).toBe(0);
		expect(await runCli(command, deps)).toBe(0);
		expect(JSON.parse(h.stdout.join('')).managementEscalations).toEqual(['0']);
		expect(await runCli([...args, 'current', '--live'], deps)).toBe(0);
		expect(h.writes.get('review.html')).toContain('management review · 1');
		for (const [type, expected] of [
			['application/vnd.blackveil.renewals+json', 0],
			['Application/Vnd.Blackveil.Renewals+Json; charset=UTF-8', 0],
			['application/json; charset=utf-8', 0],
			['application/jsonx', 3],
			['text/calendar', 3],
		] as const) {
			const reply = () => Response.json({ version: 'blackveil-renewals/v1', events }, { headers: { 'content-type': type } });
			expect(await runCli(command, { ...deps, fetchFn: async () => reply() }), type).toBe(expected);
		}
		expect(await runCli(command, { ...deps, fetchFn: async () => { throw new Error(url); } })).toBe(3);
		expect([...h.stdout, ...h.stderr, ...h.writes.values()].join('')).not.toContain(url);
	});
	it('exports folded alarms and renders current deadlines privately without fetching', async () => {
		const title = '<Policy>,NZ\r\nBEGIN:VEVENT' + 'ā'.repeat(65);
		const item = { id: 'p', title, owner: 'Finance', kind: 'insurance', due: '2026-10-31' };
		const events = [item, { ...item, id: 's', due: '2026-11-01' }, { ...item, id: 'w', due: null }];
		const file = (rows: unknown[]) => JSON.stringify({ version: 'blackveil-renewals/v1', events: rows });
		const h = harness({ calendar: file(events), bad: file([item, item]), current: await baselineEvidence() });
		const deps = { ...h, now };
		expect(await runCli(['renewals', 'reminders', '--file', 'bad'], deps)).toBe(2);
		expect(await runCli(['renewals', 'reminders', '--file', 'calendar'], deps)).toBe(0);
		expect(JSON.parse(h.stdout.join('')).reminders).toMatchObject([{ id: 'p', days: 30 }, { id: 'w', days: null }]);
		expect(await runCli(['renewals', 'export', '--file', 'calendar', '--out', 'dates.ics'], deps)).toBe(0);
		const lines = h.writes.get('dates.ics')!.split('\r\n');
		expect(lines.filter((line) => line === 'BEGIN:VEVENT')).toHaveLength(2);
		expect(lines.filter((line) => line === 'BEGIN:VALARM')).toHaveLength(6);
		expect(lines.every((line) => new TextEncoder().encode(line).length <= 75)).toBe(true);
		expect(await runCli([...args, 'current', '--calendar', 'calendar'], deps)).toBe(0);
		expect(h.writes.get('review.html')).toContain('&lt;Policy&gt;');
		expect(h.calls).toHaveLength(0);
	});
	const prior = () => baselineEvidence({ timestamp: '2026-08-31T23:59:59Z', score: 80 });

	it('onboards distinct suppliers offline and flags those without evidence', async () => {
		const h = harness({ list: 'SUPPLIER.example.test. | Example & Co | Accounts\nsupplier.example.test | Example & Co | Accounts' });
		expect(await runCli(['suppliers', 'onboard', '--file', 'list', '--out', 'roster.json'], h)).toBe(0);
		const roster = h.writes.get('roster.json')!;
		expect(JSON.parse(roster)).toEqual({
			version: 'blackveil-suppliers/v1',
			suppliers: [{ primaryDomain: 'supplier.example.test', name: 'Example & Co', category: 'Accounts' }],
		});
		const review = harness({ roster, current: await baselineEvidence() });
		expect(await runCli([...args, 'current', '--file', 'roster', '--insurer', 'chubb-nz'], { ...review, now })).toBe(4);
		const html = review.writes.get('review.html')!;
		expect(html).toContain('Missing snapshot');
		expect(html).toContain('Example &amp; Co');
		expect(html).toContain('Chubb NZ Cyber ERM');
		expect(html).toContain('Save private copy');
		expect(html).not.toContain('AIG NZ');
		expect(h.calls.concat(review.calls)).toHaveLength(0);
	});

	it('selects the AIG draft and rejects unknown insurers and conflicting domain owners', async () => {
		const h = harness({ current: await baselineEvidence(), list: 'example.test|First\nexample.test|Second' });
		expect(await runCli(['suppliers', 'onboard', '--file', 'list', '--out', 'roster.json'], h)).toBe(2);
		expect(await runCli([...args, 'current', '--insurer', 'unknown'], { ...h, now })).toBe(2);
		expect(h.writes.size).toBe(0);
		expect(await runCli([...args, 'current', '--insurer', 'aig-nz'], { ...h, now })).toBe(0);
		expect(h.writes.get('review.html')).toContain('AIG NZ CyberEdge');
	});

	it('uses the last scan per month in either order and retains the evidence trail', async () => {
		const old = await prior();
		const h = harness({
			old, current: await baselineEvidence({ categoryScores: { dnssec: 80 } }),
			earlier: await baselineEvidence({ timestamp: '2026-09-01T00:00:00Z', score: 99 }),
		});
		expect(await runCli([...args, 'current', 'earlier', 'old'], { ...h, now })).toBe(0);
		const html = h.writes.get('review.html')!;
		expect(html).toContain('+12 points');
		expect(html).toContain('DNSSEC 100 → 80');
		expect(html).toContain('<label>Owner');
		expect(html).toContain('2 days sampled');
		expect(html).toContain(JSON.parse(old).integrity.digest);
		expect(h.calls).toHaveLength(0);
	});

	it('keeps missing supplier evidence and later incomplete scans visible', async () => {
		const h = harness({
			old: await prior(), current: await baselineEvidence(),
			supplier: await baselineEvidence({ domain: 'supplier.example.test', timestamp: '2026-08-10T00:00:00Z' }),
			last: await baselineEvidence({ timestamp: '2026-09-30T00:00:00Z', checkStatuses: { dnssec: 'timeout' } }),
		});
		expect(await runCli([...args, 'old', 'supplier', 'current', 'last'], { ...h, now })).toBe(4);
		const html = h.writes.get('review.html')!;
		expect(html).toContain('Missing snapshot');
		expect(html).toContain('Incomplete checks');
		expect(html).toContain('supplier.example.test');
		expect(html).not.toContain('+12 points');
	});

	it('does not imply improvement after scoring changes', async () => {
		const h = harness({ old: await prior(), current: await baselineEvidence({ scoringConfigHash: 'changed' }) });
		expect(await runCli([...args, 'old', 'current'], { ...h, now })).toBe(0);
		expect(h.writes.get('review.html')).toContain('Scoring source changed');
		expect(h.writes.get('review.html')).not.toContain('+12 points');
	});

	it('rejects ambiguous input, unverified history and unfinished months without writing', async () => {
		const h = harness({
			old: await prior(), bad: (await prior()).replace('example.com', 'example.test'),
			outside: await baselineEvidence({ timestamp: '2026-07-31T00:00:00Z' }),
		});
		expect(await runCli([...args, 'old', 'old'], { ...h, now })).toBe(2);
		expect(await runCli([...args, 'old', 'bad'], { ...h, now })).toBe(1);
		expect(await runCli([...args, 'outside'], { ...h, now })).toBe(2);
		expect(await runCli([...args, 'old'], { ...h, now: () => new Date(timestamp) })).toBe(2);
		expect(h.writes.size).toBe(0);
	});
});

describe('blackveil CLI', () => {
	it('creates a printable offline brief with bounded, escaped assignments from verified evidence', async () => {
		const findings = ['ssl', 'spf', 'spf', 'dmarc', 'dnssec'].map((category, i) => ({
			category, severity: ['low', 'high', 'critical', 'medium', 'high'][i],
			title: `Item ${i} <script>alert(1)</script>`, detail: 'private detail',
		}));
		const file = await baselineEvidence({
			findings,
			categoryScores: { ssl: 80, spf: 0, dmarc: 60, dnssec: 30 },
			checkStatuses: { ssl: 'completed', spf: 'completed', dmarc: 'completed', dnssec: 'completed' },
			evidence: { attempted: 4, completed: 4, ratio: 1 },
		});
		const h = harness({ 'scan.json': file });
		const args = ['evidence', 'brief', 'scan.json', '--out', 'brief.html'];
		expect(await runCli(args, h)).toBe(0);
		const html = h.writes.get('brief.html')!;
		expect(html.match(/Item \d/g)).toEqual(['Item 2', 'Item 4', 'Item 3']);
		expect(html).toContain('Email administrator');
		expect(html).toContain('&lt;script&gt;');
		expect(html).not.toMatch(/<script>|private detail/);
		expect(html).toContain(JSON.parse(file).integrity.digest);
		expect(await runCli(args, h)).toBe(2);
		expect(h.calls).toHaveLength(0);
	});

	it('keeps incomplete evidence visible without assigning timed-out or inapplicable findings', async () => {
		const file = await baselineEvidence({
			categoryScores: { spf: null, ssl: null },
			checkStatuses: { spf: 'completed', ssl: 'timeout' },
			evidence: { attempted: 2, completed: 1, ratio: 0.5 },
			notApplicableCategories: ['spf'],
			findings: ['spf', 'ssl'].map(category => ({ category, severity: 'critical', title: 'Excluded', detail: '' })),
		});
		const h = harness({ 'scan.json': file });
		expect(await runCli(['evidence', 'brief', 'scan.json', '--out', 'brief.html'], h)).toBe(4);
		const html = h.writes.get('brief.html')!;
		expect(html).toContain('Review pending');
		expect(html).toContain('Pending checks &mdash; ssl');
		expect(html).not.toMatch(/Excluded|Grade A/);
	});

	it('refuses to render tampered evidence', async () => {
		const h = harness({ 'scan.json': (await baselineEvidence()).replace('example.com', 'example.test') });
		expect(await runCli(['evidence', 'brief', 'scan.json', '--out', 'brief.html'], h)).toBe(1);
		expect(h.writes.size).toBe(0);
	});

	it('publishes the documented batch precedence', () => {
		expect(combineBatchExitCodes([0, 1])).toBe(1);
		expect(combineBatchExitCodes([1, 4])).toBe(4);
		expect(combineBatchExitCodes([1, 4, 3])).toBe(3);
		expect(combineBatchExitCodes([2, 0])).toBe(2);
		expect(combineBatchExitCodes([1, 2])).toBe(1);
		expect(combineBatchExitCodes([0, 0])).toBe(0);
		expect(combineBatchExitCodes([])).toBe(0);
	});

	it('rejects command-line credentials before any request', async () => {
		const h = harness();
		expect(await runCli(['scan', 'example.com', '--api-key', 'secret'], h)).toBe(2);
		expect(h.calls).toHaveLength(0);
	});

	it('starts the shared deadline before command input is read', async () => {
		let now = 1_000;
		const h = harness({ domains: 'example.com\n' });
		const originalRead = h.io.readTextFile;
		h.io.readTextFile = async (path) => {
			const value = await originalRead(path);
			now = 46_001;
			return value;
		};
		expect(await runCli(['batch', '--file', 'domains'], { ...h, nowMs: () => now })).toBe(3);
		expect(h.calls).toHaveLength(0);
		expect(h.stderr.join('')).toContain('command deadline exceeded');
	});

	it('returns incomplete for an ungraded scan without treating null as zero', async () => {
		const h = harness({}, [
			toolResult(scan('example.com', { score: null, grade: null, passed: null, measured: false, evidenceInsufficient: true })),
		]);
		expect(await runCli(['scan', 'example.com', '--format', 'json'], h)).toBe(4);
		expect(JSON.parse(h.stdout.join(''))).toMatchObject({ score: null, grade: null });
	});

	it.each([
		{ unreadSpfTargets: ['include.example.com'] },
		{ checkStatuses: { dnssec: 'timeout' }, inconclusiveCategories: [] },
		{ checkStatuses: { dnssec: 'completed' }, inconclusiveCategories: ['dnssec'] },
	])('returns incomplete for non-completed scan evidence', async (overrides) => {
		const h = harness({}, [toolResult(scan('example.com', overrides))]);
		expect(await runCli(['scan', 'example.com'], h)).toBe(4);
	});

	it('still exits 0 for a scan that read everything', async () => {
		for (const overrides of [{}, { unreadSpfTargets: [] }]) {
			expect(await runCli(['scan', 'example.com'], harness({}, [toolResult(scan('example.com', overrides))]))).toBe(0);
		}
	});

	it('returns policy failure only from the remote policy tool', async () => {
		const policy = { domain: 'example.com', passed: false, violations: [{}], inconclusiveRules: [], checkedRules: 1, timestamp };
		const h = harness({}, [toolResult(policy)]);
		expect(await runCli(['policy', 'example.com', '--fail-below', '95', '--format', 'json'], h)).toBe(1);
		expect(h.calls.at(-1)).toMatchObject({ method: 'tools/call', params: { name: 'compare_baseline' } });
	});

	it('uses the paid batch tool without per-domain fallback on denial', async () => {
		const h = harness({ domains: 'one.example\ntwo.example\n' });
		const responses = [
			rpc(initialized, { 'mcp-session-id': 'session-1' }),
			new Response('', { status: 202 }),
			new Response(JSON.stringify({ jsonrpc: '2.0', id: 2, error: { code: -32003, message: 'paid access required' } }), { status: 403 }),
		];
		h.fetchFn = (async (_url, init) => {
			if (init?.body) h.calls.push(JSON.parse(String(init.body)) as Record<string, unknown>);
			return responses.shift()!;
		}) as typeof fetch;
		expect(await runCli(['batch', '--file', 'domains'], h)).toBe(3);
		expect(h.calls.filter((call) => JSON.stringify(call).includes('scan_domain'))).toHaveLength(0);
	});

	it('returns incomplete when a graded batch contains an unread SPF include', async () => {
		const batch = { results: [scan('one.example', { unreadSpfTargets: ['include.example.com'] }), scan('two.example')] };
		const h = harness({ domains: 'one.example\ntwo.example\n' }, [toolResult(batch)]);
		expect(await runCli(['batch', '--file', 'domains'], h)).toBe(4);
	});

	it('returns incomplete ahead of a measured batch policy failure', async () => {
		const batch = { results: [scan('one.example'), scan('two.example', { score: null, grade: null, passed: null, measured: false })] };
		const policy = { domain: 'one.example', passed: false, violations: [{}], inconclusiveRules: [], checkedRules: 1, timestamp };
		const h = harness({ domains: 'one.example\ntwo.example\n' }, [toolResult(batch), toolResult(policy)]);
		expect(await runCli(['batch', '--file', 'domains', '--fail-below', '95'], h)).toBe(4);
	});

	it('allows checks only when the remote tool declares a public read-only result', async () => {
		const tools = { tools: [{ name: 'check_dnssec', outputSchema: { type: 'object' }, annotations: { readOnlyHint: true } }] };
		const result = { category: 'dnssec', passed: true, score: 100, findings: [], checkStatus: 'completed' };
		const h = harness({}, [tools, toolResult(result)]);
		expect(await runCli(['check', 'dnssec', 'example.com'], h)).toBe(0);
	});

	it('sends only the arguments the check declares (check_root_server_set takes no domain)', async () => {
		// Every tool rejects undeclared arguments, so `check root_server_set <domain>` must not forward `domain`.
		const tools = {
			tools: [
				{
					name: 'check_root_server_set',
					inputSchema: { type: 'object', properties: { format: { type: 'string' } }, additionalProperties: false },
					outputSchema: { type: 'object' },
					annotations: { readOnlyHint: true },
				},
			],
		};
		const result = { category: 'root_server_set', passed: true, score: 100, findings: [], checkStatus: 'completed' };
		const h = harness({}, [tools, toolResult(result)]);
		expect(await runCli(['check', 'root_server_set', 'example.com', '--force-refresh'], h)).toBe(0);
		const call = h.calls.find((c) => c.method === 'tools/call') as { params: { arguments: Record<string, unknown> } };
		expect(call.params.arguments).toEqual({ format: 'full' });
	});

	it('returns incomplete for a non-completed check even when partial is absent', async () => {
		const tools = { tools: [{ name: 'check_dnssec', outputSchema: { type: 'object' }, annotations: { readOnlyHint: true } }] };
		const result = { category: 'dnssec', passed: false, score: 0, findings: [], checkStatus: 'error' };
		const h = harness({}, [tools, toolResult(result)]);
		expect(await runCli(['check', 'dnssec', 'example.com'], h)).toBe(4);
	});

	it('sanitizes and emits every remote tool error diagnostic', async () => {
		const h = harness({}, [{ content: [{ type: 'text', text: '\u001b[31mdenied\r\nretry\u0000' }], isError: true }]);
		expect(await runCli(['scan', 'example.com'], h)).toBe(3);
		expect(h.stderr.join('')).toBe('scan_domain: denied\nretry\n');
		expect(h.stdout).toHaveLength(0);
	});

	it.each([
		{ checkStatuses: { dnssec: 'timeout' }, categoryScores: { dnssec: null } },
		{ checkStatuses: { dnssec: 'error' }, categoryScores: { dnssec: null } },
		{ inconclusiveCategories: ['dnssec'] },
		{ unreadSpfTargets: ['b.example'] },
		{ evidenceInsufficient: true },
		{ measured: false },
		{ error: 'batch_budget_exceeded' },
		{ score: null, grade: null, passed: null, measured: false },
	])('rejects an incomplete drift baseline before contacting the server: %j', async (overrides) => {
		const drift = { domain: 'example.com', classification: 'stable', scoreDelta: 0, gradeChange: { from: 'A', to: 'A' }, timestamp };
		const h = harness({ baseline: await baselineEvidence(overrides) }, [toolResult(drift)]);
		expect(await runCli(['drift', 'compare', 'example.com', '--baseline', 'baseline'], h)).toBe(4);
		expect(h.calls).toHaveLength(0);
		expect(h.stdout).toHaveLength(0);
		expect(h.stderr.join('')).toContain('Drift baseline contains incomplete scan evidence');
	});

	it.each([
		{ score: 92, grade: 'A', passed: true },
		{ score: 30, grade: 'F', passed: false },
	])('compares a complete baseline even when its security verdict fails: %j', async (overrides) => {
		const drift = {
			domain: 'example.com',
			classification: 'stable',
			scoreDelta: 0,
			gradeChange: { from: overrides.grade, to: overrides.grade },
			timestamp,
		};
		const h = harness({ baseline: await baselineEvidence(overrides) }, [toolResult(drift)]);
		expect(await runCli(['drift', 'compare', 'example.com', '--baseline', 'baseline', '--format', 'json'], h)).toBe(0);
		expect(h.calls.at(-1)).toMatchObject({
			method: 'tools/call',
			params: {
				name: 'analyze_drift',
				arguments: {
					domain: 'example.com',
					// The scan's timestamp is carried so the report can state the baseline's age.
					baseline: JSON.stringify({
						overall: overrides.score,
						grade: overrides.grade,
						categoryScores: { dnssec: 100 },
						findings: [],
						timestamp,
					}),
				},
			},
		});
		expect(JSON.parse(h.stdout.join(''))).toMatchObject(drift);
	});

	it.each([
		['regressing', undefined, 0],
		['regressing', [], 0],
		['inconclusive', undefined, 4],
		['regressing', ['b.example'], 4],
		['mixed', ['b.example'], 4],
		['improving', ['b.example'], 4],
	])('drift compare that is %s with %j unread exits %i and still prints the report', async (classification, unreadSpfTargets, exit) => {
		const drift = {
			domain: 'example.com',
			classification,
			scoreDelta: null,
			gradeChange: { from: 'A', to: 'B' },
			timestamp,
			...(unreadSpfTargets ? { unreadSpfTargets } : {}),
		};
		const h = harness({ baseline: await baselineEvidence({}) }, [toolResult(drift)]);
		expect(await runCli(['drift', 'compare', 'example.com', '--baseline', 'baseline', '--format', 'json'], h)).toBe(exit);
		expect(JSON.parse(h.stdout.join(''))).toMatchObject({ classification });
	});

	it('drift compare exits 4 when the end of an HTTPS redirect was not seen, whatever the verdict', async () => {
		const drift = {
			domain: 'example.com',
			classification: 'regressing',
			scoreDelta: null,
			gradeChange: { from: 'A', to: 'B' },
			timestamp,
			redirectEndUnseen: true,
		};
		const h = harness({ baseline: await baselineEvidence({}) }, [toolResult(drift)]);
		expect(await runCli(['drift', 'compare', 'example.com', '--baseline', 'baseline', '--format', 'json'], h)).toBe(4);
	});

	it('returns integrity failure before drift makes a remote request', async () => {
		const h = harness({
			baseline: JSON.stringify({
				schemaVersion: 'blackveil-evidence/v1',
				capturedAt: timestamp,
				source: {
					serverName: 'blackveil-dns-mcp',
					serverVersion: '1.2.3',
					endpointOrigin: 'https://dns-mcp.blackveilsecurity.com',
					tool: 'scan_domain',
				},
				result: scan('example.com'),
				integrity: { algorithm: 'sha-256', canonicalization: 'blackveil-cjson/v1', digest: '0'.repeat(64) },
			}),
		});
		expect(await runCli(['drift', 'compare', 'example.com', '--baseline', 'baseline'], h)).toBe(1);
		expect(h.calls).toHaveLength(0);
	});
});

describe('blackveil CLI output rendering', () => {
	it('prints the remote human-readable text for the default format', async () => {
		const h = harness({}, [toolResult(scan('example.com'), 'Score 92 (A) for example.com')]);
		expect(await runCli(['scan', 'example.com'], h)).toBe(0);
		expect(h.stdout).toEqual(['Score 92 (A) for example.com\n']);
	});

	it('fails with a protocol error when the human format has no text content', async () => {
		const h = harness({}, [{ content: [{ type: 'image' }], structuredContent: scan('example.com') }]);
		expect(await runCli(['scan', 'example.com'], h)).toBe(3);
		expect(h.stderr.join('')).toContain('MCP tool result omitted human-readable text');
		expect(h.stdout).toHaveLength(0);
	});

	it('prints pretty JSON of the structured result for --format json', async () => {
		const structured = scan('example.com');
		const h = harness({}, [toolResult(structured)]);
		expect(await runCli(['scan', 'example.com', '--format', 'json'], h)).toBe(0);
		expect(h.stdout).toEqual([`${JSON.stringify(structured, null, 2)}\n`]);
	});

	it('prints one JSON line per batch entry for --format ndjson', async () => {
		const batch = { results: [scan('one.example'), scan('two.example')] };
		const h = harness({ domains: 'one.example\ntwo.example\n' }, [toolResult(batch)]);
		expect(await runCli(['batch', '--file', 'domains', '--format', 'ndjson'], h)).toBe(0);
		expect(h.stdout).toEqual([`${JSON.stringify(batch.results[0])}\n${JSON.stringify(batch.results[1])}\n`]);
	});

	it('prints a single compact JSON line for --format ndjson when the result has no results array', async () => {
		const structured = scan('example.com');
		const h = harness({}, [toolResult(structured)]);
		expect(await runCli(['scan', 'example.com', '--format', 'ndjson'], h)).toBe(0);
		expect(h.stdout).toEqual([`${JSON.stringify(structured)}\n`]);
	});

	it('wraps the result in a verifiable evidence snapshot with server provenance for --format evidence', async () => {
		const structured = scan('example.com');
		const h = harness({}, [toolResult(structured)]);
		const exit = await runCli(['scan', 'example.com', '--format', 'evidence'], { ...h, now: () => new Date(timestamp) });
		expect(exit).toBe(0);

		const snapshot = JSON.parse(h.stdout.join('')) as {
			capturedAt: string;
			source: { serverName: string; serverVersion: string; endpointOrigin: string; tool: string };
			result: unknown;
		};
		expect(snapshot.capturedAt).toBe(timestamp);
		expect(snapshot.source).toEqual({
			serverName: 'blackveil-dns-mcp',
			serverVersion: '1.2.3',
			endpointOrigin: 'https://dns-mcp.blackveilsecurity.com',
			tool: 'scan_domain',
		});
		expect(snapshot.result).toEqual(structured);
		// The emitted snapshot round-trips through the CLI's own integrity verifier.
		const verify = harness({ snapshot: h.stdout.join('') });
		expect(await runCli(['evidence', 'verify', 'snapshot'], verify)).toBe(0);
	});

	it('stamps the evidence snapshot from the real clock when no clock is injected', async () => {
		const h = harness({}, [toolResult(scan('example.com'))]);
		const before = Date.now();
		expect(await runCli(['scan', 'example.com', '--format', 'evidence'], h)).toBe(0);
		const capturedAt = Date.parse((JSON.parse(h.stdout.join('')) as { capturedAt: string }).capturedAt);
		expect(capturedAt).toBeGreaterThanOrEqual(before);
		expect(capturedAt).toBeLessThanOrEqual(Date.now());
	});
});

describe('blackveil CLI --out handling', () => {
	it('writes the rendered output to the file instead of stdout and reports it on stderr', async () => {
		const h = harness({}, [toolResult(scan('example.com'), 'report text')]);
		expect(await runCli(['scan', 'example.com', '--out', 'report.txt'], h)).toBe(0);
		expect(h.writes.get('report.txt')).toBe('report text\n');
		expect(h.stdout).toHaveLength(0);
		expect(h.stderr.join('')).toBe('Wrote report.txt\n');
	});

	it('refuses to overwrite an existing file without --force and reports a usage error', async () => {
		const h = harness({}, [toolResult(scan('example.com'), 'new text')]);
		h.writes.set('report.txt', 'old text');
		expect(await runCli(['scan', 'example.com', '--out', 'report.txt'], h)).toBe(2);
		expect(h.writes.get('report.txt')).toBe('old text');
		expect(h.stderr.join('')).toContain('Could not write report.txt: EEXIST');
		expect(h.stdout).toHaveLength(0);
	});

	it('overwrites an existing file when --force is passed', async () => {
		const h = harness({}, [toolResult(scan('example.com'), 'new text')]);
		h.writes.set('report.txt', 'old text');
		expect(await runCli(['scan', 'example.com', '--out', 'report.txt', '--force'], h)).toBe(0);
		expect(h.writes.get('report.txt')).toBe('new text\n');
	});

	it('uses a generic message when the write fails with a non-Error value', async () => {
		const h = harness({}, [toolResult(scan('example.com'))]);
		h.io.writeTextFile = async () => {
			throw 'disk full';
		};
		expect(await runCli(['scan', 'example.com', '--out', 'report.txt'], h)).toBe(2);
		expect(h.stderr.join('')).toContain('Could not write report.txt: write failed');
	});
});

describe('blackveil CLI drift save', () => {
	it('writes a verifiable scan_domain evidence snapshot to --out and exits 0', async () => {
		const structured = scan('example.com');
		const h = harness({}, [toolResult(structured)]);
		const exit = await runCli(['drift', 'save', 'example.com', '--out', 'baseline.json'], { ...h, now: () => new Date(timestamp) });
		expect(exit).toBe(0);
		expect(h.calls.at(-1)).toMatchObject({ method: 'tools/call', params: { name: 'scan_domain', arguments: { domain: 'example.com', format: 'full' } } });
		expect(JSON.stringify(h.calls.at(-1))).not.toContain('force_refresh');
		expect(h.stdout).toHaveLength(0);
		expect(h.stderr.join('')).toBe('Wrote baseline.json\n');
		const saved = JSON.parse(h.writes.get('baseline.json') ?? '') as { capturedAt: string; source: { tool: string }; result: unknown };
		expect(saved.capturedAt).toBe(timestamp);
		expect(saved.source.tool).toBe('scan_domain');
		expect(saved.result).toEqual(structured);
		// The saved baseline round-trips through the CLI's own integrity verifier.
		const verify = harness({ baseline: h.writes.get('baseline.json') ?? '' });
		expect(await runCli(['evidence', 'verify', 'baseline'], verify)).toBe(0);
	});

	it('forwards --force-refresh to scan_domain', async () => {
		const h = harness({}, [toolResult(scan('example.com'))]);
		expect(await runCli(['drift', 'save', 'example.com', '--out', 'baseline.json', '--force-refresh'], h)).toBe(0);
		expect(h.calls.at(-1)).toMatchObject({ params: { name: 'scan_domain', arguments: { domain: 'example.com', force_refresh: true } } });
	});

	it('returns incomplete (4) for an ungraded scan but still writes the evidence', async () => {
		const h = harness({}, [toolResult(scan('example.com', { score: null, grade: null, passed: null, measured: false, evidenceInsufficient: true }))]);
		expect(await runCli(['drift', 'save', 'example.com', '--out', 'baseline.json'], h)).toBe(4);
		expect(h.writes.has('baseline.json')).toBe(true);
	});

	it('requires --out before contacting the server', async () => {
		const h = harness();
		expect(await runCli(['drift', 'save', 'example.com'], h)).toBe(2);
		expect(h.calls).toHaveLength(0);
		expect(h.stderr.join('')).toContain('drift save requires --out');
	});

	it('rejects options that do not apply to drift save before contacting the server', async () => {
		const h = harness();
		expect(await runCli(['drift', 'save', 'example.com', '--out', 'baseline.json', '--format', 'json'], h)).toBe(2);
		expect(h.calls).toHaveLength(0);
		expect(h.stderr.join('')).toContain('Option --format is not valid for this command');
	});

	it('requires exactly one domain', async () => {
		const h = harness();
		expect(await runCli(['drift', 'save', '--out', 'baseline.json'], h)).toBe(2);
		expect(h.calls).toHaveLength(0);
		expect(h.stderr.join('')).toContain('Expected exactly one domain');
	});

	it('maps a tool-level error result to the system-error exit without writing', async () => {
		const h = harness({}, [{ content: [{ type: 'text', text: 'boom' }], isError: true }]);
		expect(await runCli(['drift', 'save', 'example.com', '--out', 'baseline.json'], h)).toBe(3);
		expect(h.writes.has('baseline.json')).toBe(false);
	});

	it('fails with a protocol error when scan_domain structuredContent is malformed', async () => {
		const h = harness({}, [toolResult({ domain: 'example.com' })]);
		expect(await runCli(['drift', 'save', 'example.com', '--out', 'baseline.json'], h)).toBe(3);
		expect(h.stderr.join('')).toContain('scan_domain returned malformed structuredContent');
		expect(h.writes.has('baseline.json')).toBe(false);
	});
});

describe('blackveil CLI command dispatch', () => {
	it.each([[['--help']], [['-h']], [['help']], [[]]])('prints help and exits 0 for %j', async (argv) => {
		const h = harness();
		expect(await runCli(argv, h)).toBe(0);
		expect(h.stdout.join('')).toContain('Usage:');
		expect(h.calls).toHaveLength(0);
	});

	it.each(['frobnicate', 'constructor', 'toString'])('rejects the unknown command %s with a usage error', async (command) => {
		const h = harness();
		expect(await runCli([command], h)).toBe(2);
		expect(h.stderr.join('')).toBe(`Unknown command ${command}\nRun blackveil --help for usage.\n`);
		expect(h.calls).toHaveLength(0);
	});

	it.each([
		[['drift'], 'drift requires save or compare'],
		[['drift', 'bogus', 'example.com'], 'drift requires save or compare'],
		[['evidence'], 'evidence requires verify'],
		[['evidence', 'bogus', 'file'], 'evidence requires verify'],
	])('rejects the malformed subcommand invocation %j', async (argv, message) => {
		const h = harness();
		expect(await runCli(argv, h)).toBe(2);
		expect(h.stderr.join('')).toContain(message);
		expect(h.calls).toHaveLength(0);
	});

	it('parses the global arguments before resolving the command', async () => {
		const h = harness();
		expect(await runCli(['frobnicate', '--api-key', 'secret'], h)).toBe(2);
		expect(h.stderr.join('')).toContain('Unknown option --api-key');
		expect(h.stderr.join('')).not.toContain('Unknown command');
	});

	it('reports a structurally invalid evidence snapshot as a usage error', async () => {
		const h = harness({ snapshot: JSON.stringify({ schemaVersion: 'blackveil-evidence/v1' }) });
		const exit = await runCli(['evidence', 'verify', 'snapshot'], h);
		expect(exit).toBe(2);
		expect(h.stderr.join('')).toContain('Invalid evidence snapshot');
	});

	it('reports a non-Error failure as a generic system error', async () => {
		const h = harness({}, [toolResult(scan('example.com'))]);
		h.io.stdout = () => {
			throw 'closed pipe';
		};
		expect(await runCli(['scan', 'example.com'], h)).toBe(3);
		expect(h.stderr.join('')).toBe('Unexpected CLI failure\n');
	});

	it('reports an Error thrown by the environment with its message and exit 3', async () => {
		const h = harness({}, [toolResult(scan('example.com'))]);
		h.io.stdout = () => {
			throw new Error('stdout closed');
		};
		expect(await runCli(['scan', 'example.com'], h)).toBe(3);
		expect(h.stderr.join('')).toBe('stdout closed\n');
	});
});
