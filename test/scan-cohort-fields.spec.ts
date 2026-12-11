// SPDX-License-Identifier: BUSL-1.1
//
// Cohort fields on the structured scan result: DMARC policy, inbound mail provider and DNSSEC
// state as machine-readable members, so a count across many domains never parses finding text.
// The CheckResults below come from the real checks (DMARC, DNSSEC, MX), not hand-built look-alikes,
// except where the case under test IS a check that did not complete.

import { describe, it, expect, afterEach, vi } from 'vitest';
import { checkDMARC, checkDNSSEC } from '@blackveil/dns-checks';
import type { CheckResult, ScanScore, DomainContext, CheckCategory } from '../src/lib/scoring';
import { PROFILE_WEIGHTS } from '../src/lib/scoring';
import type { ScanDomainResult, MaturityStage } from '../src/tools/scan-domain';
import { buildStructuredScanResult } from '../src/tools/scan/format-report';
import { setupFetchMock, createDohResponse } from './helpers/dns-mock';

const { restore } = setupFetchMock();
afterEach(() => restore());

const context: DomainContext = { profile: 'mail_enabled', signals: [], weights: PROFILE_WEIGHTS.mail_enabled, detectedProvider: null };

function scanOf(checks: CheckResult[], scoreOverrides: Partial<ScanScore> = {}): ScanDomainResult {
	return {
		domain: 'example.com',
		score: {
			overall: 80,
			grade: 'B',
			categoryScores: {} as Record<CheckCategory, number>,
			findings: [],
			summary: 'ok',
			evidence: { attempted: checks.length, completed: checks.length, ratio: 1 },
			...scoreOverrides,
		} as ScanScore,
		checks,
		maturity: null as unknown as MaturityStage,
		context,
		cached: false,
		timestamp: '2026-01-01T00:00:00Z',
		scoringNote: null,
		adaptiveWeightDeltas: null,
		interactionEffects: [],
	};
}

async function dmarcCheck(records: string[]): Promise<CheckResult> {
	const queryDNS = vi.fn(async (name: string) => (name === '_dmarc.example.com' ? records : []));
	return (await checkDMARC('example.com', queryDNS)) as CheckResult;
}

async function mxCheck(domain: string, targets: string[]): Promise<CheckResult> {
	const answers = targets.map((data) => ({ name: domain, type: 15, TTL: 300, data }));
	globalThis.fetch = vi.fn().mockResolvedValue(createDohResponse([{ name: domain, type: 15 }], answers));
	const { checkMx } = await import('../src/tools/check-mx');
	return checkMx(domain);
}

async function dnssecCheck(opts: { dnskey: string[]; ds: string[]; ad: boolean; rawResolver?: boolean }): Promise<CheckResult> {
	const queryDNS = vi.fn(async (_name: string, type: string) => (type === 'DNSKEY' ? opts.dnskey : type === 'DS' ? opts.ds : []));
	const rawQueryDNS = vi.fn(async () => ({ AD: opts.ad }));
	const options = opts.rawResolver === false ? {} : { rawQueryDNS };
	return (await checkDNSSEC('example.com', queryDNS, options as never)) as CheckResult;
}

async function inheritedDmarcCheck(orgRecord: string): Promise<CheckResult> {
	const queryDNS = vi.fn(async (name: string) => (name === '_dmarc.example.com' ? [orgRecord] : []));
	return (await checkDMARC('sub.example.com', queryDNS)) as CheckResult;
}

const DNSKEY = '257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==';
const DS = '2371 13 2 1F987CC6583E92DF0890718C42F9E5B7E8C1D5C1F1D5C1F1D5C1F1D5C1F1D5C1';

const timedOut = (category: string): CheckResult =>
	({ category, passed: false, score: 0, findings: [], checkStatus: 'timeout', partial: true }) as unknown as CheckResult;
const errored = (category: string): CheckResult =>
	({ category, passed: false, score: 0, findings: [], checkStatus: 'error', partial: true }) as unknown as CheckResult;

describe('dmarcPolicy', () => {
	it('reads p=reject as reject', async () => {
		const s = buildStructuredScanResult(scanOf([await dmarcCheck(['v=DMARC1; p=reject; rua=mailto:d@example.com'])]));
		expect(s.dmarcPolicy).toEqual({ status: 'assessed', value: 'reject' });
	});

	it('reads quarantine and none', async () => {
		expect(buildStructuredScanResult(scanOf([await dmarcCheck(['v=DMARC1; p=quarantine'])])).dmarcPolicy).toEqual({ status: 'assessed', value: 'quarantine' });
		expect(buildStructuredScanResult(scanOf([await dmarcCheck(['v=DMARC1; p=none'])])).dmarcPolicy).toEqual({ status: 'assessed', value: 'none' });
	});

	it('reports a measured no-record, distinct from none and from not assessed', async () => {
		const s = buildStructuredScanResult(scanOf([await dmarcCheck([])]));
		expect(s.dmarcPolicy).toEqual({ status: 'assessed', value: 'no_record' });
	});

	it('reports a published record with no usable policy as invalid, never none', async () => {
		const s = buildStructuredScanResult(scanOf([await dmarcCheck(['v=DMARC1; rua=mailto:d@example.com'])]));
		expect(s.dmarcPolicy).toEqual({ status: 'assessed', value: 'invalid' });
	});

	it('is not assessed with a reason when the check timed out or errored', () => {
		expect(buildStructuredScanResult(scanOf([timedOut('dmarc')])).dmarcPolicy).toEqual({ status: 'not_assessed', reason: 'timeout' });
		expect(buildStructuredScanResult(scanOf([errored('dmarc')])).dmarcPolicy).toEqual({ status: 'not_assessed', reason: 'error' });
	});

	it('is not assessed when the check never ran', () => {
		expect(buildStructuredScanResult(scanOf([])).dmarcPolicy).toEqual({ status: 'not_assessed', reason: 'check_not_run' });
	});

	it('decides on completion status, not score: a zero-scored completed check is still measured', async () => {
		const check = await dmarcCheck(['v=DMARC1; p=none']);
		expect(buildStructuredScanResult(scanOf([{ ...check, score: 0 }])).dmarcPolicy).toEqual({ status: 'assessed', value: 'none' });
	});
});

describe('dmarcPolicy on an inherited record', () => {
	it('reports a bad sp as invalid, because sp is the policy in force for the subdomain', async () => {
		const check = await inheritedDmarcCheck('v=DMARC1; p=reject; sp=bogus');
		expect(buildStructuredScanResult(scanOf([check])).dmarcPolicy).toEqual({ status: 'assessed', value: 'invalid' });
	});

	it('uses a valid sp over p', async () => {
		const check = await inheritedDmarcCheck('v=DMARC1; p=reject; sp=quarantine');
		expect(buildStructuredScanResult(scanOf([check])).dmarcPolicy).toEqual({ status: 'assessed', value: 'quarantine' });
	});

	it('falls back to p when sp is absent', async () => {
		const check = await inheritedDmarcCheck('v=DMARC1; p=reject');
		expect(buildStructuredScanResult(scanOf([check])).dmarcPolicy).toEqual({ status: 'assessed', value: 'reject' });
	});

	it('does not read p when the queried name publishes its own record', async () => {
		const check = await dmarcCheck(['v=DMARC1; p=reject; sp=none']);
		expect(buildStructuredScanResult(scanOf([check])).dmarcPolicy).toEqual({ status: 'assessed', value: 'reject' });
	});
});

describe('mailProvider', () => {
	it('names Google Workspace', async () => {
		const s = buildStructuredScanResult(scanOf([await mxCheck('gw.example', ['10 aspmx.l.google.com.', '20 alt1.aspmx.l.google.com.'])]));
		expect(s.mailProvider.status).toBe('assessed');
		if (s.mailProvider.status !== 'assessed') throw new Error('unreachable');
		expect(s.mailProvider.value.kind).toBe('detected');
		if (s.mailProvider.value.kind !== 'detected') throw new Error('unreachable');
		expect(s.mailProvider.value.providers.join(' ')).toMatch(/google/i);
	});

	it('names Microsoft 365', async () => {
		const s = buildStructuredScanResult(scanOf([await mxCheck('m365.example', ['0 m365-example.mail.protection.outlook.com.'])]));
		if (s.mailProvider.status !== 'assessed' || s.mailProvider.value.kind !== 'detected') throw new Error(JSON.stringify(s.mailProvider));
		expect(s.mailProvider.value.providers.join(' ')).toMatch(/microsoft/i);
	});

	it('does not report a bounce-only route as the inbound provider', async () => {
		const s = buildStructuredScanResult(scanOf([await mxCheck('bounce.example', ['10 feedback-smtp.ap-southeast-2.amazonses.com.'])]));
		expect(s.mailProvider).toEqual({ status: 'assessed', value: { kind: 'unrecognized' } });
	});

	it('reports MX hosts no signature matches as unrecognized', async () => {
		const s = buildStructuredScanResult(scanOf([await mxCheck('own.example', ['10 mail.own.example.'])]));
		expect(s.mailProvider).toEqual({ status: 'assessed', value: { kind: 'unrecognized' } });
	});

	it('reports a domain with no MX as no inbound mail', async () => {
		const s = buildStructuredScanResult(scanOf([await mxCheck('nomx.example', [])]));
		expect(s.mailProvider).toEqual({ status: 'assessed', value: { kind: 'no_inbound_mail' } });
	});

	it('is not assessed with a reason when the MX check did not complete, never unrecognized', () => {
		expect(buildStructuredScanResult(scanOf([errored('mx')])).mailProvider).toEqual({ status: 'not_assessed', reason: 'error' });
		expect(buildStructuredScanResult(scanOf([timedOut('mx')])).mailProvider).toEqual({ status: 'not_assessed', reason: 'timeout' });
		expect(buildStructuredScanResult(scanOf([])).mailProvider).toEqual({ status: 'not_assessed', reason: 'check_not_run' });
	});

	it('is not assessed when provider detection failed and nothing matched', async () => {
		const check = await mxCheck('own.example', ['10 mail.own.example.']);
		const degraded = { ...check, metadata: { providerDetectionFailed: true } } as CheckResult;
		expect(buildStructuredScanResult(scanOf([degraded])).mailProvider).toEqual({ status: 'not_assessed', reason: 'provider_detection_failed' });
	});
});

describe('dnssecState', () => {
	it('reads a validating chain as signed', async () => {
		const s = buildStructuredScanResult(scanOf([await dnssecCheck({ dnskey: [DNSKEY], ds: [DS], ad: true })]));
		expect(s.dnssecState).toEqual({ status: 'assessed', value: 'signed' });
	});

	it('reads an unsigned zone as unsigned', async () => {
		const s = buildStructuredScanResult(scanOf([await dnssecCheck({ dnskey: [], ds: [], ad: false })]));
		expect(s.dnssecState).toEqual({ status: 'assessed', value: 'unsigned' });
	});

	it('is not assessed, never signed or not_validating, when DNSKEY and DS are published but no raw resolver observed the AD flag', async () => {
		const s = buildStructuredScanResult(scanOf([await dnssecCheck({ dnskey: [DNSKEY], ds: [DS], ad: true, rawResolver: false })]));
		expect(s.dnssecState).toEqual({ status: 'not_assessed', reason: 'indeterminate' });
	});

	it('reads an anchored chain that fails validation as not_validating, never signed or unsigned', async () => {
		const s = buildStructuredScanResult(scanOf([await dnssecCheck({ dnskey: [DNSKEY], ds: [DS], ad: false })]));
		expect(s.dnssecState).toEqual({ status: 'assessed', value: 'not_validating' });
	});

	it('is not assessed with a reason when the check did not complete, never unsigned', () => {
		expect(buildStructuredScanResult(scanOf([timedOut('dnssec')])).dnssecState).toEqual({ status: 'not_assessed', reason: 'timeout' });
		expect(buildStructuredScanResult(scanOf([errored('dnssec')])).dnssecState).toEqual({ status: 'not_assessed', reason: 'error' });
		expect(buildStructuredScanResult(scanOf([])).dnssecState).toEqual({ status: 'not_assessed', reason: 'check_not_run' });
	});
});

describe('scores are unchanged', () => {
	it('adds the fields without touching score, grade or category scores', async () => {
		const checks = [await dmarcCheck(['v=DMARC1; p=reject'])];
		const base = scanOf(checks, { overall: 77, grade: 'B' });
		const s = buildStructuredScanResult(base);
		expect(s.score).toBe(77);
		expect(base.score.overall).toBe(77);
	});
});
