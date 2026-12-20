// SPDX-License-Identifier: BUSL-1.1

import { describe, it, expect, afterEach } from 'vitest';
import { vi } from 'vitest';
import { setupFetchMock, createDohResponse } from './helpers/dns-mock';
import type { RolloutPlanResult } from '../src/tools/generate-rollout-plan';

const { restore } = setupFetchMock();

afterEach(() => restore());

/**
 * Mock DNS responses for SPF, DMARC, and DKIM checks.
 * The DNS transport layer sends type as a string (e.g., "TXT", "MX") not a number.
 */
function mockEmailAuth(options: {
	spf?: string | null;
	dmarc?: string | string[] | null;
	dmarcRcode?: number;
	dkim?: boolean;
}) {
	const { spf, dmarc, dkim = false } = options;

	globalThis.fetch = vi.fn().mockImplementation((url: string | URL) => {
		const u = new URL(typeof url === 'string' ? url : url.toString());
		const name = u.searchParams.get('name') ?? '';
		const typeParam = u.searchParams.get('type') ?? '';
		const isTxt = typeParam === 'TXT' || typeParam === '16';
		const isMx = typeParam === 'MX' || typeParam === '15';

		if (isTxt) {
			if (name === 'example.com') {
				const records: Array<{ name: string; type: number; TTL: number; data: string }> = [];
				if (spf !== null && spf !== undefined) {
					records.push({ name, type: 16, TTL: 300, data: `"${spf}"` });
				}
				return Promise.resolve(createDohResponse([{ name, type: 16 }], records));
			}
			if (name === '_dmarc.example.com') {
				const values = Array.isArray(dmarc) ? dmarc : dmarc ? [dmarc] : [];
				const records = values.map((value) => ({ name, type: 16, TTL: 300, data: `"${value}"` }));
				return Promise.resolve(createDohResponse([{ name, type: 16 }], records, { status: options.dmarcRcode ?? 0 }));
			}
			if (name.includes('_domainkey')) {
				const records: Array<{ name: string; type: number; TTL: number; data: string }> = [];
				if (dkim) {
					records.push({ name, type: 16, TTL: 300, data: '"v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA"' });
				}
				return Promise.resolve(createDohResponse([{ name, type: 16 }], records));
			}
			return Promise.resolve(createDohResponse([{ name, type: 16 }], []));
		}
		if (isMx) {
			return Promise.resolve(createDohResponse([{ name, type: 15 }], [
				{ name, type: 15, TTL: 300, data: '10 mail.example.com.' },
			]));
		}
		return Promise.resolve(createDohResponse([{ name, type: 0 }], []));
	});
}

describe('generateRolloutPlan', () => {
	it('generates phases starting with p=none when no DMARC exists', async () => {
		mockEmailAuth({ spf: 'v=spf1 include:_spf.google.com -all', dmarc: null, dkim: true });
		const { generateRolloutPlan } = await import('../src/tools/generate-rollout-plan');
		const result = await generateRolloutPlan('example.com');

		expect(result.domain).toBe('example.com');
		expect(result.atTarget).toBe(false);
		expect(result.currentPolicy).toBe('absent');
		expect(result.targetPolicy).toBe('reject');
		expect(result.phases.length).toBeGreaterThanOrEqual(3);
		// First phase should be Monitor with p=none
		expect(result.phases[0].name).toBe('Monitor');
		expect(result.phases[0].record).toContain('p=none');
		// Last phase should be Reject
		expect(result.phases[result.phases.length - 1].name).toBe('Reject');
		expect(result.phases[result.phases.length - 1].record).toContain('p=reject');
	});

	it('reviews report receipt and sender alignment before moving from p=none', async () => {
		mockEmailAuth({ spf: 'v=spf1 include:_spf.google.com -all', dmarc: 'v=DMARC1; p=none; rua=mailto:d@example.com', dkim: true });
		const { generateRolloutPlan } = await import('../src/tools/generate-rollout-plan');
		const result = await generateRolloutPlan('example.com');

		expect(result.atTarget).toBe(false);
		expect(result.currentPolicy).toBe('none');
		expect(result.phases.map((p) => p.name)).toEqual(['Monitor', 'Quarantine', 'Reject']);
		expect(result.phases[0].successCriteria).toMatch(/receiv.*aggregate reports/i);
		expect(result.phases[0].successCriteria).toMatch(/aligned SPF or DKIM/i);
		expect(result.prerequisites.join(' ')).toMatch(/legitimate sender/i);
		expect(result.prerequisites.join(' ')).toMatch(/preserve/i);
		expect(result.prerequisites.join(' ')).toMatch(/aligned SPF or DKIM/i);
		expect(result.prerequisites.join(' ')).not.toMatch(/verify the SPF record/i);
		expect(JSON.stringify(result)).not.toMatch(/pct=|10%|100%|remove _dmarc|d@example\.com/i);
		for (const phase of result.phases) expect(phase.rollback).toMatch(/saved/i);
	});

	it.each([
		['lookup error', null, 2],
		['multiple local records', ['v=DMARC1; p=reject', 'v=DMARC1; p=none'], 0],
		['invalid policy', 'v=DMARC1; p=invalid; sp=reject', 0],
		['missing policy', 'v=DMARC1; sp=quarantine', 0],
		['conflicting policies in one record', 'v=DMARC1; p=none; p=reject', 0],
		['conflict beyond the display limit', 'v=DMARC1; p=reject; x=' + 'a'.repeat(520) + '; P = none', 0],
	] as const)('withholds DNS phases for %s', async (_, value, dmarcRcode) => {
		mockEmailAuth({ dmarc: value && typeof value !== 'string' ? [...value] : value, dmarcRcode });
		const { generateRolloutPlan, formatRolloutPlan } = await import('../src/tools/generate-rollout-plan');
		const result = await generateRolloutPlan('example.com', 'reject', 'standard', { skipSecondaryConfirmation: true });
		expect(result).toMatchObject({ currentPolicy: 'unknown', atTarget: false, phases: [], estimatedDuration: 'unknown' });
		for (const mode of ['compact', 'full'] as const) {
			const text = formatRolloutPlan(result, mode);
			expect(text).toMatch(/before.*change/i);
			expect(text).not.toMatch(/already at|v=DMARC1|DNS Record:/);
		}
	});

	it('does not turn a parent policy into a local rollout or claim the target was achieved', async () => {
		mockEmailAuth({ dmarc: 'v=DMARC1; p=reject; sp=none' });
		const { generateRolloutPlan } = await import('../src/tools/generate-rollout-plan');
		const result = await generateRolloutPlan('child.example.com', 'reject', 'standard', { skipSecondaryConfirmation: true });
		expect(result).toMatchObject({ currentPolicy: 'inherited', atTarget: false, phases: [] });
		expect(result.prerequisites.join(' ')).toMatch(/parent/i);
	});

	it('distinguishes reaching the published policy tag from actual delivery behaviour', async () => {
		mockEmailAuth({ dmarc: 'v=DMARC1; p=reject; t=y; sp=none' });
		const { generateRolloutPlan, formatRolloutPlan } = await import('../src/tools/generate-rollout-plan');
		const result = await generateRolloutPlan('example.com');
		expect(result).toMatchObject({ currentPolicy: 'reject', atTarget: true, phases: [] });
		for (const mode of ['compact', 'full'] as const) {
			const text = formatRolloutPlan(result, mode);
			expect(text).toMatch(/published/i);
			expect(text).toMatch(/testing/i);
			expect(text).not.toMatch(/no changes needed|no rollout needed/i);
		}
	});

	it('returns atTarget=true when already at p=reject', async () => {
		mockEmailAuth({ spf: 'v=spf1 include:_spf.google.com -all', dmarc: 'v=DMARC1; p=reject; rua=mailto:d@example.com', dkim: true });
		const { generateRolloutPlan } = await import('../src/tools/generate-rollout-plan');
		const result = await generateRolloutPlan('example.com');

		expect(result.atTarget).toBe(true);
		expect(result.currentPolicy).toBe('reject');
		expect(result.phases).toHaveLength(0);
		expect(result.prerequisites).toHaveLength(0);
	});

	it('uses shorter durations with aggressive timeline', async () => {
		mockEmailAuth({ spf: 'v=spf1 include:_spf.google.com -all', dmarc: null, dkim: true });
		const { generateRolloutPlan } = await import('../src/tools/generate-rollout-plan');
		const result = await generateRolloutPlan('example.com', 'reject', 'aggressive');

		expect(result.timeline).toBe('aggressive');
		// Monitor phase should be 1 week
		const monitorPhase = result.phases.find((p) => p.name === 'Monitor');
		expect(monitorPhase).toBeDefined();
		expect(monitorPhase!.duration).toBe('1 week');
		// Review quarantine for 3 days.
		const quarantinePhase = result.phases.find((p) => p.name === 'Quarantine');
		expect(quarantinePhase).toBeDefined();
		expect(quarantinePhase!.duration).toBe('3 days');
	});

	it('uses longer durations with conservative timeline', async () => {
		mockEmailAuth({ spf: 'v=spf1 include:_spf.google.com -all', dmarc: null, dkim: true });
		const { generateRolloutPlan } = await import('../src/tools/generate-rollout-plan');
		const result = await generateRolloutPlan('example.com', 'reject', 'conservative');

		expect(result.timeline).toBe('conservative');
		// Monitor phase should be 3 weeks
		const monitorPhase = result.phases.find((p) => p.name === 'Monitor');
		expect(monitorPhase).toBeDefined();
		expect(monitorPhase!.duration).toBe('3 weeks');
		// Review quarantine for 2 weeks.
		const quarantinePhase = result.phases.find((p) => p.name === 'Quarantine');
		expect(quarantinePhase).toBeDefined();
		expect(quarantinePhase!.duration).toBe('2 weeks');
	});

	it('last phase is quarantine when target is quarantine', async () => {
		mockEmailAuth({ spf: 'v=spf1 include:_spf.google.com -all', dmarc: null, dkim: true });
		const { generateRolloutPlan } = await import('../src/tools/generate-rollout-plan');
		const result = await generateRolloutPlan('example.com', 'quarantine', 'standard');

		expect(result.targetPolicy).toBe('quarantine');
		expect(result.atTarget).toBe(false);
		// Should not have a reject phase
		const rejectPhase = result.phases.find((p) => p.name === 'Reject');
		expect(rejectPhase).toBeUndefined();
		// Last phase should be quarantine
		const lastPhase = result.phases[result.phases.length - 1];
		expect(lastPhase.record).toContain('p=quarantine');
		expect(lastPhase.record).not.toContain('pct=10');
	});

	it('identifies missing SPF as prerequisite', async () => {
		mockEmailAuth({ spf: null, dmarc: null, dkim: true });
		const { generateRolloutPlan } = await import('../src/tools/generate-rollout-plan');
		const result = await generateRolloutPlan('example.com');

		expect(result.prerequisites).toContain('Verify the SPF record and authorised senders with the mail provider.');
	});

	it('identifies missing DKIM as prerequisite', async () => {
		mockEmailAuth({ spf: 'v=spf1 include:_spf.google.com -all', dmarc: null, dkim: false });
		const { generateRolloutPlan } = await import('../src/tools/generate-rollout-plan');
		const result = await generateRolloutPlan('example.com');

		expect(result.prerequisites).toContain('Confirm DKIM signing and active selectors with the mail provider.');
	});

	it('from p=quarantine to reject generates a single phase', async () => {
		mockEmailAuth({ spf: 'v=spf1 include:_spf.google.com -all', dmarc: 'v=DMARC1; p=quarantine; rua=mailto:d@example.com', dkim: true });
		const { generateRolloutPlan } = await import('../src/tools/generate-rollout-plan');
		const result = await generateRolloutPlan('example.com', 'reject');

		expect(result.currentPolicy).toBe('quarantine');
		expect(result.atTarget).toBe(false);
		expect(result.phases).toHaveLength(1);
		expect(result.phases[0].name).toBe('Reject');
		expect(result.phases[0].record).toContain('p=reject');
	});

	/**
	 * #1053: the quarantine->reject path builds one phase whose duration is the
	 * literal `ongoing`, so the duration sum was 0 and hit the `already at target`
	 * sentinel — in a payload that simultaneously said `atTarget: false` with a
	 * populated `phases[]`. The general invariant, not just the one path: the
	 * at-target string may never appear while there is work to do.
	 */
	it('never reports "already at target" while atTarget is false', async () => {
		const cases: Array<{ dmarc: string | null; target: 'reject' | 'quarantine' }> = [
			{ dmarc: 'v=DMARC1; p=quarantine; rua=mailto:d@example.com', target: 'reject' },
			{ dmarc: 'v=DMARC1; p=none; rua=mailto:d@example.com', target: 'reject' },
			{ dmarc: null, target: 'reject' },
			{ dmarc: null, target: 'quarantine' },
		];

		for (const { dmarc, target } of cases) {
			mockEmailAuth({ spf: 'v=spf1 include:_spf.google.com -all', dmarc, dkim: true });
			const { generateRolloutPlan } = await import('../src/tools/generate-rollout-plan');
			const result = await generateRolloutPlan('example.com', target);

			expect(result.atTarget).toBe(false);
			expect(result.phases.length).toBeGreaterThan(0);
			expect(result.estimatedDuration).not.toBe('already at target');
		}
	});

	it('reports an ongoing duration for the single ongoing quarantine->reject phase', async () => {
		mockEmailAuth({ spf: 'v=spf1 include:_spf.google.com -all', dmarc: 'v=DMARC1; p=quarantine; rua=mailto:d@example.com', dkim: true });
		const { generateRolloutPlan } = await import('../src/tools/generate-rollout-plan');
		const result = await generateRolloutPlan('example.com', 'reject');

		expect(result.estimatedDuration).toBe('ongoing');
	});

	it('still reports "already at target" when there is genuinely nothing to do', async () => {
		mockEmailAuth({ spf: 'v=spf1 include:_spf.google.com -all', dmarc: 'v=DMARC1; p=reject; rua=mailto:d@example.com', dkim: true });
		const { generateRolloutPlan } = await import('../src/tools/generate-rollout-plan');
		const result = await generateRolloutPlan('example.com', 'reject');

		expect(result.atTarget).toBe(true);
		expect(result.phases).toHaveLength(0);
		expect(result.estimatedDuration).toBe('already at target');
	});

	it('phases include a rollback instruction', async () => {
		mockEmailAuth({ spf: 'v=spf1 include:_spf.google.com -all', dmarc: null, dkim: true });
		const { generateRolloutPlan } = await import('../src/tools/generate-rollout-plan');
		const result = await generateRolloutPlan('example.com');

		for (const phase of result.phases) {
			expect(phase.rollback).toBeDefined();
			expect(phase.rollback.length).toBeGreaterThan(0);
		}
	});
});

describe('formatRolloutPlan', () => {
	it('formats at-target result', async () => {
		const { formatRolloutPlan } = await import('../src/tools/generate-rollout-plan');
		const text = formatRolloutPlan({
			domain: 'example.com',
			currentPolicy: 'reject',
			targetPolicy: 'reject',
			timeline: 'standard',
			atTarget: true,
			prerequisites: [],
			phases: [],
			estimatedDuration: 'already at target',
		});
		expect(text).toContain('example.com');
		expect(text).toContain('already at');
	});

	it('full format includes headers and DNS records', async () => {
		const { formatRolloutPlan } = await import('../src/tools/generate-rollout-plan');
		const text = formatRolloutPlan({
			domain: 'example.com',
			currentPolicy: 'none',
			targetPolicy: 'reject',
			timeline: 'standard',
			atTarget: false,
			prerequisites: ['Add SPF record'],
			phases: [
				{ name: 'Monitor', record: 'v=DMARC1; p=none; rua=mailto:d@example.com', duration: '2 weeks', successCriteria: 'Review reports', rollback: 'Remove record' },
				{ name: 'Reject', record: 'v=DMARC1; p=reject; rua=mailto:d@example.com', duration: 'ongoing', successCriteria: 'Monitor', rollback: 'v=DMARC1; p=quarantine' },
			],
			estimatedDuration: '~4 weeks',
		}, 'full');

		expect(text).toContain('# DMARC Rollout Plan');
		expect(text).toContain('Prerequisites');
		expect(text).toContain('Add SPF record');
		expect(text).toContain('Phase 1: Monitor');
		expect(text).toContain('Phase 2: Reject');
		expect(text).toContain('p=none');
		expect(text).toContain('p=reject');
	});

	it('compact format is shorter than full format', async () => {
		const { formatRolloutPlan } = await import('../src/tools/generate-rollout-plan');
		const data: RolloutPlanResult = {
			domain: 'example.com',
			currentPolicy: 'none',
			targetPolicy: 'reject',
			timeline: 'standard',
			atTarget: false,
			prerequisites: ['Add SPF record'],
			phases: [
				{ name: 'Monitor', record: 'v=DMARC1; p=none; rua=mailto:d@example.com', duration: '2 weeks', successCriteria: 'Review', rollback: 'Remove' },
				{ name: 'Reject', record: 'v=DMARC1; p=reject; rua=mailto:d@example.com', duration: 'ongoing', successCriteria: 'Monitor', rollback: 'p=quarantine' },
			],
			estimatedDuration: '~4 weeks',
		};

		const compact = formatRolloutPlan(data, 'compact');
		const full = formatRolloutPlan(data, 'full');
		expect(compact.length).toBeLessThan(full.length);
		expect(compact).toContain('example.com');
		expect(compact).toContain('none -> reject');
		expect(compact).not.toContain('#');
	});
});
