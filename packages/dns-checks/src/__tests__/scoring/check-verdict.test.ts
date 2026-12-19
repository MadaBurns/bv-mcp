// SPDX-License-Identifier: BUSL-1.1

import { describe, expect, it } from 'vitest';
import {
	buildCheckResult,
	buildNotAssessedResult,
	computeCategoryScore,
	createFinding,
	deriveCheckVerdict,
	withVerdict,
} from '../../check-utils';
import type { CheckResult } from '../../types';

describe('check verdict', () => {
	it('is "findings" for a result carrying two high findings, with passed and score unchanged', () => {
		const findings = [
			createFinding('subdomain_takeover', 'Dangling alias one', 'high', 'detail one'),
			createFinding('subdomain_takeover', 'Dangling alias two', 'high', 'detail two'),
		];
		const result = buildCheckResult('subdomain_takeover', findings);
		expect(result.verdict).toBe('findings');
		// Same score rule as before: two high penalties from a 100 base.
		expect(result.score).toBe(computeCategoryScore(findings, 'subdomain_takeover'));
		expect(result.passed).toBe(result.score >= 50);
	});

	it('is "findings" for a failed result and "clean" for info-only findings', () => {
		const clean = buildCheckResult('spf', [createFinding('spf', 'SPF valid', 'info', 'ok')]);
		expect(clean.verdict).toBe('clean');
		expect(clean.passed).toBe(true);
		const low = buildCheckResult('spf', [createFinding('spf', 'Soft fail', 'low', 'meh')]);
		expect(low.verdict).toBe('findings');
	});

	it('is "not_assessed" for a check that could not run, never clean', () => {
		const finding = createFinding('dmarc', 'DMARC check error', 'info', 'could not be measured');
		for (const status of ['error', 'timeout'] as const) {
			const result = buildNotAssessedResult('dmarc', finding, status);
			expect(result.verdict).toBe('not_assessed');
			expect(result.passed).toBe(false);
			expect(result.score).toBe(0);
		}
	});

	it('re-derives after an override of checkStatus', () => {
		const base = buildCheckResult('ssl', [createFinding('ssl', 'HTTPS ok', 'info', 'ok')]);
		expect(base.verdict).toBe('clean');
		const overridden: CheckResult = withVerdict({ ...base, checkStatus: 'error', score: 0, passed: false });
		expect(overridden.verdict).toBe('not_assessed');
	});

	it('honours verdictWithheld and derives for a result that lacks the field', () => {
		const { verdict: _drop, ...legacy } = buildCheckResult('spf', [createFinding('spf', 'SPF valid', 'info', 'ok')]);
		expect(deriveCheckVerdict(legacy)).toBe('clean');
		expect(deriveCheckVerdict({ ...legacy, verdictWithheld: true })).toBe('not_assessed');
	});
});
