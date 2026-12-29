import { describe, expect, it, vi } from 'vitest';
import { formatCheckResult } from '../src/handlers/tool-formatters';
import { buildCheckResult, createFinding, deriveCheckVerdict } from '../src/lib/scoring';
import type { CheckResult } from '../src/lib/scoring';
import { buildNonResolvingCheckResult } from '../src/lib/apex-resolution';
import { buildDnsErrorResult } from '../src/lib/dns-error-result';
import { markUnmeasured } from '../src/lib/unmeasured-result';
import { runCheckRetry, safeCheck } from '../src/tools/scan/check-retry';
import type { CheckCategory } from '../src/lib/scoring';

/**
 * A result that could not be measured must carry the `not_assessed` verdict in the STORED field
 * (what a JSON consumer reads) and in the rendered headline, whichever builder produced it. The
 * builders spread `buildCheckResult` and then override `checkStatus`, so a verdict stamped inside
 * `buildCheckResult` is stale unless it is derived again after the override.
 */
function expectNotAssessed(result: CheckResult): void {
	expect(result.verdict).toBe('not_assessed');
	const [title, verdictLine] = formatCheckResult(result).split('\n');
	expect(title).toMatch(/^## /);
	expect(verdictLine).toBe('**Verdict:** Not assessed');
}

describe('verdict on results that could not be measured', () => {
	it('positive control: two high findings give verdict findings', () => {
		const result = buildCheckResult('subdomain_takeover', [
			createFinding('subdomain_takeover', 'Dangling alias one', 'high', 'detail'),
			createFinding('subdomain_takeover', 'Dangling alias two', 'high', 'detail'),
		]);
		expect(result.verdict).toBe('findings');
		expect(formatCheckResult(result).split('\n')[1]).toBe('**Verdict:** Findings');
	});

	it('non-resolving domain', () => {
		expectNotAssessed(buildNonResolvingCheckResult('spf', 'does-not-exist.example'));
	});

	it('DNS error carrying a high finding', () => {
		const result = buildDnsErrorResult('dmarc', 'DMARC', new Error('DNS query failed'));
		expect(result.findings[0].severity).toBe('high');
		expectNotAssessed(result);
	});

	it('markUnmeasured with the verdict withheld', () => {
		const measuredLooking = buildCheckResult('lookalikes', [createFinding('lookalikes', 'Binding absent', 'info', 'unavailable', { unprovisioned: true })]);
		expect(measuredLooking.verdict).toBe('clean'); // the stale stamp markUnmeasured must correct
		const withheld = markUnmeasured(measuredLooking);
		expect(withheld.verdictWithheld).toBe(true);
		expectNotAssessed(withheld);
	});

	it('safeCheck when the check throws', async () => {
		const result = await safeCheck(
			'spf',
			async () => {
				throw new Error('Connection reset');
			},
			1000,
		);
		expect(result.checkStatus).toBe('error');
		expectNotAssessed(result);
	});

	it('safeCheck when the check times out', async () => {
		const result = await safeCheck('spf', () => new Promise<CheckResult>(() => undefined), 20);
		expect(result.checkStatus).toBe('timeout');
		expectNotAssessed(result);
	});

	it('runCheckRetry on an unsupported category', async () => {
		vi.useFakeTimers();
		try {
			const result = await runCheckRetry('not_a_real_category' as CheckCategory, 'example.com', {} as never, 1000);
			expect(result.checkStatus).toBe('error');
			expect(deriveCheckVerdict(result)).toBe('not_assessed');
			expectNotAssessed(result);
			expect(vi.getTimerCount()).toBe(0);
		} finally {
			vi.useRealTimers();
		}
	});

	it('the rendered headline ignores a stale stored verdict', () => {
		const stale: CheckResult = {
			...buildCheckResult('spf', []),
			checkStatus: 'error',
			passed: false,
			score: 0,
			verdict: 'clean',
		};
		expect(formatCheckResult(stale).split('\n')[1]).toBe('**Verdict:** Not assessed');
	});
});
