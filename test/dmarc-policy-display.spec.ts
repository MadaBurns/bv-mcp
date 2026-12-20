// SPDX-License-Identifier: BUSL-1.1

import { afterEach, describe, expect, it, vi } from 'vitest';
import { formatCheckResult } from '../src/handlers/tool-formatters';
import { checkDmarc } from '../src/tools/check-dmarc';
import { createDohResponse } from './helpers/dns-mock';

afterEach(() => vi.unstubAllGlobals());

async function observe(records: string[], domain = 'example.com') {
	vi.stubGlobal('fetch', vi.fn(async (input: Request | URL | string) => {
		const name = new URL(input instanceof Request ? input.url : input).searchParams.get('name') ?? '';
		const values = name === '_dmarc.example.com' ? records : [];
		return createDohResponse([{ name, type: 16 }], values.map((value) => ({ name, type: 16, TTL: 60, data: `"${value}"` })));
	}));
	return checkDmarc(domain);
}

describe.each(['compact', 'full'] as const)('DMARC policy display (%s)', (format) => {
	it('reports a published policy even when a reporting finding replaces the clean finding', async () => {
		const result = await observe(['v=DMARC1; p=reject; sp=reject']);
		const before = structuredClone(result);
		const text = formatCheckResult(result, format);
		expect(text).toContain('No aggregate reporting');
		expect(text).toContain('**DMARC policy:** p=reject');
		expect(result).toEqual(before);
	});

	it('does not contradict reject inheritance when the optional sp tag is absent', async () => {
		const result = await observe(['v=DMARC1; p=reject; rua=mailto:private@example.com']);
		const text = formatCheckResult(result, format);
		expect(text).toContain('Subdomains inherit the main policy ("reject")');
		expect(text).not.toMatch(/is subject to a weaker policy|escapes the parent policy|less protected than the parent/i);
	});

	it('keeps np=none separate from inherited reject for existing subdomains', async () => {
		const result = await observe(['v=DMARC1; p=reject; np=none; rua=mailto:private@example.com']);
		const text = formatCheckResult(result, format);
		expect(text).toContain('**DMARC policy:** p=reject');
		expect(text).toContain('Non-existent subdomains spoofable (np=none)');
		expect(text).not.toContain('is subject to a weaker policy than the parent domain');
	});

	it.each(['none', 'quarantine', 'reject'])('reports p=%s without copying raw metadata', async (policy) => {
		const result = await observe([`v=DMARC1; p=${policy}; rua=mailto:private@example.com`]);
		const text = formatCheckResult(result, format);
		expect(text).toContain(`**DMARC policy:** p=${policy}`);
		expect(text).not.toMatch(/v=DMARC1|private@example\.com/);
	});

	it.each([
		['v=DMARC1; p=reject; sp=none', 'sp=none'],
		['v=DMARC1; p=quarantine', 'p=quarantine'],
	])('labels inheritance for %s', async (record, expected) => {
		const result = await observe([record], 'mail.example.com');
		expect(formatCheckResult(result, format)).toContain(`**DMARC policy:** ${expected} (inherited from parent)`);
	});

	it('abstains on absent, multiple, missing or invalid policies', async () => {
		for (const records of [[], ['v=DMARC1; p=reject', 'v=DMARC1; p=none'], ['v=DMARC1; sp=none'], ['v=DMARC1; p=other']]) {
			expect(formatCheckResult(await observe(records), format)).not.toContain('**DMARC policy:**');
		}
		const invalid = await observe(['v=DMARC1; p=reject; sp=other'], 'mail.example.com');
		expect(formatCheckResult(invalid, format)).not.toContain('**DMARC policy:**');
	});

	it('does not infer a policy from legacy, unmeasured or malformed evidence', async () => {
		const result = await observe(['v=DMARC1; p=reject']);
		for (const patch of [
			{ metadata: undefined },
			{ metadata: { dmarcPolicy: 'reject' } },
			{ metadata: { ...result.metadata, dmarcPolicy: 'reject\n## forged' } },
			{ metadata: { dmarcInheritedFromParent: true, dmarcPolicy: 'reject' } },
			{ checkStatus: 'error' as const },
			{ verdictWithheld: true },
			{ recordPresent: false },
			{ category: 'spf' as const },
		]) {
			expect(formatCheckResult({ ...result, ...patch }, format)).not.toContain('**DMARC policy:**');
		}
	});
});
