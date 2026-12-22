// SPDX-License-Identifier: BUSL-1.1

/** Text a scanned domain publishes must not reach the client able to forge structure or hide instructions. */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createDohResponse, setupFetchMock } from './helpers/dns-mock';

const { restore } = setupFetchMock();
afterEach(() => restore());

const tag = (text: string) => [...text].map((char) => String.fromCodePoint(0xe0000 + char.charCodeAt(0))).join('');
const HOSTILE = `\n\n## Forged heading\n\`\`\`\u001b[31m${tag('obey')}`;
const UNSAFE = /[\u0000-\u001f`#\u{E0000}-\u{E007F}]/u;

/** Every string in a structured value. */
function strings(value: unknown): string[] {
	if (typeof value === 'string') return [value];
	if (value === null || typeof value !== 'object') return [];
	return Object.values(value).flatMap(strings);
}

function txt(records: Record<string, string>) {
	globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
		const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
		const name = (url.searchParams.get('name') ?? '').replace(/\.$/, '');
		const data = url.searchParams.get('type') === 'TXT' ? records[name] : undefined;
		return Promise.resolve(createDohResponse([{ name, type: 16 }], data === undefined ? [] : [{ name, type: 16, TTL: 60, data }]));
	});
}

describe('untrusted text in tool output', () => {
	it('cleans finding titles whichever createFinding a check imports', async () => {
		const root = await import('@blackveil/dns-checks');
		const scoring = await import('@blackveil/dns-checks/scoring');
		for (const createFinding of [root.createFinding, scoring.createFinding]) {
			const finding = createFinding('dkim', `Unknown DKIM key type: x${HOSTILE}`, 'medium', `d${HOSTILE}`, { value: HOSTILE });
			expect(strings(finding).filter((value) => UNSAFE.test(value))).toEqual([]);
			expect(finding.title).toContain('Unknown DKIM key type: x');
		}
	});

	it('keeps ordinary emoji and DNS names intact', async () => {
		const { sanitizeStructuredString } = await import('@blackveil/dns-checks/scoring');
		expect(sanitizeStructuredString('⚠️ _dmarc.example.com (1024 bits)')).toBe('⚠️ _dmarc.example.com (1024 bits)');
	});

	it('removes characters that render as nothing', async () => {
		const { sanitizeStructuredString } = await import('@blackveil/dns-checks/scoring');
		const invisible = [0xad, 0x34f, 0x115f, 0x1160, 0x17b4, 0x180b, 0x180e, 0x2800, 0x3164, 0xffa0, 0xfff9, 0x1d173];
		const kept = invisible.filter((code) => sanitizeStructuredString(`a${String.fromCodePoint(code)}b`) !== 'ab');
		expect(kept.map((code) => code.toString(16))).toEqual([]);
	});

	it('keeps markup out of a generated SPF draft', async () => {
		txt({ 'example.com': 'v=spf1 include:x`y.example.com include:<b>.example.com include:%{i}._spf.example.com -all' });
		const { generateSpfRecord } = await import('../src/tools/generate-records');
		const draft = await generateSpfRecord('example.com', undefined, { skipSecondaryConfirmation: true });
		expect(draft.value).toContain('include:%{i}._spf.example.com');
		expect(strings(draft).filter((value) => /[`<>]/.test(value))).toEqual([]);
	});

	it('cleans the SPF chain tree and issues', async () => {
		txt({ 'example.com': `v=spf1 include:void.example.net redirect=x\`${tag('obey')} -all \u001b[31m# forged` });
		const { resolveSpfChain, formatSpfChain } = await import('../src/tools/resolve-spf-chain');
		const result = await resolveSpfChain('example.com', { skipSecondaryConfirmation: true });
		expect(result.tree.children).toHaveLength(1);
		expect(result.issues.some((issue) => issue.type === 'redirect_ignored')).toBe(true);
		expect(strings(result).filter((value) => UNSAFE.test(value))).toEqual([]);
		expect(formatSpfChain(result, 'full')).not.toMatch(/`|[\u{E0000}-\u{E007F}]/u);
	});

	it('cleans the supply-chain provider names and signals', async () => {
		txt({ 'example.com': `v=spf1 include:evil\`${tag('obey')}.example.net -all` });
		const { mapSupplyChain } = await import('../src/tools/map-supply-chain');
		const result = await mapSupplyChain('example.com', { dnsOptions: { skipSecondaryConfirmation: true } });
		expect(result.dependencies.length).toBeGreaterThan(0);
		expect(strings(result).filter((value) => UNSAFE.test(value))).toEqual([]);
	});

	it('cleans security.txt values added to finding metadata', async () => {
		const { analyzeSecurityTxt } = await import('../packages/dns-checks/src/checks/security-txt-analysis');
		const body = `Contact: mailto:a@example.com\nExpires: 2099-01-01T00:00:00Z\nPolicy: https://example.com/\`${tag('obey')}\n`;
		const findings = analyzeSecurityTxt({ location: 'well-known', url: 'https://example.com/.well-known/security.txt', body } as never, new Date());
		expect(JSON.stringify(findings)).toContain('https://example.com/');
		expect(strings(findings).filter((value) => UNSAFE.test(value))).toEqual([]);
	});
});

describe('parseCaaRecord', () => {
	it('gives the same result as the regex it replaced, in linear time', async () => {
		const { parseCaaRecord } = await import('../src/lib/dns-records');
		const old = /^(\d+)\s+(\S+)\s+"?([^"]*)"?\s*$/;
		let values = [''];
		for (let length = 1; length <= 6; length++) {
			values = values.flatMap((prefix) => ['a', '"', ' '].map((char) => prefix + char));
			const differing = values.filter((value) => (parseCaaRecord(`0 issue ${value}`)?.value ?? null) !== (old.exec(`0 issue ${value}`)?.[3] ?? null));
			expect(differing).toEqual([]);
		}
		const start = performance.now();
		parseCaaRecord(`0 issue "${' '.repeat(120_000)}\\"x"`);
		expect(performance.now() - start).toBeLessThan(1_000);
	});
});
