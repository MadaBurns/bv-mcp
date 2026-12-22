// SPDX-License-Identifier: BUSL-1.1

/**
 * Text from a scanned domain must be parsed in linear time. Each input below took seconds with the
 * regex it replaced; the limit is far above a linear read and far below a quadratic one.
 */
import { describe, expect, it } from 'vitest';
import { evaluateCsp } from '../../checks/csp-evaluator';
import { isValidDmarcUri } from '../../checks/dmarc-utils';
import { extractHtmlRefs } from '../../checks/html-refs';
import { isMailAddress } from '../../checks/mail-address';
import { parseTlsRptRua } from '../../checks/tls-rpt-utils';

const LIMIT_MS = 1_000;

function elapsed(run: () => unknown): number {
	const start = performance.now();
	run();
	return performance.now() - start;
}

const srcset = (value: string) => extractHtmlRefs(`<img srcset="${value}">`, 'https://example.com/').passive.map((ref) => ref.url);

describe('hostile input stays cheap', () => {
	it.each([
		['srcset commas', () => srcset(`x${','.repeat(120_000)}x`)],
		['srcset spaces', () => srcset(`x,${' '.repeat(120_000)}`)],
		['DMARC rua dots', () => isValidDmarcUri(`mailto:a@a${'.'.repeat(120_000)}@`)],
		['TLS-RPT rua dots', () => parseTlsRptRua(`v=TLSRPTv1; rua=mailto:a@a${'.'.repeat(120_000)}@`)],
		[
			'unknown CSP directives',
			() => evaluateCsp(Array.from({ length: 60_000 }, (_, i) => `script-${i.toString(36)}`).join(';'), { delivery: 'meta' }),
		],
	])('%s', (_label, run) => {
		expect(elapsed(run)).toBeLessThan(LIMIT_MS);
	});
});

describe('replacement parsers keep the old result', () => {
	it('isMailAddress matches the regex it replaced on every short string', () => {
		const old = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
		let strings = [''];
		for (let length = 1; length <= 7; length++) {
			strings = strings.flatMap((prefix) => ['a', '@', '.', ' '].map((char) => prefix + char));
			expect(strings.filter((value) => isMailAddress(value) !== old.test(value))).toEqual([]);
		}
	});

	it('srcset candidates are unchanged', () => {
		expect(srcset(' /a.jpg 1x, /w_400,c_fill/b.jpg 2x,/c.jpg,, /d.jpg')).toEqual([
			'https://example.com/a.jpg',
			'https://example.com/w_400,c_fill/b.jpg',
			'https://example.com/c.jpg',
			'https://example.com/d.jpg',
		]);
	});

	it('a misspelled CSP directive still gets its hint', () => {
		const [found] = evaluateCsp("script-scr 'self'").filter((entry) => entry.rule === 'unknown-directive');
		expect(found?.detail).toContain('Did you mean "script-src"?');
	});
});
