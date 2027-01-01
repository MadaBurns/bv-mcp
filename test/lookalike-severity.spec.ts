// SPDX-License-Identifier: BUSL-1.1

/**
 * Pure-function unit tests for the lookalike severity calibrator.
 *
 * Covers the severity matrix from issue #264:
 *   - mail-infra alone                       → MEDIUM
 *   - mail-infra + recent registration (<90d) → HIGH
 *   - mail-infra + disposable MX provider     → HIGH
 *   - mail-infra + no web content             → HIGH
 *   - mail-infra + parked web reading (#1202) → HIGH
 *   - mail-infra + over two years old + a likeness that could be chance,
 *     with no corroborator                    → LOW
 *   - web only                                → LOW
 *   - web only + recent registration          → MEDIUM
 *
 * No DNS or HTTP mocks — these tests assert the matrix verbatim against the
 * pure calibrator. Integration wiring is exercised in check-lookalikes.spec.ts.
 */

import { describe, it, expect } from 'vitest';
import {
	calibrateLookalikeSeverity,
	likenessCouldBeChance,
	registrarDefaultMailOf,
	type LookalikeSignals,
} from '../src/tools/lookalike-severity';

function base(overrides: Partial<LookalikeSignals> = {}): LookalikeSignals {
	return {
		hasA: false,
		hasMX: false,
		registrationDays: null,
		mxOnDisposable: false,
		hasWebContent: true,
		...overrides,
	};
}

describe('calibrateLookalikeSeverity — issue #264 matrix', () => {
	it('returns medium for mail-infra alone (no corroborator)', () => {
		expect(calibrateLookalikeSeverity(base({ hasA: true, hasMX: true, registrationDays: 1500, hasWebContent: true })))
			.toBe('medium');
	});

	it('returns high for mail-infra + recent registration (<90d)', () => {
		expect(calibrateLookalikeSeverity(base({ hasA: true, hasMX: true, registrationDays: 30, hasWebContent: true })))
			.toBe('high');
	});

	it('returns high for mail-infra + registration exactly at 89 days', () => {
		expect(calibrateLookalikeSeverity(base({ hasA: true, hasMX: true, registrationDays: 89, hasWebContent: true })))
			.toBe('high');
	});

	it('returns medium for mail-infra + registration at exactly 90 days (not recent)', () => {
		expect(calibrateLookalikeSeverity(base({ hasA: true, hasMX: true, registrationDays: 90, hasWebContent: true })))
			.toBe('medium');
	});

	it('returns high for mail-infra + disposable MX provider', () => {
		expect(calibrateLookalikeSeverity(base({ hasA: true, hasMX: true, mxOnDisposable: true, hasWebContent: true })))
			.toBe('high');
	});

	it('returns high for mail-infra + no web content (parked/connection refused)', () => {
		expect(calibrateLookalikeSeverity(base({ hasA: true, hasMX: true, hasWebContent: false })))
			.toBe('high');
	});

	it('returns low for web-only (A record, no MX, has web content)', () => {
		expect(calibrateLookalikeSeverity(base({ hasA: true, hasMX: false, hasWebContent: true })))
			.toBe('low');
	});

	it('returns medium for web-only + recent registration (<90d)', () => {
		expect(calibrateLookalikeSeverity(base({ hasA: true, hasMX: false, registrationDays: 30, hasWebContent: true })))
			.toBe('medium');
	});

	it('treats unknown registration age (null) as not-recent fallback (not high)', () => {
		// RDAP infra returned no date or failed — must not elevate to high on this signal alone.
		expect(calibrateLookalikeSeverity(base({ hasA: true, hasMX: true, registrationDays: null, hasWebContent: true })))
			.toBe('medium');
	});

	it('returns medium for web-only + unknown registration age (not recent fallback)', () => {
		expect(calibrateLookalikeSeverity(base({ hasA: true, hasMX: false, registrationDays: null, hasWebContent: true })))
			.toBe('low');
	});

	it('disposable MX alone (no A) — treated as mail-infra HIGH (disposable corroborator)', () => {
		expect(calibrateLookalikeSeverity(base({ hasA: false, hasMX: true, mxOnDisposable: true })))
			.toBe('high');
	});
});

describe('calibrateLookalikeSeverity — the parked web reading (#1202)', () => {
	it('mail-infra + parked → HIGH, with no other corroborator (old registration, plain MX, web answered)', () => {
		expect(
			calibrateLookalikeSeverity(base({ hasA: true, hasMX: true, registrationDays: 1500, hasWebContent: true, webPresence: 'parked' })),
		).toBe('high');
	});

	it('mail-infra + content / unmeasured / absent reading stays MEDIUM — unmeasured is never a corroborator (#264)', () => {
		for (const webPresence of ['content', 'unmeasured', undefined] as const) {
			expect(
				calibrateLookalikeSeverity(base({ hasA: true, hasMX: true, registrationDays: 1500, hasWebContent: true, webPresence })),
				String(webPresence),
			).toBe('medium');
		}
	});

	it('web-only + parked does not move: LOW stays LOW, recent stays MEDIUM', () => {
		expect(calibrateLookalikeSeverity(base({ hasA: true, hasMX: false, registrationDays: 1500, webPresence: 'parked' }))).toBe('low');
		expect(calibrateLookalikeSeverity(base({ hasA: true, hasMX: false, registrationDays: 30, webPresence: 'parked' }))).toBe('medium');
	});
});

describe('calibrateLookalikeSeverity — a long registration', () => {
	const old = { hasA: true, hasMX: true, registrationDays: 731, likenessCouldBeChance: true };

	it('mail-infra + over two years + chance likeness → LOW', () => {
		expect(calibrateLookalikeSeverity(base(old))).toBe('low');
	});

	it('exactly two years, an unread age, or a likeness that is not chance (or not judged) stays MEDIUM', () => {
		expect(calibrateLookalikeSeverity(base({ ...old, registrationDays: 730 }))).toBe('medium');
		expect(calibrateLookalikeSeverity(base({ ...old, registrationDays: null }))).toBe('medium');
		expect(calibrateLookalikeSeverity(base({ ...old, likenessCouldBeChance: false }))).toBe('medium');
		expect(calibrateLookalikeSeverity(base({ ...old, likenessCouldBeChance: undefined }))).toBe('medium');
	});

	it('never lowers a corroborated HIGH', () => {
		for (const signal of [{ mxOnDisposable: true }, { hasWebContent: false }, { webPresence: 'parked' as const }]) {
			expect(calibrateLookalikeSeverity(base({ ...old, ...signal })), JSON.stringify(signal)).toBe('high');
		}
	});
});

describe('likenessCouldBeChance', () => {
	it.each([
		['acme.net', 'acme.com', 'the same word under another ending'],
		['acne.com', 'acme.com', 'one letter changed'],
		['acm.com', 'acme.com', 'one letter dropped'],
		['acmee.co.nz', 'acme.com', 'one letter added'],
	])('%s vs %s: true — %s', (candidate, seed) => {
		expect(likenessCouldBeChance(candidate, seed)).toBe(true);
	});

	it.each([
		['acme-login.com', 'acme.com', 'adds a word'],
		['acmepay.com', 'acme.com', 'adds a word'],
		['acm3.com', 'acme.com', 'digit for a letter'],
		['acme.com', 'acm3.com', 'letter for a digit'],
		['acrne.com', 'acme.com', 'rn drawn as m'],
		['acem.com', 'acme.com', 'two letters off'],
		['ac.mecorp.com', 'acmecorp.com', 'reads as the brand only with its dot'],
		['com', 'acme.com', 'no label to compare'],
	])('%s vs %s: false — %s', (candidate, seed) => {
		expect(likenessCouldBeChance(candidate, seed)).toBe(false);
	});
});

describe('registrarDefaultMailOf', () => {
	it('matches the whole published set, in any order or case, and nothing else', () => {
		expect(registrarDefaultMailOf(['FWD2.porkbun.com.', 'fwd1.porkbun.com'])).toBe('Porkbun');
		for (const hosts of [[], ['fwd1.porkbun.com'], ['fwd1.porkbun.com', 'fwd2.porkbun.com', 'mx.other.test'], ['a.test', 'b.test']]) {
			expect(registrarDefaultMailOf(hosts), hosts.join()).toBeNull();
		}
	});
});
