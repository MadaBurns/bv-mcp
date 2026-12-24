// SPDX-License-Identifier: BUSL-1.1

/**
 * Issue #639 — `check_dane` collapsed the three states this codebase treats separately.
 *
 * - NOT APPLICABLE — the MX lookup SUCCEEDED and found no usable MX. Info, score 100.
 * - INCONCLUSIVE   — the MX lookup could not be made (threw, or SERVFAIL/REFUSED).
 *                    checkDANE THROWS; the caller renders `checkStatus: 'error'`.
 * - MISSING        — mail-accepting domain publishing no TLSA. Medium, score 85.
 *
 * Two conflations are pinned here:
 *
 * 1. A DoH SERVFAIL/REFUSED arrives as HTTP 200 with an EMPTY answer set, so nothing
 *    throws and the `DNSQueryFunction` (`string[]`) projection makes it identical to a
 *    genuine NODATA. The check read that as "no inbound mail → not applicable" and
 *    awarded a perfect 100 — fabricating a measurement it never made.
 * 2. A THROWN MX query was swallowed into a `low` finding scoring 95 (and `passed`), so
 *    a DANE measurement failure could never be excluded from scoring as transient.
 *
 * The scoring block at the end is the blast-radius proof the fix was accepted on: a
 * cleanly-resolving domain's score must be BYTE-IDENTICAL, and only the failure paths
 * may move.
 */

import { assert, describe, it, expect } from 'vitest';
import { checkDANE } from '../../checks/check-dane';
import { computeScanScore, getProfileWeights, type DomainContext } from '../../scoring';
import type { CheckResult, DNSQueryFunction, RawDNSQueryFunction } from '../../types';

/** DoH rcodes. */
const NOERROR = 0;
const SERVFAIL = 2;
const NXDOMAIN = 3;
const REFUSED = 5;

/**
 * A resolver whose MX answer is empty. `TLSA` likewise. Mirrors what
 * `queryDnsRecords` hands the check for NODATA *and* for SERVFAIL — the whole point
 * being that the two are indistinguishable at this seam.
 */
const emptyDNS: DNSQueryFunction = async () => [];

/** Records the raw probes the check issues, so the extra-subrequest cost can be pinned. */
function recordingRaw(response: Record<string, unknown>): { raw: RawDNSQueryFunction; calls: Array<{ name: string; type: string }> } {
	const calls: Array<{ name: string; type: string }> = [];
	const raw: RawDNSQueryFunction = async (name, recordType) => {
		calls.push({ name, type: recordType });
		return response;
	};
	return { raw, calls };
}

describe('checkDANE — NOT APPLICABLE (measured: the domain accepts no mail)', () => {
	it('reports not-applicable at score 100 when the MX lookup succeeds with no records', async () => {
		const { raw } = recordingRaw({ Status: NOERROR });
		const result = await checkDANE('example.com', emptyDNS, { rawQueryDNS: raw });
		expect(result.score).toBe(100);
		expect(result.findings.map((f) => f.title)).toEqual(['SMTP DANE not applicable (no inbound mail)']);
		expect(result.findings[0].severity).toBe('info');
	});

	it('treats an RFC 7505 null MX the same way', async () => {
		const nullMx: DNSQueryFunction = async (_name, type) => (type === 'MX' ? ['0 .'] : []);
		const { raw } = recordingRaw({ Status: NOERROR });
		const result = await checkDANE('example.com', nullMx, { rawQueryDNS: raw });
		expect(result.score).toBe(100);
		expect(result.findings[0].title).toBe('SMTP DANE not applicable (no inbound mail)');
	});

	it('treats NXDOMAIN as a measurement — a name that does not exist accepts no mail', async () => {
		const { raw } = recordingRaw({ Status: NXDOMAIN });
		const result = await checkDANE('nope.example.com', emptyDNS, { rawQueryDNS: raw });
		expect(result.score).toBe(100);
		expect(result.findings[0].title).toBe('SMTP DANE not applicable (no inbound mail)');
	});

	it('degrades to the prior behaviour when the caller supplies no raw rcode channel', async () => {
		// Nothing to corroborate against — abstaining here would punish every library
		// consumer that only passes a DNSQueryFunction. The Worker always passes one.
		const result = await checkDANE('example.com', emptyDNS);
		expect(result.score).toBe(100);
		expect(result.findings[0].title).toBe('SMTP DANE not applicable (no inbound mail)');
	});
});

describe('checkDANE — INCONCLUSIVE (the measurement could not be made)', () => {
	it('THROWS rather than claiming not-applicable when the resolver returns SERVFAIL', async () => {
		const { raw } = recordingRaw({ Status: SERVFAIL });
		await expect(checkDANE('broken.example', emptyDNS, { rawQueryDNS: raw })).rejects.toThrow(/SERVFAIL/);
	});

	it('THROWS on REFUSED', async () => {
		const { raw } = recordingRaw({ Status: REFUSED });
		await expect(checkDANE('refused.example', emptyDNS, { rawQueryDNS: raw })).rejects.toThrow(/REFUSED/);
	});

	it('THROWS when the corroborating probe itself fails', async () => {
		const throwingRaw: RawDNSQueryFunction = async () => {
			throw new Error('transient resolver failure');
		};
		await expect(checkDANE('example.com', emptyDNS, { rawQueryDNS: throwingRaw })).rejects.toThrow(/could not be determined/);
	});

	it('THROWS when the MX query itself throws, instead of scoring 95 (defect 2)', async () => {
		const throwingDNS: DNSQueryFunction = async () => {
			throw new Error('DNS query failed: transient resolver failure');
		};
		const { raw } = recordingRaw({ Status: NOERROR });
		await expect(checkDANE('example.com', throwingDNS, { rawQueryDNS: raw })).rejects.toThrow(/DNS query failed/);
	});

	it('surfaces a message the error-sanitiser allowlist preserves (prefix "DNS query")', async () => {
		const { raw } = recordingRaw({ Status: SERVFAIL });
		await expect(checkDANE('broken.example', emptyDNS, { rawQueryDNS: raw })).rejects.toThrow(/^DNS query /);
	});
});

describe('checkDANE — INCONCLUSIVE when every TLSA lookup failed (SQ-279 item 3)', () => {
	/** Two mail hosts; `tlsa` decides what each `_25._tcp.<host>` lookup does. */
	function mailHosts(tlsa: (name: string) => { records?: string[]; rcode?: number; throws?: boolean }): DNSQueryFunction {
		const answer = (name: string, type: string) => {
			if (type === 'MX') return { records: ['10 mx1.example.com.', '20 mx2.example.com.'], rcode: NOERROR };
			if (type === 'TLSA') {
				const t = tlsa(name);
				if (t.throws) throw new Error('DNS query failed: timeout');
				return { records: t.records ?? [], rcode: t.rcode ?? NOERROR };
			}
			return { records: [], rcode: NOERROR };
		};
		const queryDNS = (async (name: string, type: string) => answer(name, type).records) as DNSQueryFunction;
		queryDNS.withRcode = async (name: string, type: string) => answer(name, type);
		return queryDNS;
	}

	it('THROWS (inconclusive) instead of "No DANE TLSA for MX servers" when every TLSA lookup throws', async () => {
		const queryDNS = mailHosts(() => ({ throws: true }));
		const { raw } = recordingRaw({ AD: false, Status: NOERROR });
		await expect(checkDANE('example.com', queryDNS, { rawQueryDNS: raw })).rejects.toThrow(/^DNS query /);
	});

	it('THROWS (inconclusive) when every TLSA lookup answers SERVFAIL', async () => {
		const queryDNS = mailHosts(() => ({ rcode: SERVFAIL }));
		const { raw } = recordingRaw({ AD: false, Status: NOERROR });
		await expect(checkDANE('example.com', queryDNS, { rawQueryDNS: raw })).rejects.toThrow(/^DNS query /);
	});

	it('still grades the medium gap when the TLSA lookups were MEASURED absent (NOERROR / NXDOMAIN)', async () => {
		const queryDNS = mailHosts((name) => (name.includes('mx1') ? { rcode: NOERROR } : { rcode: NXDOMAIN }));
		const { raw } = recordingRaw({ AD: false, Status: NOERROR });
		const result = await checkDANE('example.com', queryDNS, { rawQueryDNS: raw });
		expect(result.findings.map((f) => f.title)).toEqual(['No DANE TLSA for MX servers']);
	});

	it('still grades the medium gap when only SOME hosts failed and the rest were measured absent', async () => {
		const queryDNS = mailHosts((name) => (name.includes('mx1') ? { throws: true } : { rcode: NOERROR }));
		const { raw } = recordingRaw({ AD: false, Status: NOERROR });
		const result = await checkDANE('example.com', queryDNS, { rawQueryDNS: raw });
		// The gap is graded as before, with a note that one host was not read.
		expect(result.findings.map((f) => f.title)).toEqual(['Some mail servers could not be checked for DANE', 'No DANE TLSA for MX servers']);
		expect(result.score).toBe(85);
		expect(result.partial).toBe(true);
	});
});

describe('checkDANE — MISSING (measured, control absent) and the clean path', () => {
	/** Mail-accepting domain publishing no TLSA. */
	const mailDNS: DNSQueryFunction = async (_name, type) => (type === 'MX' ? ['10 mail.example.com.'] : []);

	it('still grades a mail-accepting domain with no TLSA as a medium gap at 85', async () => {
		const { raw } = recordingRaw({ AD: false, Status: NOERROR });
		const result = await checkDANE('example.com', mailDNS, { rawQueryDNS: raw });
		expect(result.score).toBe(85);
		expect(result.findings.map((f) => f.title)).toEqual(['No DANE TLSA for MX servers']);
	});

	it('issues NO corroborating MX probe when real MX hosts exist (no extra subrequest on the happy path)', async () => {
		const { raw, calls } = recordingRaw({ AD: false, Status: NOERROR });
		await checkDANE('example.com', mailDNS, { rawQueryDNS: raw });
		// Only the per-host RFC 7672 AD-flag probe, never a second MX lookup.
		expect(calls).toEqual([{ name: 'mail.example.com', type: 'A' }]);
	});

	it('issues exactly ONE corroborating MX probe on the no-MX branch', async () => {
		const { raw, calls } = recordingRaw({ Status: NOERROR });
		await checkDANE('example.com', emptyDNS, { rawQueryDNS: raw });
		expect(calls).toEqual([{ name: 'example.com', type: 'MX' }]);
	});
});

describe('#639 blast radius — scoring moves ONLY on the failure paths', () => {
	const mk = (category: string, score: number, extra: Record<string, unknown> = {}) =>
		({ category, score, passed: score >= 50, findings: [], checkStatus: 'completed', ...extra }) as unknown as CheckResult;

	/** A representative non-mail roster, matching what scan_domain submits. */
	function roster(dane: CheckResult | null): CheckResult[] {
		const base = [
			mk('spf', 100),
			mk('dmarc', 100),
			mk('dkim', 100),
			mk('dnssec', 60),
			mk('ssl', 90),
			mk('mta_sts', 85),
			mk('ns', 100),
			mk('caa', 80),
			mk('bimi', 0, { missingControl: true }),
			mk('tlsrpt', 85),
			mk('subdomain_takeover', 100),
			mk('http_security', 70),
			mk('mx', 0, { missingControl: true, controlPresent: false }),
			mk('dane_https', 90),
			mk('svcb_https', 90),
			mk('subdomailing', 100),
			mk('dnskey_strength', 0),
			mk('ptr', 100),
		];
		return dane ? [...base, dane] : base;
	}

	// Isolate former-hardening applicability: the historical fixture gave core/protective zero
	// weight. Since scoring model 2.0.0 dane/tlsrpt are protective, so they get explicit weight 1
	// each (the profile tables weigh them 0 outside the mail profiles) and everything else stays 0.
	const weights = structuredClone(getProfileWeights('non_mail'));
	for (const weight of Object.values(weights)) weight.importance = 0;
	weights.dane.importance = 1;
	weights.tlsrpt.importance = 1;
	const ctx: DomainContext = { profile: 'non_mail', signals: [], weights, detectedProvider: null };

	it('leaves a cleanly-resolving non-mail domain BYTE-IDENTICAL (the not-applicable path still scores 100)', () => {
		// This is the assertion the fix was accepted on: nothing about a domain whose DNS
		// answered may move. DANE is a weighted protective control since model 2.0.0:
		// core 75 + protective 25 * (dane 100 + tlsrpt 85) / 200 = 98.1 -> 98 (was 96 under the
		// binary hardening tier).
		const before = computeScanScore(roster(mk('dane', 100)), ctx);
		expect(before.overall).toBe(98);
		expect(before.categoryScores.dane).toBe(100);
	});

	it('excludes an INCONCLUSIVE dane from the protective denominator rather than scoring it', () => {
		// The buildDnsErrorResult shape the wrapper now returns for a SERVFAIL / thrown
		// lookup. The engine files `checkStatus: 'error'` as a transient failure, which
		// drops the category from BOTH numerator and denominator (renormalised), and the
		// category is reported n/a rather than zeroed. Here the surviving tlsrpt (85) is the
		// whole protective tier: 75 + 25 * 0.85 = 96.25 -> 96 against 98 with dane at 100.
		const errored = mk('dane', 0, { passed: false, checkStatus: 'error', partial: true });
		const after = computeScanScore(roster(errored), ctx);
		const before = computeScanScore(roster(mk('dane', 100)), ctx);
		assert(typeof before.overall === 'number');
		assert(typeof after.overall === 'number');
		expect(after.overall).toBeLessThan(before.overall);
		expect(before.overall - after.overall).toBeLessThanOrEqual(2);
		expect(after.categoryScores.dane).toBeUndefined();
	});

	it('scores the same whether an inconclusive dane is submitted or absent (no phantom 100)', () => {
		const errored = mk('dane', 0, { passed: false, checkStatus: 'error', partial: true });
		expect(computeScanScore(roster(errored), ctx).overall).toBe(computeScanScore(roster(null), ctx).overall);
	});
});
