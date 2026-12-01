// SPDX-License-Identifier: BUSL-1.1

import { describe, it, expect, vi } from 'vitest';
import { checkDNSSEC } from '../../checks/check-dnssec';
import type { DNSQueryFunction, RawDNSQueryFunction, ZoneContext } from '../../types';

function createMockDNS(records: Record<string, string[]>): DNSQueryFunction {
	return vi.fn(async (domain: string, _type: string) => {
		return records[domain] ?? [];
	});
}

describe('checkDNSSEC', () => {
	it('reports DNSSEC not enabled when no records found', async () => {
		const queryDNS = createMockDNS({});
		const rawQueryDNS: RawDNSQueryFunction = vi.fn(async () => ({ AD: false }));
		const result = await checkDNSSEC('example.com', queryDNS, { rawQueryDNS });
		expect(result.category).toBe('dnssec');
		expect(result.findings.some((f) => f.title === 'DNSSEC not enabled')).toBe(true);
		// NIST SP 800-81r3 / RFC 9364 (BCP 237): an unsigned PUBLIC zone is near-failing
		// (DNSSEC origin-auth is best current practice). Severity is `high` (triage /
		// distribution facing — it is one of several integrity controls, not a sole
		// baseline, so it does not warrant `critical`), but the SCORE penalty is decoupled
		// via `penaltyOverride: 40` → 100-40=60, the heavier proportionate deduction the
		// prior `critical` label carried. NOT a missing-control zero — DNSSEC stays a
		// weighted Core control the category still passes (60≥50).
		const absent = result.findings.find((f) => f.title === 'DNSSEC not enabled');
		expect(absent?.severity).toBe('high');
		expect(absent?.metadata?.penaltyOverride).toBe(40);
		expect(result.passed).toBe(true);
		expect(result.score).toBe(60);
		// Since scoring model 1.35.0 the "graded, never zeroed" decision is DECLARED rather than
		// implied by carefully-chosen words. `false` is a stronger statement than the `undefined`
		// this used to assert: it also forbids the prose leg from reaching this finding, so the
		// detail can be reworded (or translated) without moving the score.
		expect(absent?.metadata?.missingControl).toBe(false);
	});

	it('does not accept AD=true without DNSKEY and DS as a validated zone', async () => {
		const queryDNS = createMockDNS({});
		const rawQueryDNS: RawDNSQueryFunction = vi.fn(async () => ({ AD: true }));

		const result = await checkDNSSEC('example.com', queryDNS, { rawQueryDNS });

		expect(result.findings.some((f) => f.title === 'DNSSEC not enabled')).toBe(true);
		expect(result.findings.some((f) => f.title === 'DNSSEC enabled and validated')).toBe(false);
		expect(result.score).toBe(60);
		expect(result.recordPresent).toBe(false);
		expect(result.controlPresent).toBe(false);
	});

	it('reports an insecure island of trust when DNSKEY is present without a parent DS', async () => {
		// Return DNSKEY from first call, empty from second (DS)
		const mockDNS: DNSQueryFunction = vi.fn(async (_domain: string, type: string) => {
			if (type === 'DNSKEY') return ['257 3 13 base64key...'];
			return [];
		});
		const rawQueryDNS: RawDNSQueryFunction = vi.fn(async () => ({ AD: false }));
		const result = await checkDNSSEC('example.com', mockDNS, { rawQueryDNS });
		expect(result.findings.some((f) => f.title === 'DNSSEC island of trust')).toBe(true);
		expect(result.score).toBe(60);
		expect(result.findings.some((f) => f.metadata?.missingControl === true)).toBe(false);
	});

	it('does not declare a broken chain when the DS lookup itself failed', async () => {
		// A DS probe that THROWS leaves dsRecords empty — structurally identical to a
		// measured "parent holds no DS". Concluding a broken chain from it records an
		// unmeasured delegation as a confident deficiency, and because `dnssec` is a
		// critical category in every profile, the resulting missingControl zero caps
		// the WHOLE domain at 64. A genuinely signed zone must not be graded D by a
		// transient DNS timeout (#638 law: inconclusive + errorKind, never absence).
		const mockDNS: DNSQueryFunction = vi.fn(async (_domain: string, type: string) => {
			if (type === 'DNSKEY') return ['257 3 13 base64key...'];
			if (type === 'DS') throw new Error('DNS query timeout');
			return [];
		});
		const rawQueryDNS: RawDNSQueryFunction = vi.fn(async () => ({ AD: false }));
		const result = await checkDNSSEC('example.com', mockDNS, { rawQueryDNS });

		expect(result.findings.some((f) => f.title === 'DNSSEC island of trust')).toBe(false);
		expect(result.findings.some((f) => f.metadata?.missingControl === true)).toBe(false);
		// The repo's standard unmeasured contract: checkStatus 'error' EXCLUDES the
		// category from scoring, and `score: 0` + `checkStatus: 'error'` is exactly what
		// scan_domain's shouldRetry predicate requires to re-run the leg. `partial` keeps
		// the transient non-answer out of the 5-minute cache.
		expect(result.checkStatus).toBe('error');
		expect(result.score).toBe(0);
		expect(result.partial).toBe(true);
		// One leg was never read, so "is the control doing work" is undetermined —
		// `false` would be a definitive not-working observation.
		expect(result.controlPresent).toBeUndefined();
		const unmeasured = result.findings.find((f) => f.metadata?.inconclusive === true);
		expect(unmeasured).toBeDefined();
		expect(unmeasured!.metadata?.errorKind).toBe('dns_error');
	});

	it('does not declare a broken chain when the DNSKEY lookup itself failed', async () => {
		// Mirror image: DS resolves, the child DNSKEY probe throws. Same law.
		const mockDNS: DNSQueryFunction = vi.fn(async (_domain: string, type: string) => {
			if (type === 'DS') return ['12345 13 2 abcdef...'];
			if (type === 'DNSKEY') throw new Error('DNS query timeout');
			return [];
		});
		const rawQueryDNS: RawDNSQueryFunction = vi.fn(async () => ({ AD: true }));
		const result = await checkDNSSEC('example.com', mockDNS, { rawQueryDNS });

		expect(result.findings.some((f) => f.metadata?.missingControl === true)).toBe(false);
		expect(result.checkStatus).toBe('error');
		expect(result.score).toBe(0);
		expect(result.partial).toBe(true);
		expect(result.controlPresent).toBeUndefined();
		// Must NOT also print a confident affirmative for a chain whose DNSKEY was
		// never observed — the unmeasured return runs BEFORE the findings-empty fallback.
		expect(result.findings.some((f) => f.title === 'DNSSEC enabled and validated')).toBe(false);
	});

	it('reports a broken chain when AD=true and a parent DS exists without a child DNSKEY', async () => {
		const mockDNS: DNSQueryFunction = vi.fn(async (_domain: string, type: string) => {
			if (type === 'DS') return ['12345 13 2 abcdef...'];
			return [];
		});
		const rawQueryDNS: RawDNSQueryFunction = vi.fn(async () => ({ AD: true }));

		const result = await checkDNSSEC('example.com', mockDNS, { rawQueryDNS });

		expect(result.findings).toEqual(
			expect.arrayContaining([
				expect.objectContaining({
					title: 'DNSSEC chain of trust incomplete',
					severity: 'high',
					metadata: expect.objectContaining({ missingControl: true }),
				}),
			]),
		);
		expect(result.findings.some((f) => f.title === 'DNSSEC enabled and validated')).toBe(false);
		expect(result.score).toBe(0);
		expect(result.recordPresent).toBe(true);
		expect(result.controlPresent).toBe(false);
	});

	it('reports DNSSEC enabled and validated when all checks pass', async () => {
		const mockDNS: DNSQueryFunction = vi.fn(async (_domain: string, type: string) => {
			if (type === 'DNSKEY') return ['257 3 13 base64key...'];
			if (type === 'DS') return ['12345 13 2 abcdef...'];
			return [];
		});
		const rawQueryDNS: RawDNSQueryFunction = vi.fn(async () => ({ AD: true }));
		const result = await checkDNSSEC('example.com', mockDNS, { rawQueryDNS });
		expect(result.findings.some((f) => f.title.includes('Modern DNSSEC algorithm') || f.title === 'DNSSEC enabled and validated')).toBe(true);
	});

	it('flags deprecated algorithm', async () => {
		const mockDNS: DNSQueryFunction = vi.fn(async (_domain: string, type: string) => {
			if (type === 'DNSKEY') return ['257 3 5 base64key...'];
			if (type === 'DS') return ['12345 5 2 abcdef...'];
			return [];
		});
		const rawQueryDNS: RawDNSQueryFunction = vi.fn(async () => ({ AD: true }));
		const result = await checkDNSSEC('example.com', mockDNS, { rawQueryDNS });
		expect(result.findings.some((f) => f.title.includes('Deprecated DNSKEY algorithm'))).toBe(true);
	});

	describe('NSEC3PARAM lookup is skipped only for a zone with no DNSSEC material', () => {
		function recordingDNS(answers: Partial<Record<string, string[]>>): { queryDNS: DNSQueryFunction; types: string[] } {
			const types: string[] = [];
			const queryDNS: DNSQueryFunction = vi.fn(async (_domain: string, type: string) => {
				types.push(type);
				return answers[type] ?? [];
			});
			return { queryDNS, types };
		}

		it('does not send NSEC3PARAM when neither DNSKEY nor DS is published, and grades the zone as before', async () => {
			// Some parked-domain nameservers never answer NSEC3PARAM, so the lookup used to sit
			// until the scan deadline. With no DNSKEY and no DS the zone is unsigned and an
			// NSEC3PARAM answer cannot change the verdict.
			const { queryDNS, types } = recordingDNS({});
			const rawQueryDNS: RawDNSQueryFunction = vi.fn(async () => ({ AD: false }));

			const result = await checkDNSSEC('example.com', queryDNS, { rawQueryDNS });

			expect(types).toEqual(['DNSKEY', 'DS']);
			expect(result.findings.map((f) => f.title)).toEqual(['DNSSEC not enabled']);
			expect(result.score).toBe(60);
			expect(result.passed).toBe(true);
			expect(result.checkStatus).toBeUndefined();
			expect(result.recordPresent).toBe(false);
			expect(result.controlPresent).toBe(false);
		});

		it.each([
			{ failed: 'DNSKEY', leg: 'DNSKEY' },
			{ failed: 'DS', leg: 'DS' },
		])('does not send NSEC3PARAM when the $failed lookup throws and the other leg is empty, and still abstains', async ({ failed, leg }) => {
			// A failed leg leaves its record set empty too, so the zone shows no DNSSEC material and
			// NSEC3PARAM is skipped. The result is the same chain-unmeasured abstention as before the
			// skip: NSEC3PARAM can only add audit findings when it returns records.
			const types: string[] = [];
			const queryDNS: DNSQueryFunction = vi.fn(async (_domain: string, type: string) => {
				types.push(type);
				if (type === failed) throw new Error('DNS query timeout');
				return [];
			});
			const rawQueryDNS: RawDNSQueryFunction = vi.fn(async () => ({ AD: false }));

			const result = await checkDNSSEC('example.com', queryDNS, { rawQueryDNS });

			expect(types).toEqual(['DNSKEY', 'DS']);
			expect(result.findings.map((f) => f.title)).toEqual(['DNSSEC chain of trust not assessable']);
			expect(result.findings[0].detail).toContain(`The ${leg} lookup for example.com did not complete`);
			expect(result.findings[0].metadata).toMatchObject({ inconclusive: true, errorKind: 'dns_error' });
			expect(result).toMatchObject({ checkStatus: 'error', score: 0, passed: false, partial: true });
			expect(result.recordPresent).toBeUndefined();
			expect(result.controlPresent).toBeUndefined();
		});

		it('still sends NSEC3PARAM when a DNSKEY is published without a DS', async () => {
			const { queryDNS, types } = recordingDNS({ DNSKEY: ['257 3 13 base64key...'] });
			const rawQueryDNS: RawDNSQueryFunction = vi.fn(async () => ({ AD: false }));

			const result = await checkDNSSEC('example.com', queryDNS, { rawQueryDNS });

			expect(types).toEqual(['DNSKEY', 'DS', 'NSEC3PARAM']);
			expect(result.findings.some((f) => f.title === 'DNSSEC island of trust')).toBe(true);
			expect(result.score).toBe(60);
		});

		it('still sends NSEC3PARAM when a DS is published without a DNSKEY', async () => {
			const { queryDNS, types } = recordingDNS({ DS: ['12345 13 2 abcdef...'] });
			const rawQueryDNS: RawDNSQueryFunction = vi.fn(async () => ({ AD: true }));

			const result = await checkDNSSEC('example.com', queryDNS, { rawQueryDNS });

			expect(types).toEqual(['DNSKEY', 'DS', 'NSEC3PARAM']);
			expect(result.findings.some((f) => f.title === 'DNSSEC chain of trust incomplete')).toBe(true);
			expect(result.score).toBe(0);
		});
	});

	it('marks a non-apex unknown zone walk inconclusive without querying DNSSEC', async () => {
		const queryDNS: DNSQueryFunction = vi.fn(async () => ['257 3 13 base64key...']);
		const rawQueryDNS: RawDNSQueryFunction = vi.fn(async () => ({ AD: true }));
		const zone: ZoneContext = {
			scannedLabel: 'app.example.com',
			registrableDomain: 'example.com',
			isApex: false,
			zoneApex: 'example.com',
			apexNsRecords: [],
			delegationStatus: 'unknown',
		};

		const result = await checkDNSSEC('app.example.com', queryDNS, { rawQueryDNS, zone });

		expect(result.checkStatus).toBe('error');
		expect(result.findings).toEqual([
			expect.objectContaining({
				title: 'DNSSEC not assessed',
				severity: 'info',
			}),
		]);
		expect(queryDNS).not.toHaveBeenCalled();
		expect(rawQueryDNS).not.toHaveBeenCalled();
	});
});
