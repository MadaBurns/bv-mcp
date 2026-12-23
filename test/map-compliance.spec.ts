import { describe, it, expect, afterEach, vi } from 'vitest';
import type { CheckResult } from '../src/lib/scoring';
import {
	evaluateCompliance,
	formatCompliance,
	UNASSESSED_COMPLIANCE_CAVEAT,
	buildAllTransientCaveat,
	COMPLIANCE_SCOPE_NOTICE,
} from '../src/tools/map-compliance';
import type { ComplianceReport } from '../src/tools/map-compliance';
import {
	setupFetchMock,
	createDohResponse,
	txtResponse,
	nsResponse,
	caaResponse,
	dnssecResponse,
	httpResponse,
	tlsaResponse,
} from './helpers/dns-mock';

/** Helper to build a minimal CheckResult for compliance mapping tests. */
function makeCheckResult(category: string, passed: boolean, findings: Array<{ title: string; severity: string }> = []): CheckResult {
	return {
		category,
		passed,
		score: passed ? 100 : 0,
		findings: findings.map((f) => ({
			category,
			title: f.title,
			severity: f.severity,
			detail: '',
		})),
	} as CheckResult;
}

/**
 * Build a full set of check results where every category passes, shaped like a REAL scan:
 * `authoritative_dns_infra` is deliberately absent — only its dedicated scan profile runs
 * that check, so the normal scan roster never produces a result for it. Tests that need an
 * infra result supply one explicitly (see "authoritative DNS infra" cases below).
 */
function makeAllPassing(): CheckResult[] {
	return [
		makeCheckResult('spf', true),
		makeCheckResult('dkim', true),
		makeCheckResult('dmarc', true),
		makeCheckResult('mta_sts', true),
		makeCheckResult('dane', true),
		makeCheckResult('tlsrpt', true),
		makeCheckResult('dnssec', true),
		makeCheckResult('caa', true),
		makeCheckResult('ssl', true),
		makeCheckResult('http_security', true),
		makeCheckResult('ns', true),
		makeCheckResult('mx', true),
	];
}

describe('evaluateCompliance', () => {
	it('should mark all controls as pass when all checks pass', () => {
		const results = makeAllPassing();
		const report = evaluateCompliance(results, 'example.com', 95, 'A+');

		expect(report.domain).toBe('example.com');
		expect(report.score).toBe(95);
		expect(report.grade).toBe('A+');

		// Every framework should have 0 failing and 0 partial
		for (const fw of ['nist_800_177', 'pci_dss_4', 'soc2', 'cis_controls'] as const) {
			const summary = report.frameworks[fw];
			expect(summary.failing).toBe(0);
			expect(summary.partial).toBe(0);
			expect(summary.passing).toBe(summary.assessedControls);
			expect(summary.percentage).toBe(100);
		}
	});

	/**
	 * PCI DSS 6.4.2 asks for a deployed solution that detects and blocks or alerts on web
	 * attacks. Response headers cannot show one, so neither a clean `http_security`
	 * result nor a flagged one (#726, the wiz.io CSP shape) may produce a verdict.
	 */
	it('never passes PCI 6.4.2 on response headers', () => {
		const flagged = makeAllPassing().map((r) =>
			r.category === 'http_security'
				? makeCheckResult('http_security', true, [{ title: 'CSP allows unsafe-inline scripts', severity: 'medium' }])
				: r,
		);

		for (const results of [makeAllPassing(), [makeCheckResult('http_security', true)], flagged]) {
			const pci = evaluateCompliance(results, 'waf.example', 78, 'C').frameworks.pci_dss_4;
			expect(pci.mappings.find((m) => m.controlId === '6.4.2')!.status).toBe('not_assessed');
			expect(pci.passing).toBeLessThan(pci.totalControls);
		}
	});

	/**
	 * The same invariant swept over the WHOLE mapping table, because the issue's own
	 * point is that "a 100% framework score is exactly the output nobody re-reads" —
	 * patching 6.4.2 alone would leave the other four unguarded checks live.
	 *
	 * The control→category mapping is NOT imported (it is module-private): it is
	 * DERIVED empirically, so a control added or re-mapped later is swept automatically
	 * instead of silently escaping a hard-coded list.
	 */
	it('the severity floor holds for every control in the table, not just 6.4.2 (#726)', () => {
		const ALL = ['nist_800_177', 'pci_dss_4', 'soc2', 'cis_controls'] as const;
		const categories = makeAllPassing().map((r) => r.category);
		const mappingsOf = (report: ComplianceReport) => ALL.flatMap((fw) => report.frameworks[fw].mappings);

		for (const category of categories) {
			// Step 1 — derive which controls this category backs. A hard FAILURE of the
			// category surfaces its uniquely-titled finding in every control that grades
			// on it (`relatedFindings` is collected from the failing results).
			const failed = evaluateCompliance(
				makeAllPassing().map((r) =>
					r.category === category ? makeCheckResult(category, false, [{ title: `FAIL:${category}`, severity: 'high' }]) : r,
				),
				'derive.example',
				40,
				'F',
			);
			const backedControls = mappingsOf(failed)
				.filter((m) => m.relatedFindings.includes(`FAIL:${category}`))
				.map((m) => m.controlId);
			if (backedControls.length === 0) continue; // category maps to no control

			// Step 2 — the same category PASSING but flagged medium by the same scan.
			// This is the #726 shape: `passed: true`, no `recordPresent` signal for five
			// of these checks, and a real measured defect the scan is reporting.
			const flagged = evaluateCompliance(
				makeAllPassing().map((r) =>
					r.category === category ? makeCheckResult(category, true, [{ title: `FLAG:${category}`, severity: 'medium' }]) : r,
				),
				'floor.example',
				78,
				'C',
			);
			const wronglyPassing = mappingsOf(flagged)
				.filter((m) => backedControls.includes(m.controlId) && m.status === 'pass')
				.map((m) => `${m.controlId} (${category})`);
			expect(wronglyPassing).toEqual([]);
		}
	});

	it('keeps an info-DOWNGRADED finding on an inapplicable control passing (#726 false-FAIL guard)', () => {
		// Post-processing rewrites email-auth findings to `info` for a non-mail domain
		// under an enforcing parent DMARC (and DKIM/MTA-STS/BIMI under an SPF
		// noSendPolicy) before this tool ever sees the CheckResult. The severity floor
		// must read that FINAL severity — reading a pre-downgrade one would convert the
		// false PASS #726 closes into a false FAIL on exactly the domains the downgrade
		// exists to protect.
		const results = makeAllPassing().map((r) =>
			r.category === 'dkim'
				? makeCheckResult('dkim', true, [{ title: 'No DKIM records found (expected — no MX records)', severity: 'info' }])
				: r,
		);

		const report = evaluateCompliance(results, 'no-mail.example', 88, 'B');
		expect(report.frameworks.nist_800_177.mappings.find((m) => m.controlId === '§4.5')!.status).toBe('pass');
	});

	it('should fail NIST email controls when SPF/DKIM/DMARC fail', () => {
		const results = makeAllPassing().map((r) => {
			if (r.category === 'spf' || r.category === 'dkim' || r.category === 'dmarc') {
				return makeCheckResult(r.category, false, [{ title: `${r.category.toUpperCase()} not configured`, severity: 'high' }]);
			}
			return r;
		});

		const report = evaluateCompliance(results, 'example.com', 40, 'F');
		const nist = report.frameworks.nist_800_177;

		// §4.4 (SPF), §4.5 (DKIM), §4.6 (DMARC) should all fail
		const spfControl = nist.mappings.find((m) => m.controlId === '§4.4');
		const dkimControl = nist.mappings.find((m) => m.controlId === '§4.5');
		const dmarcControl = nist.mappings.find((m) => m.controlId === '§4.6');

		expect(spfControl!.status).toBe('fail');
		expect(dkimControl!.status).toBe('fail');
		expect(dmarcControl!.status).toBe('fail');

		expect(spfControl!.relatedFindings).toContain('SPF not configured');
		expect(dkimControl!.relatedFindings).toContain('DKIM not configured');
		expect(dmarcControl!.relatedFindings).toContain('DMARC not configured');
	});

	it('should fail NIST §4.4.3 and mark SOC2 CC6.6 as partial when DNSSEC fails', () => {
		const results = makeAllPassing().map((r) => {
			if (r.category === 'dnssec') {
				return makeCheckResult('dnssec', false, [{ title: 'DNSSEC not enabled', severity: 'medium' }]);
			}
			return r;
		});

		const report = evaluateCompliance(results, 'example.com', 71, 'C+');

		// NIST §4.4.3 DNSSEC Validation — requirePass: true, single category → fail
		const dnssecControl = report.frameworks.nist_800_177.mappings.find((m) => m.controlId === '§4.4.3');
		expect(dnssecControl!.status).toBe('fail');
		expect(dnssecControl!.relatedFindings).toContain('DNSSEC not enabled');

		// SOC2 CC6.6 — requirePass: false, mail-auth and dnssec categories plus boundary checks
		// dnssec failing, rest passing → partial
		const cc61 = report.frameworks.soc2.mappings.find((m) => m.controlId === 'CC6.6');
		expect(cc61!.status).toBe('partial');
	});

	it('maps authoritative DNS infra failures into the system boundary control', () => {
		const results = [
			...makeAllPassing(),
			makeCheckResult('authoritative_dns_infra', false, [{ title: 'Route leak or hijack signal observed', severity: 'critical' }]),
		];

		const report = evaluateCompliance(results, 'a.root-servers.net', 40, 'F');

		const socBoundary = report.frameworks.soc2.mappings.find((m) => m.controlId === 'CC6.6');
		expect(socBoundary!.status).toBe('partial');
		expect(socBoundary!.relatedFindings).toContain('Route leak or hijack signal observed');
	});

	it('passes CC6.6 for an all-passing real-shaped scan (no authoritative_dns_infra result)', () => {
		// A normal scan never runs `authoritative_dns_infra` (its dedicated profile does), so
		// the category must not sit in the denominator and cap the control below `pass`.
		const report = evaluateCompliance(makeAllPassing(), 'example.com', 95, 'A+');

		expect(report.frameworks.soc2.mappings.find((m) => m.controlId === 'CC6.6')!.status).toBe('pass');
	});

	it('still counts a ROSTERED category with no result as not passing (sparse evidence is intentional)', () => {
		// `caa` IS in the scan roster, so its absence is a measured gap, not an unmeasurable
		// category: CC6.6 (which maps it) must not read `pass`.
		const withoutCaa = makeAllPassing().filter((r) => r.category !== 'caa');
		const report = evaluateCompliance(withoutCaa, 'example.com', 80, 'B');

		expect(report.frameworks.soc2.mappings.find((m) => m.controlId === 'CC6.6')!.status).toBe('partial');
	});

	it('should compute partial status for multi-category controls with mixed results', () => {
		const results = [
			makeCheckResult('spf', true),
			makeCheckResult('dkim', false, [{ title: 'DKIM missing', severity: 'high' }]),
			makeCheckResult('dmarc', true),
			makeCheckResult('mta_sts', false, [{ title: 'No MTA-STS record', severity: 'medium' }]),
			makeCheckResult('dane', false, [{ title: 'No DANE records', severity: 'low' }]),
			makeCheckResult('tlsrpt', true),
			makeCheckResult('dnssec', true),
			makeCheckResult('caa', true),
			makeCheckResult('ssl', true),
			makeCheckResult('http_security', true),
			makeCheckResult('ns', true),
		];

		const report = evaluateCompliance(results, 'mixed.com', 65, 'C');

		// PCI DSS 5.4.1 — [spf, dkim, dmarc], requirePass: false
		// 2 passing, 1 failing → partial
		const pci831 = report.frameworks.pci_dss_4.mappings.find((m) => m.controlId === '5.4.1');
		expect(pci831!.status).toBe('partial');
		expect(pci831!.relatedFindings).toContain('DKIM missing');

		// CIS 9.5 — [spf, dkim, dmarc], requirePass: false
		// 2 passing, 1 failing → partial
		const cis95 = report.frameworks.cis_controls.mappings.find((m) => m.controlId === '9.5');
		expect(cis95!.status).toBe('partial');

		// SOC2 CC6.7 — [ssl, mta_sts, dane], requirePass: false
		// 1 passing (ssl), 2 failing → partial
		const cc67 = report.frameworks.soc2.mappings.find((m) => m.controlId === 'CC6.7');
		expect(cc67!.status).toBe('partial');
	});

	it('should compute percentage correctly', () => {
		// NIST 800-177 has 7 controls. Make 5 pass, 2 fail.
		const results = [
			makeCheckResult('spf', true),
			makeCheckResult('dkim', true),
			makeCheckResult('dmarc', true),
			makeCheckResult('mta_sts', false, [{ title: 'Missing MTA-STS', severity: 'medium' }]),
			makeCheckResult('dane', false, [{ title: 'Missing DANE', severity: 'low' }]),
			makeCheckResult('tlsrpt', true),
			makeCheckResult('dnssec', true),
			makeCheckResult('caa', false, [{ title: 'Missing CAA', severity: 'medium' }]),
			makeCheckResult('ssl', true),
			makeCheckResult('http_security', true),
			makeCheckResult('ns', true),
		];

		const report = evaluateCompliance(results, 'pct.com', 70, 'C+');
		const nist = report.frameworks.nist_800_177;

		// 5 pass (spf, dkim, dmarc, tlsrpt, dnssec), 2 fail (mta_sts, dane)
		expect(nist.passing).toBe(5);
		expect(nist.failing).toBe(2);
		expect(nist.partial).toBe(0);
		expect(nist.totalControls).toBe(7);
		expect(nist.percentage).toBe(71); // Math.round(5/7 * 100) = 71
	});

	it('should populate relatedFindings only from non-info severity findings', () => {
		const results = [
			makeCheckResult('spf', false, [
				{ title: 'SPF misconfigured', severity: 'high' },
				{ title: 'SPF note', severity: 'info' },
			]),
			makeCheckResult('dkim', true),
			makeCheckResult('dmarc', true),
			makeCheckResult('dnssec', true),
			makeCheckResult('ssl', true),
			makeCheckResult('http_security', true),
			makeCheckResult('ns', true),
			makeCheckResult('caa', true),
			makeCheckResult('mta_sts', true),
			makeCheckResult('dane', true),
			makeCheckResult('tlsrpt', true),
		];

		const report = evaluateCompliance(results, 'findings.com', 80, 'B');

		// NIST §4.4 SPF — should have the high finding but not info
		const spfControl = report.frameworks.nist_800_177.mappings.find((m) => m.controlId === '§4.4');
		expect(spfControl!.relatedFindings).toContain('SPF misconfigured');
		expect(spfControl!.relatedFindings).not.toContain('SPF note');
	});

	it('should include all 4 frameworks in output', () => {
		const results = makeAllPassing();
		const report = evaluateCompliance(results, 'example.com', 95, 'A+');

		expect(Object.keys(report.frameworks)).toHaveLength(4);
		expect(report.frameworks.nist_800_177).toBeDefined();
		expect(report.frameworks.pci_dss_4).toBeDefined();
		expect(report.frameworks.soc2).toBeDefined();
		expect(report.frameworks.cis_controls).toBeDefined();
	});

	it('should report a control with NO check evidence as not_assessed, never as fail', () => {
		// Only provide SPF — all controls referencing other categories should reflect accordingly
		const results = [makeCheckResult('spf', true)];
		const report = evaluateCompliance(results, 'sparse.com', 20, 'F');

		// NIST §4.4 SPF — passes (single category, present and passing)
		const spfControl = report.frameworks.nist_800_177.mappings.find((m) => m.controlId === '§4.4');
		expect(spfControl!.status).toBe('pass');

		// NIST §4.5 DKIM — no dkim check ran, so there is no evidence either way.
		// Reporting that as `fail` asserts a requirement was found unmet; it wasn't looked at.
		const dkimControl = report.frameworks.nist_800_177.mappings.find((m) => m.controlId === '§4.5');
		expect(dkimControl!.status).toBe('not_assessed');

		// PCI 5.4.1 — [spf, dkim, dmarc], requirePass: false — only spf present and passes → partial.
		// A control with SOME evidence is still graded; only ZERO evidence abstains.
		const pci831 = report.frameworks.pci_dss_4.mappings.find((m) => m.controlId === '5.4.1');
		expect(pci831!.status).toBe('partial');

		// The framework summary drops the unassessable control from its denominator
		// rather than counting it as a failure.
		const nist = report.frameworks.nist_800_177;
		expect(nist.totalControls).toBe(7);
		expect(nist.notAssessed).toBe(6);
		expect(nist.assessedControls).toBe(1);
		expect(nist.passing + nist.failing + nist.partial).toBe(nist.assessedControls);
		// The one assessable control passed. Computing this over `totalControls`
		// instead would report 13% — a compliance number driven by how much was
		// never looked at. This assertion is what separates the two denominators.
		expect(nist.percentage).toBe(100);
	});
});

/**
 * #815 — the severity floor's verdict, calibrated. The floor (#726) is category-scoped:
 * any measured medium-or-worse finding in a category disqualifies the control it backs,
 * even when the finding says nothing about the control's own requirement. Validated
 * live on google.com (3.67.0, 2026-08-28): NIST §4.4 "SPF Authentication" published
 * `status: "fail"` on "TXT RRset exceeds UDP limit" — a transport-hygiene finding —
 * while the same window's `check_spf` returned `passed: true, score 85` on a valid
 * record under DMARC p=reject. "google.com fails SPF Authentication" is not a
 * defensible compliance statement.
 *
 * Option 1 from the issue (operator-ruled): the floor itself is untouched — a flagged
 * control still cannot certify — but its verdict for a check that `passed` and is
 * disqualified ONLY by medium measured findings is `partial` (implemented but flagged),
 * not `fail`. `fail` remains reserved for `!passed`, measured high/critical findings,
 * and unrebutted record absence.
 */
describe('evaluateCompliance — medium-only flags on a passing check are partial, never fail (#815)', () => {
	it('the google.com headline shape: check passed (85) with one medium hygiene finding → partial, never fail', () => {
		const results = makeAllPassing().map((r) =>
			r.category === 'spf' ? makeCheckResult('spf', true, [{ title: 'TXT RRset exceeds UDP limit', severity: 'medium' }]) : r,
		);

		const report = evaluateCompliance(results, 'google.com', 85, 'B');
		const spf = report.frameworks.nist_800_177.mappings.find((m) => m.controlId === '§4.4');
		expect(spf).toBeDefined();
		expect(spf!.status).not.toBe('fail');
		expect(spf!.status).toBe('partial');
		// relatedFindings carried exactly as before — the flag is still surfaced.
		expect(spf!.relatedFindings).toEqual(['TXT RRset exceeds UDP limit']);
	});

	it('a measured HIGH finding on a passing check is still fail — #815 narrows, it does not soften', () => {
		const results = makeAllPassing().map((r) =>
			r.category === 'spf' ? makeCheckResult('spf', true, [{ title: 'SPF record permits arbitrary senders (+all)', severity: 'high' }]) : r,
		);
		const report = evaluateCompliance(results, 'openspf-bad.com', 60, 'D');
		expect(report.frameworks.nist_800_177.mappings.find((m) => m.controlId === '§4.4')!.status).toBe('fail');
	});

	it('a check that did NOT pass is still fail, whatever the finding severities', () => {
		const results = makeAllPassing().map((r) =>
			r.category === 'spf' ? makeCheckResult('spf', false, [{ title: 'SPF lookup limit exceeded', severity: 'medium' }]) : r,
		);
		const report = evaluateCompliance(results, 'failing-spf.com', 45, 'F');
		expect(report.frameworks.nist_800_177.mappings.find((m) => m.controlId === '§4.4')!.status).toBe('fail');
	});

	it('the #705 shape — unsigned zone, high "DNSSEC not enabled" — is still fail, not partial', () => {
		// passed: true (unpenalized under the profile) + recordPresent: false is the
		// exact defect shape #705 closed: the control is ABSENT, not implemented-but-
		// flagged, so `partial` would be a regression of that fix.
		const results = makeAllPassing().map((r) =>
			r.category === 'dnssec'
				? ({
						category: 'dnssec',
						passed: true,
						score: 60,
						recordPresent: false,
						controlPresent: false,
						findings: [{ category: 'dnssec', title: 'DNSSEC not enabled', severity: 'high', detail: '' }],
					} as CheckResult)
				: r,
		);
		const report = evaluateCompliance(results, 'unsigned-zone.com', 82, 'B');
		expect(report.frameworks.nist_800_177.mappings.find((m) => m.controlId === '§4.4.3')!.status).toBe('fail');
	});

	it('an unrebutted record ABSENCE with only medium findings is still fail — absence is not "implemented but flagged"', () => {
		const results = makeAllPassing().map((r) =>
			r.category === 'dane'
				? ({
						category: 'dane',
						passed: true,
						score: 60,
						recordPresent: false,
						controlPresent: false,
						findings: [{ category: 'dane', title: 'No DANE records', severity: 'medium', detail: '' }],
					} as CheckResult)
				: r,
		);
		const report = evaluateCompliance(results, 'no-dane.com', 82, 'B');
		expect(report.frameworks.nist_800_177.mappings.find((m) => m.controlId === '§5.2.4')!.status).toBe('fail');
	});

	it('a multi-category control whose every category is implemented-but-flagged is partial, not fail', () => {
		// SOC 2 CC7.1 maps [tlsrpt, dmarc], requirePass: false. Both categories passed
		// with a medium flag each: nothing here is a failed requirement, but nothing
		// certifies either.
		const results = makeAllPassing().map((r) => {
			if (r.category === 'tlsrpt')
				return makeCheckResult('tlsrpt', true, [{ title: 'TLS-RPT rua endpoint unreachable', severity: 'medium' }]);
			if (r.category === 'dmarc')
				return makeCheckResult('dmarc', true, [{ title: 'No aggregate reporting (rua) configured', severity: 'medium' }]);
			return r;
		});
		const report = evaluateCompliance(results, 'flagged-both.com', 75, 'C');
		const cc71 = report.frameworks.soc2.mappings.find((m) => m.controlId === 'CC7.1');
		expect(cc71!.status).toBe('partial');
	});

	it('a multi-category control with one genuinely failing category is fail when requirePass, regardless of flags elsewhere', () => {
		// NIST controls are all requirePass single-category; the coherent multi-category
		// rule (any failing → fail; none failing but some flagged → partial; all
		// satisfied → pass) is pinned here via the requirePass:false ladder instead:
		// CC7.1 [tlsrpt, dmarc] with dmarc genuinely failing and tlsrpt flagged must not
		// come out 'pass', and the failing evidence must be surfaced.
		const results = makeAllPassing().map((r) => {
			if (r.category === 'tlsrpt')
				return makeCheckResult('tlsrpt', true, [{ title: 'TLS-RPT rua endpoint unreachable', severity: 'medium' }]);
			if (r.category === 'dmarc') return makeCheckResult('dmarc', false, [{ title: 'No DMARC record found', severity: 'high' }]);
			return r;
		});
		const report = evaluateCompliance(results, 'mixed-flag-fail.com', 55, 'D');
		const cc71 = report.frameworks.soc2.mappings.find((m) => m.controlId === 'CC7.1');
		expect(cc71!.status).toBe('partial'); // requirePass: false — some implementation evidence exists
		expect(cc71!.status).not.toBe('pass');
		expect(cc71!.relatedFindings).toContain('No DMARC record found');
		expect(cc71!.relatedFindings).toContain('TLS-RPT rua endpoint unreachable');
	});

	it('summary counts a partial honestly: not passing, not failing, never in the percentage numerator', () => {
		// NIST 800-177: spf partial (medium-flagged, passing check), mta_sts genuine
		// fail, remaining five controls pass.
		const results = makeAllPassing().map((r) => {
			if (r.category === 'spf') return makeCheckResult('spf', true, [{ title: 'TXT RRset exceeds UDP limit', severity: 'medium' }]);
			if (r.category === 'mta_sts') return makeCheckResult('mta_sts', false, [{ title: 'Missing MTA-STS', severity: 'medium' }]);
			return r;
		});

		const report = evaluateCompliance(results, 'summary-partial.com', 78, 'C');
		const nist = report.frameworks.nist_800_177;

		expect(nist.totalControls).toBe(7);
		expect(nist.passing).toBe(5);
		expect(nist.failing).toBe(1);
		expect(nist.partial).toBe(1);
		expect(nist.notAssessed).toBe(0);
		expect(nist.assessedControls).toBe(7);
		expect(nist.passing + nist.failing + nist.partial).toBe(nist.assessedControls);
		// percentage = passing / assessed — the partial is in the denominator but never
		// the numerator, so it can only lower the number, never inflate it.
		expect(nist.percentage).toBe(71); // Math.round(5/7 * 100)
	});
});

/**
 * A check that never COMPLETED (checkStatus 'timeout'/'error') must not grade as a
 * compliance FAIL. `buildDnsErrorResult`/`safeCheck` return transient failures as a
 * `CheckResult` with `passed: false` and `checkStatus: 'error' | 'timeout'` — indistinguishable
 * from a genuine failure unless the compliance mapper partitions on `checkStatus`. Every
 * case here goes through the REAL producer (`mapCompliance` → `scanDomain` → the actual
 * check modules) via DNS mocks, not a hand-built `CheckResult[]`, because the banked defect
 * is specifically about what the real pipeline hands `evaluateCompliance`.
 *
 * `.com` domains only — `.example` is a BLOCKED TLD that `validateDomain` rejects before
 * any mock is reached, which would make these tests pass for the wrong reason (never
 * reaching `matchedResults` at all).
 */
describe('map_compliance treats a never-completed check as not_assessed, not fail', () => {
	const { restore } = setupFetchMock();
	afterEach(() => restore());

	/**
	 * A full-scan DNS/HTTPS mock, healthy by default. Two knobs:
	 *  - `dmarc`: 'reject' makes the `_dmarc.<domain>` DoH query throw — check-dmarc.ts's
	 *    top-level catch converts that into `buildDnsErrorResult` (`checkStatus: 'error'`,
	 *    the dominant real-world transient-failure shape, byte-identical to a genuine
	 *    timeout for compliance-mapping purposes). 'missing' returns NODATA — dmarcTreeWalk
	 *    walks to the apex and gives a genuine completed high-severity "No DMARC record
	 *    found" (passed: false, score 0) — this is real, COMPLETED evidence of failure.
	 *  - `tlsrpt`: 'reject' makes the `_smtp._tls.<domain>` DoH query throw — check-tlsrpt.ts
	 *    (package function has no internal try/catch around this query) propagates the
	 *    throw to the Worker wrapper's catch, same transient shape as dmarc.
	 *
	 * `http_security` is deliberately NOT parameterized: this mock's generic `httpResponse`
	 * carries no CSP/X-Frame-Options/X-Content-Type-Options/Permissions-Policy/Referrer-Policy
	 * headers, so `check_http_security` deterministically scores 45 (< 50, `passed: false`) —
	 * a reliable completed genuine failure used as the mirror fixture's evidence.
	 */
	function mockFullScan(domain: string, opts: { dmarc?: 'missing' | 'reject'; tlsrpt?: 'reject' } = {}) {
		globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
			const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;

			if (url.includes('_dmarc.') && opts.dmarc === 'reject') return Promise.reject(new Error('Simulated check failure'));
			if (url.includes('_smtp._tls.') && opts.tlsrpt === 'reject') return Promise.reject(new Error('Simulated check failure'));

			if (url.includes('cloudflare-dns.com')) {
				if (url.includes('type=TXT') || url.includes('type=16')) {
					if (url.includes('_dmarc.')) {
						if (opts.dmarc === 'missing') return Promise.resolve(createDohResponse([{ name: `_dmarc.${domain}`, type: 16 }], []));
						// `rua=` is required for the fixture to mean what its comments claim. Without
						// it check-dmarc emits a MEDIUM "No aggregate reporting", and since #726 a
						// control cannot be satisfied by a check the same scan flags at medium or
						// worse — so the "dmarc completes and PASSES" leg of the F1 test below was
						// silently no longer true. Publishing rua restores the healthy mail domain
						// this mock was written to represent.
						return Promise.resolve(txtResponse(`_dmarc.${domain}`, [`v=DMARC1; p=reject; rua=mailto:dmarc@${domain}`]));
					}
					if (url.includes('_domainkey.')) return Promise.resolve(txtResponse(`default._domainkey.${domain}`, ['v=DKIM1; k=rsa; p=MIGf']));
					if (url.includes('_mta-sts.')) return Promise.resolve(txtResponse(`_mta-sts.${domain}`, ['v=STSv1; id=20240101']));
					if (url.includes('_smtp._tls.'))
						return Promise.resolve(txtResponse(`_smtp._tls.${domain}`, [`v=TLSRPTv1; rua=mailto:tls@${domain}`]));
					if (url.includes('default._bimi.'))
						return Promise.resolve(txtResponse(`default._bimi.${domain}`, [`v=BIMI1; l=https://${domain}/logo.svg`]));
					return Promise.resolve(txtResponse(domain, ['v=spf1 include:_spf.google.com -all']));
				}
				if (url.includes('type=NS') || url.includes('type=2'))
					return Promise.resolve(nsResponse(domain, [`ns1.${domain}.`, `ns2.${domain}.`]));
				// This fixture mocks SPF, DKIM, DMARC, MTA-STS and TLS-RPT — i.e. it intends a
				// healthy MAIL domain — but published no MX, so `detectDomainContext` classified
				// it `web_only` and the scan declared every mail-only category NOT APPLICABLE.
				// That made the block comment below ("every other NIST category completed and
				// passed") false. Publishing MX restores the profile the fixture was written for.
				if (url.includes('type=MX') || url.includes('type=15'))
					return Promise.resolve(
						createDohResponse([{ name: domain, type: 15 }], [{ name: domain, type: 15, TTL: 300, data: `10 mail.${domain}.` }]),
					);
				// Publishing MX makes NIST §5.2.4 (DANE for SMTP) applicable, so the healthy
				// baseline has to actually publish TLSA to satisfy it.
				if (url.includes('type=TLSA') || url.includes('type=52'))
					return Promise.resolve(tlsaResponse(`_25._tcp.mail.${domain}`, [{ usage: 3, selector: 1, matchingType: 1, certData: 'abc123' }]));
				if (url.includes('type=CAA') || url.includes('type=257'))
					return Promise.resolve(caaResponse(domain, ['0 issue "letsencrypt.org"']));
				// A signed zone publishes DNSKEY/DS as well as setting AD. Without these the
				// fixture claimed "healthy by default" while modelling an UNSIGNED zone
				// (`recordPresent: false`), which only read as healthy because the mapper was
				// grading on `passed` — the very defect under test elsewhere in this file.
				if (url.includes('type=DNSKEY') || url.includes('type=48'))
					return Promise.resolve(
						createDohResponse([{ name: domain, type: 48 }], [{ name: domain, type: 48, TTL: 300, data: '257 3 13 mdsswUyr3DPW...' }]),
					);
				if (url.includes('type=DS') || url.includes('type=43'))
					return Promise.resolve(
						createDohResponse([{ name: domain, type: 43 }], [{ name: domain, type: 43, TTL: 300, data: '12345 13 2 abc123...' }]),
					);
				if (url.includes('type=A') || url.includes('type=1')) return Promise.resolve(dnssecResponse(domain, true));
				return Promise.resolve(createDohResponse([], []));
			}
			if (url.includes('mta-sts.') && url.includes('.well-known')) {
				return Promise.resolve(httpResponse(`version: STSv1\nmode: enforce\nmx: *.${domain}\nmax_age: 86400`));
			}
			// Generic OK for SSL/HTTP-security/subdomain-takeover/etc. — no security headers,
			// which is what makes check_http_security a reliable deterministic completed-fail.
			return Promise.resolve(httpResponse('OK'));
		});
	}

	it('a control whose only check timed out is not_assessed, not fail', async () => {
		mockFullScan('nist-dmarc-transient.com', { dmarc: 'reject' });
		const { mapCompliance, formatCompliance: format } = await import('../src/tools/map-compliance');
		const { buildToolResult } = await import('../src/handlers/tool-formatters');
		const report = await mapCompliance('nist-dmarc-transient.com');

		// NIST §4.6 is the ONLY control mapping solely to `dmarc` — the exact "a control
		// whose matched checks ALL carry a transient checkStatus" shape.
		const nist = report.frameworks.nist_800_177;
		const dmarcControl = nist.mappings.find((m) => m.controlId === '§4.6');
		// Fixture-reachability guard: if the fixture never reached matchedResults (e.g. the
		// domain was rejected by validateDomain, or the mock never matched), this control
		// wouldn't even be found and the assertion below would throw, not pass vacuously.
		expect(dmarcControl).toBeDefined();
		expect(dmarcControl!.status).toBe('not_assessed');
		expect(dmarcControl!.relatedFindings).toEqual([]);

		// No framework summary counts a never-completed check as a failure. Expressed
		// RELATIONALLY against the same fixture with dmarc completing, rather than as
		// `failing === 0 / passing === 7 / 100%`: those literals rested on "every other
		// NIST category in this fixture completed and passed", which was never true —
		// the fixture's scan flags dkim CRITICAL, spf/dnssec/dane HIGH and ssl MEDIUM
		// while every one of those checks returns `passed: true`, and until #726 the
		// mapper certified them anyway. The invariant under test is unchanged and now
		// stated exactly: a transient check changes §4.6 to `not_assessed` and changes
		// NOTHING else.
		expect(nist.notAssessed).toBe(1);
		expect(nist.assessedControls).toBe(6);

		mockFullScan('nist-dmarc-transient-baseline.com');
		const baselineNist = (await mapCompliance('nist-dmarc-transient-baseline.com')).frameworks.nist_800_177;
		// Guard: the baseline must actually assess §4.6, else the comparison is vacuous.
		expect(baselineNist.mappings.find((m) => m.controlId === '§4.6')!.status).not.toBe('not_assessed');
		for (const mapping of nist.mappings) {
			if (mapping.controlId === '§4.6') continue;
			expect([mapping.controlId, mapping.status]).toEqual([
				mapping.controlId,
				baselineNist.mappings.find((m) => m.controlId === mapping.controlId)!.status,
			]);
		}
		// …and the transient category is removed from the denominator, not zeroed into it.
		expect(nist.failing).toBe(
			baselineNist.failing - (baselineNist.mappings.find((m) => m.controlId === '§4.6')!.status === 'fail' ? 1 : 0),
		);

		// The serialized wire payload — both machine channels — must not pair this specific
		// control with a fabricated "fail" verdict.
		const result = buildToolResult(format(report, 'full'), report, 'full');
		const wire = JSON.stringify(result.structuredContent);
		expect(wire).not.toContain('"controlId":"§4.6","controlName":"DMARC Policy","status":"fail"');
		expect(wire).toContain('"controlId":"§4.6","controlName":"DMARC Policy","status":"not_assessed"');
		const comment = result.content.map((c) => c.text).find((t) => t.includes('STRUCTURED_RESULT'));
		expect(comment).toBeDefined();
		expect(comment).not.toContain('"controlId":"§4.6","controlName":"DMARC Policy","status":"fail"');

		// Prose must not name DMARC as a failing control either — a customer's SOC 2 report
		// must not read "DMARC Policy — FAIL" for a check that never ran to completion.
		const prose = format(report, 'full');
		const dmarcLine = prose.split('\n').find((l) => l.includes('§4.6'));
		expect(dmarcLine).toBeDefined();
		expect(dmarcLine).toContain('NOT ASSESSED');
		expect(dmarcLine).not.toMatch(/\bFAIL\b/);
	}, 15_000);

	it('a control with one completed-failing and one timed-out check grades on the completed one', async () => {
		// SOC 2 CC7.1 (Monitoring and Detection) maps exactly [tlsrpt, dmarc], requirePass: false.
		// dmarc genuinely fails (completed, real evidence); tlsrpt errors out (transient).
		mockFullScan('soc2-mixed-evidence.com', { dmarc: 'missing', tlsrpt: 'reject' });
		const { mapCompliance } = await import('../src/tools/map-compliance');
		const report = await mapCompliance('soc2-mixed-evidence.com');

		const cc71 = report.frameworks.soc2.mappings.find((m) => m.controlId === 'CC7.1');
		expect(cc71).toBeDefined();
		// The completed DMARC failure is real evidence and must NOT be suppressed just
		// because a sibling category in the same control happened to time out — this is
		// the over-abstain mirror of the first test.
		expect(cc71!.status).toBe('fail');
		// Only the COMPLETED failure contributes a related finding; the transient tlsrpt
		// check contributes to neither the passing nor the failing count, so its "check
		// error" title must not appear here as if it were a graded finding.
		expect(cc71!.relatedFindings).toEqual(['No DMARC record found']);
	}, 15_000);

	it('mirror: a control whose checks all completed and failed still fails', async () => {
		// NIST §4.4 maps solely to `spf`, requirePass: true. No transient statuses anywhere
		// in this fixture — spf completes normally and is flagged high.
		mockFullScan('pci-mirror-baseline.com');
		const { mapCompliance } = await import('../src/tools/map-compliance');
		const report = await mapCompliance('pci-mirror-baseline.com');

		const pci = report.frameworks.pci_dss_4;
		const spf = report.frameworks.nist_800_177.mappings.find((m) => m.controlId === '§4.4');
		expect(spf).toBeDefined();
		expect(spf!.status).toBe('fail');

		// Nothing here is transient, so `completed === matchedResults` exactly and the
		// partition must abstain on NOTHING — that, not a snapshot of pass/fail counts,
		// is the over-abstention guard this test exists for.
		//
		// The counts themselves are deliberately NO LONGER pinned. They used to read
		// passing 3 / failing 1 / partial 1 / 60%, which since #726 is a snapshot of the
		// defect: this very fixture's scan emits a CRITICAL dkim finding ("Weak RSA
		// key"), HIGH spf ("Circular SPF include detected"), HIGH dnssec ("DNSSEC not
		// enabled") and a MEDIUM ssl ("No HTTP to HTTPS redirect") while every one of
		// those checks returns `passed: true` — so three PCI controls were certified
		// PASS against categories the same scan was flagging at critical/high. Pinning
		// them again would re-bank exactly what the severity floor removes.
		// The one unassessed row is 6.4.2, which no check backs.
		expect(pci.totalControls).toBe(3);
		expect(pci.notAssessed).toBe(1);
		expect(pci.passing + pci.failing + pci.partial).toBe(pci.assessedControls);
		// #726 invariant on this fixture: no PCI control may be `pass` while its backing
		// categories are the flagged ones above.
		expect(pci.mappings.filter((m) => m.status === 'pass')).toEqual([]);
	}, 15_000);

	/**
	 * F1 (fix round 1): the completed/transient partition fixed *grading* on a
	 * transient category, but `totalCategories = control.categories.length` still
	 * counted the transient category itself in the denominator — so a multi-category
	 * control with one PASSING completed check and one transient check landed on
	 * 'partial' instead of 'pass' (a never-completed check silently costing a control
	 * its pass verdict, the same class of defect one level up from the original bug).
	 * Measured on this exact shape (SOC2 CC7.1, healthy domain, one transient category):
	 * before the fix, soc2/pci_dss_4/cis_controls percentages were all measurably lower
	 * than the honest value — see task-8-report.md's "Fix round 1" section for the full
	 * before/after table across all four frameworks.
	 */
	it('a control with one completed-passing and one timed-out check still passes (F1)', async () => {
		// SOC2 CC7.1 maps [tlsrpt, dmarc], requirePass: false. dmarc completes and
		// PASSES; tlsrpt times out (transient). The transient category must not occupy
		// a non-passing slot in the denominator either — this control has exactly one
		// piece of REAL evidence and it's clean, so the verdict must be 'pass', not
		// 'partial'.
		mockFullScan('soc2-transient-still-passes.com', { tlsrpt: 'reject' });
		const { mapCompliance } = await import('../src/tools/map-compliance');
		const mixedReport = await mapCompliance('soc2-transient-still-passes.com');

		const cc71Mixed = mixedReport.frameworks.soc2.mappings.find((m) => m.controlId === 'CC7.1');
		expect(cc71Mixed).toBeDefined();
		expect(cc71Mixed!.status).toBe('pass');
		expect(cc71Mixed!.relatedFindings).toEqual([]);

		// Same fixture, but tlsrpt completes and passes instead of timing out — the
		// ENTIRE soc2 framework summary must be identical, because the only thing that
		// changed between the two scans is which category carried the (already-passing,
		// otherwise irrelevant) evidence for CC7.1.
		mockFullScan('soc2-transient-baseline.com');
		const baselineReport = await mapCompliance('soc2-transient-baseline.com');
		const cc71Baseline = baselineReport.frameworks.soc2.mappings.find((m) => m.controlId === 'CC7.1');
		expect(cc71Baseline!.status).toBe('pass');

		expect(mixedReport.frameworks.soc2.percentage).toBe(baselineReport.frameworks.soc2.percentage);
		expect(mixedReport.frameworks.soc2.passing).toBe(baselineReport.frameworks.soc2.passing);
		expect(mixedReport.frameworks.soc2.failing).toBe(baselineReport.frameworks.soc2.failing);
		expect(mixedReport.frameworks.soc2.partial).toBe(baselineReport.frameworks.soc2.partial);
		expect(mixedReport.frameworks.soc2.notAssessed).toBe(baselineReport.frameworks.soc2.notAssessed);
	}, 20_000);
});

/**
 * F3 (fix round 1): a total DoH/network outage — every attempted check errors out —
 * previously reported `assessed: true, caveat: null` and rendered "No control could be
 * assessed — 0 of 8 had any check evidence (not measured)". That is FALSE: there were
 * N real `CheckResult`s, they just never completed (`checkStatus: 'error'`/`'timeout'`).
 * `isMeasured` (`checks.length > 0`) could not tell "19 healthy checks" apart from "19
 * checks that all timed out" — both were truthy. `assessed` must be `false` for the
 * outage case too, but with DISTINCT wording from the genuine no-evidence case: "no
 * checks ran" is itself false when 19 checks DID run.
 *
 * Built via hand-built `CheckResult[]` (mirrors this file's own `evaluateCompliance`
 * describe block above, and `evidence-gate-safety.spec.ts`'s `SCAN_CATEGORIES`-driven
 * fixture pattern) rather than a full DNS mock: several individual check modules
 * self-catch a raw DNS-query rejection into a low-severity COMPLETED finding rather
 * than propagating it as a transient `checkStatus` (e.g. `check-mta-sts.ts`'s package
 * function), so simulating a clean "all 19 categories transient" outage via `fetch`
 * mocking alone is unreliable — asserting directly on the shape `evaluateCompliance`
 * actually receives is the precise way to pin this invariant.
 */
describe('map_compliance: a total outage (all checks attempted, none completed) is honestly unassessed', () => {
	it('assessed is false with a truthful, distinct caveat, and every control is not_assessed', async () => {
		const { SCAN_CATEGORIES } = await import('../src/tools/scan-domain');
		const { buildCheckResult, createFinding } = await import('@blackveil/dns-checks/scoring');

		// Every attempted check errored out — a total outage, NOT the zero-check
		// (NXDOMAIN/broken-zone) case: there IS a CheckResult per category, it just
		// never completed. Mirrors the buildDnsErrorResult/safeCheck shape exactly.
		const allTransient: CheckResult[] = SCAN_CATEGORIES.map((c) => ({
			...buildCheckResult(c, [createFinding(c, `${c} check error`, 'high', 'Check failed: DNS query failed')]),
			score: 0,
			passed: false,
			checkStatus: 'error' as const,
			partial: true,
		}));

		// Non-vacuity guard: prove check data actually existed (unlike the zero-check
		// case below) before asserting on it.
		expect(allTransient.length).toBeGreaterThan(10);

		const report = evaluateCompliance(allTransient, 'total-outage.example', null, null);

		expect(report.assessed).toBe(false);
		expect(report.caveat).toBe(buildAllTransientCaveat(allTransient.length));
		// Distinct from the genuine no-evidence wording — "no checks ran" would be
		// false here, since `allTransient.length` checks DID run.
		expect(report.caveat).not.toBe(UNASSESSED_COMPLIANCE_CAVEAT);
		expect(report.caveat).toMatch(/attempted/i);
		expect(report.caveat!.toLowerCase()).not.toContain('no checks ran');

		const allMappings = (['nist_800_177', 'pci_dss_4', 'soc2', 'cis_controls'] as const).flatMap((fw) => report.frameworks[fw].mappings);
		// Non-vacuity guard for the mapping-level assertions below.
		expect(allMappings).toHaveLength(16);
		expect(allMappings.every((m) => m.status === 'not_assessed')).toBe(true);
		expect(allMappings.filter((m) => m.status === 'fail')).toEqual([]);
	});

	it('keeps the genuine no-evidence case (checks: []) byte-identical to its pre-F3 wording', () => {
		// The slice-2/Task-3 case: NXDOMAIN / broken zone — no CheckResults at all.
		// F3 must not touch this path's caveat text or its `assessed` value.
		const report = evaluateCompliance([], 'never-measured.example', null, null);
		expect(report.assessed).toBe(false);
		expect(report.caveat).toBe(UNASSESSED_COMPLIANCE_CAVEAT);
		expect(report.caveat).toBe(
			'No checks ran for this domain, so the controls below are NOT assessable — each is reported as NOT ASSESSED (absence of evidence), never as a requirement found unmet.',
		);
	});
});

/**
 * The banked defect. `map_compliance` returns `buildToolResult(text, result, format)`,
 * so the raw `ComplianceReport` becomes BOTH the MCP `structuredContent` and the
 * `STRUCTURED_RESULT` comment. Task 3 corrected the PROSE (a "not measured" score
 * line plus a caveat) but left the payload emitting, per control:
 *
 *     {"passing":0,"failing":5,"percentage":0,"status":"fail"}
 *
 * — a fabricated 0% compliance verdict, with no caveat field at all, for a domain
 * that was never assessed. `percentage: 0` is a number something will chart.
 * A domain that does not exist has not failed SOC 2.
 *
 * These assertions run against the SERIALIZED wire payload deliberately: a
 * prose-only fix is exactly the defect being closed, so asserting on rendered
 * text could not have caught it.
 */
describe('map_compliance structured payload — a domain that was never measured', () => {
	const FRAMEWORKS = ['nist_800_177', 'pci_dss_4', 'soc2', 'cis_controls'] as const;

	async function unmeasuredReport() {
		const { evaluateCompliance: evaluate } = await import('../src/tools/map-compliance');
		return evaluate([], 'never-measured.example', null, null);
	}

	it('marks every control not_assessed — absence of evidence is not a failed requirement', async () => {
		const report = await unmeasuredReport();
		const mappings = FRAMEWORKS.flatMap((fw) => report.frameworks[fw].mappings);

		// Fixture-reachability guard: with an empty mappings list every assertion
		// below would hold vacuously and this test would protect nothing.
		expect(mappings).toHaveLength(16);
		expect(mappings.filter((m) => m.status === 'fail')).toEqual([]);
		expect(mappings.every((m) => m.status === 'not_assessed')).toBe(true);
	});

	it('omits the compliance percentage instead of reporting 0%', async () => {
		const report = await unmeasuredReport();
		for (const fw of FRAMEWORKS) {
			const summary = report.frameworks[fw];
			expect(summary.totalControls).toBeGreaterThan(0);
			expect(summary.percentage).toBeNull();
			expect(summary.assessedControls).toBe(0);
			expect(summary.notAssessed).toBe(summary.totalControls);
			expect(summary.failing).toBe(0);
			expect(summary.passing).toBe(0);
		}
	});

	it('carries the caveat as DATA, not only as prose', async () => {
		const report = await unmeasuredReport();
		expect(report.assessed).toBe(false);
		expect(report.caveat).toMatch(/not assessable/i);
	});

	it('emits no fabricated verdict on either machine channel (structuredContent AND the STRUCTURED_RESULT comment)', async () => {
		const { formatCompliance: format } = await import('../src/tools/map-compliance');
		const { buildToolResult } = await import('../src/handlers/tool-formatters');
		const report = await unmeasuredReport();
		const result = buildToolResult(format(report, 'full'), report, 'full');

		// Channel 1 — the MCP-standard structuredContent field.
		expect(result.structuredContent).toBeDefined();
		const wire = JSON.stringify(result.structuredContent);
		expect(wire).not.toContain('"status":"fail"');
		expect(wire).not.toContain('"percentage":0');
		expect(wire).toContain('"status":"not_assessed"');
		expect(wire).toContain('"assessed":false');

		// Channel 2 — the legacy STRUCTURED_RESULT comment some clients still parse.
		const comment = result.content.map((c) => c.text).find((t) => t.includes('STRUCTURED_RESULT'));
		expect(comment).toBeDefined();
		expect(comment).not.toContain('"status":"fail"');
		expect(comment).not.toContain('"percentage":0');
		expect(comment).toContain('"assessed":false');
	});

	it('still emits a real fail verdict and a numeric percentage for a MEASURED domain (control)', async () => {
		const { evaluateCompliance: evaluate, formatCompliance: format } = await import('../src/tools/map-compliance');
		const { buildToolResult } = await import('../src/handlers/tool-formatters');
		// 5 of the 8 NIST controls pass; mta_sts/dane/caa genuinely fail.
		const measured = evaluate(
			[
				makeCheckResult('spf', true),
				makeCheckResult('dkim', true),
				makeCheckResult('dmarc', true),
				makeCheckResult('mta_sts', false, [{ title: 'Missing MTA-STS', severity: 'medium' }]),
				makeCheckResult('dane', false, [{ title: 'Missing DANE', severity: 'low' }]),
				makeCheckResult('tlsrpt', true),
				makeCheckResult('dnssec', true),
				makeCheckResult('caa', false, [{ title: 'Missing CAA', severity: 'medium' }]),
				makeCheckResult('ssl', true),
				makeCheckResult('http_security', true),
				makeCheckResult('ns', true),
			],
			'measured.example',
			73,
			'C+',
		);
		const wire = JSON.stringify(buildToolResult(format(measured, 'full'), measured, 'full').structuredContent);

		// Without these the assertions above would all hold under an implementation
		// that reported EVERY control as not_assessed and every percentage as null.
		expect(measured.assessed).toBe(true);
		expect(measured.caveat).toBeNull();
		expect(wire).toContain('"status":"fail"');
		expect(measured.frameworks.nist_800_177.percentage).toBe(71);
		expect(measured.frameworks.nist_800_177.notAssessed).toBe(0);
		expect(measured.frameworks.nist_800_177.assessedControls).toBe(7);
	});
});

/**
 * Control ids and names as published. Change a row only after reading the publisher's document:
 * NIST SP 800-177 Rev. 1  https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-177r1.pdf
 * PCI DSS 4.0 (SAQ D)     https://listings.pcisecuritystandards.org/documents/PCI-DSS-v4-0-SAQ-D-Service-Provider.pdf
 * CIS Controls v8.1       https://cas.docs.cisecurity.org/en/latest/source/Controls9/ (and Controls3)
 */
describe('map_compliance cites the published clause for each control', () => {
	const rows = (framework: 'nist_800_177' | 'pci_dss_4' | 'cis_controls') =>
		evaluateCompliance(makeAllPassing(), 'pins.example', 95, 'A+').frameworks[framework].mappings.map((m) => [m.controlId, m.controlName]);

	it.each([
		['§4.4', 'SPF Authentication', 'spf'],
		['§4.4.3', 'DNSSEC Deployment', 'dnssec'],
		['§4.5', 'DKIM Signing', 'dkim'],
		['§4.6', 'DMARC Policy', 'dmarc'],
		['§5.2.4', 'DANE for SMTP', 'dane'],
		['§5.2.5', 'MTA-STS Transport Security', 'mta_sts'],
		['§5.2.7', 'TLS Reporting', 'tlsrpt'],
	])('NIST %s is %s, backed by the %s check', (controlId, controlName, category) => {
		expect(rows('nist_800_177')).toContainEqual([controlId, controlName]);
		const results = makeAllPassing().map((r) =>
			r.category === category ? makeCheckResult(category, false, [{ title: 'unmet', severity: 'high' }]) : r,
		);
		const failed = evaluateCompliance(results, 'pins.example', 40, 'F').frameworks.nist_800_177.mappings.filter((m) => m.status === 'fail');
		expect(failed.map((m) => m.controlId)).toEqual([controlId]);
	});

	it('NIST maps exactly those seven sections, and no CAA row', () => {
		expect(rows('nist_800_177')).toHaveLength(7);
	});

	it('PCI DSS maps only requirements public observation can speak to, or says it cannot', () => {
		expect(rows('pci_dss_4').map(([id]) => id)).toEqual(['4.2.1', '5.4.1', '6.4.2']);
	});

	it('CIS maps safeguards 3.10 and 9.5 under their published titles', () => {
		expect(rows('cis_controls')).toEqual([
			['3.10', 'Encrypt Sensitive Data in Transit'],
			['9.5', 'Implement DMARC'],
		]);
	});
});

describe('map_compliance does not certify an MTA-STS policy in testing mode', () => {
	const withMode = (mode: string) =>
		makeAllPassing().map((r) =>
			r.category === 'mta_sts'
				? {
						...makeCheckResult('mta_sts', true, mode === 'testing' ? [{ title: 'MTA-STS in testing mode', severity: 'low' }] : []),
						metadata: { mtaStsMode: mode },
					}
				: r,
		);
	const mtaStsRow = (mode: string) =>
		evaluateCompliance(withMode(mode), 'mode.example', 90, 'A').frameworks.nist_800_177.mappings.find((m) => m.controlId === '§5.2.5')!;

	it('reports testing as partial, naming the reason', () => {
		expect(mtaStsRow('testing').status).toBe('partial');
		expect(mtaStsRow('testing').relatedFindings).toEqual(['MTA-STS in testing mode']);
	});

	it('still passes enforce', () => {
		expect(mtaStsRow('enforce').status).toBe('pass');
	});
});

describe('formatCompliance', () => {
	function makeReport(): ComplianceReport {
		const results = [
			makeCheckResult('spf', true),
			makeCheckResult('dkim', true),
			makeCheckResult('dmarc', true),
			makeCheckResult('mta_sts', false, [{ title: 'No MTA-STS record', severity: 'medium' }]),
			makeCheckResult('dane', false, [{ title: 'No DANE records', severity: 'low' }]),
			makeCheckResult('tlsrpt', true),
			makeCheckResult('dnssec', false, [{ title: 'DNSSEC not enabled', severity: 'medium' }]),
			makeCheckResult('caa', true),
			makeCheckResult('ssl', true),
			makeCheckResult('http_security', true),
			makeCheckResult('ns', true),
		];
		return evaluateCompliance(results, 'fmt.com', 71, 'C+');
	}

	it('should produce compact format with status icons', () => {
		const report = makeReport();
		const output = formatCompliance(report, 'compact');

		expect(output).toContain('Compliance: fmt.com');
		expect(output).toContain('71/100 (C+)');
		expect(output).toContain('NIST 800-177:');
		expect(output).toContain('PCI DSS 4.0:');
		expect(output).toContain('SOC 2:');
		expect(output).toContain('CIS Controls:');
		// Check mark for passing control
		expect(output).toContain('\u2713 §4.4');
		// X mark for failing control
		expect(output).toContain('\u2717 §4.4.3');
	});

	it('should produce full format with markdown headers and details', () => {
		const report = makeReport();
		const output = formatCompliance(report, 'full');

		expect(output).toContain('# Compliance Report: fmt.com');
		expect(output).toContain('**Score:** 71/100 (C+)');
		expect(output).toContain('## NIST 800-177');
		expect(output).toContain('## PCI DSS 4.0');
		expect(output).toContain('## SOC 2');
		expect(output).toContain('## CIS Controls');
		// Should show related findings as sub-items
		expect(output).toContain('DNSSEC not enabled');
		expect(output).toContain('No MTA-STS record');
	});

	it.each(['compact', 'full'] as const)('renders "not measured" instead of null/100 (null) for an ungraded scan [%s]', async (format) => {
		const { evaluateCompliance: evaluate, formatCompliance: fmt } = await import('../src/tools/map-compliance');
		const report = evaluate([], 'never-measured.example', null, null);
		const text = fmt(report, format);

		expect(text).toContain('not measured');
		expect(text).not.toContain('null');
		expect(text).not.toContain('/100');
		// The per-control column must not read as a failure verdict either.
		expect(text).not.toMatch(/\bFAIL\b/);
		expect(text.toLowerCase()).toContain('not assessed');
	});

	it('renders a partial verdict as implemented-but-flagged — non-certifying, distinct from both pass and fail (#815)', () => {
		// The google.com headline shape: SPF passed with one medium hygiene finding.
		const results = makeAllPassing().map((r) =>
			r.category === 'spf' ? makeCheckResult('spf', true, [{ title: 'TXT RRset exceeds UDP limit', severity: 'medium' }]) : r,
		);
		const report = evaluateCompliance(results, 'google.com', 85, 'B');
		const output = formatCompliance(report, 'full');

		const spfLine = output.split('\n').find((l) => l.includes('§4.4'));
		expect(spfLine).toBeDefined();
		expect(spfLine).toContain('PARTIAL');
		// Non-certifying wording: the control is implemented, the scan flagged it, and
		// the line must read as neither a certification nor a failed requirement.
		expect(spfLine).toContain('implemented but flagged');
		expect(spfLine).toContain('not certified');
		expect(spfLine).not.toMatch(/\bFAIL\b/);
		expect(spfLine).not.toMatch(/\bPASS\b(?!IVE)/);
		// The flag itself is still surfaced as a sub-item.
		expect(output).toContain('TXT RRset exceeds UDP limit');

		// Compact keeps the distinct '~' glyph and carries the finding.
		const compact = formatCompliance(report, 'compact');
		const compactSpfLine = compact.split('\n').find((l) => l.includes('§4.4'));
		expect(compactSpfLine).toContain('~');
		expect(compactSpfLine).toContain('TXT RRset exceeds UDP limit');
	});

	it('shows the partial count in the compact summary line only when above zero', () => {
		const partialOnly = evaluateCompliance(
			[makeCheckResult('spf', true, [{ title: 'TXT RRset exceeds UDP limit', severity: 'medium' }])],
			'partial.com',
			85,
			'B',
		);
		const nist = partialOnly.frameworks.nist_800_177;
		expect(nist.partial).toBeGreaterThan(0);
		expect(nist.passing).toBe(0);
		const partialLine = formatCompliance(partialOnly, 'compact')
			.split('\n')
			.find((l) => l.includes('NIST 800-177:'));
		expect(partialLine).toContain(`0/${nist.assessedControls} controls passing (0%) | ${nist.partial} partial`);

		const clean = formatCompliance(evaluateCompliance(makeAllPassing(), 'clean.com', 95, 'A+'), 'compact');
		expect(clean).not.toMatch(/\| \d+ partial/);
	});

	it('should not show related findings for passing controls in compact format', () => {
		const results = makeAllPassing();
		const report = evaluateCompliance(results, 'pass.com', 95, 'A+');
		const output = formatCompliance(report, 'compact');

		// Passing controls should not have finding text appended
		const spfLine = output.split('\n').find((l) => l.includes('§4.4'));
		expect(spfLine).toBeDefined();
		expect(spfLine).not.toContain(' — ');
	});
});

/**
 * A control must not be reported as PASS on the strength of a check that observed no
 * published record.
 *
 * `passed` answers "did this check penalize the domain", NOT "does the control exist".
 * A check for an absent-but-unpenalized control still returns `passed: true` — that is
 * the documented reason `recordPresent` exists (see `CheckResult.recordPresent`, which
 * is explicitly score-neutral so that nothing in the scoring path reads it). This mapper
 * was reading `passed`, so a domain with NO DNSSEC and NO CAA was reported as passing
 * NIST 800-177 (DNSSEC and CAA rows) — a published compliance claim the same scan simultaneously
 * contradicted with a high-severity "DNSSEC not enabled" finding.
 *
 * Measured 2026-08-19 against three live domains: cloudflare.com (DNSSEC signed,
 * `recordPresent: true`) correctly passed §4.4.3, while davidhf.com and codewithbullet.com
 * (both `recordPresent: false`, both carrying a HIGH "DNSSEC not enabled") ALSO passed it.
 * The control never discriminated.
 */
describe('map_compliance does not pass a control whose record was never published', () => {
	/**
	 * A check that COMPLETED, was not penalized, but published nothing.
	 *
	 * The flag pair is the shape MEASURED from production on 2026-08-19, not one invented
	 * in the mapper's own vocabulary: `check_dnssec` on davidhf.com and `check_caa` on the
	 * same domain both returned `passed: true` with `controlPresent: false` and
	 * `recordPresent: false` alongside a high/medium "not enabled" finding.
	 */
	function absentButUnpenalized(category: string, title: string, severity: string): CheckResult {
		return {
			category,
			passed: true,
			score: 60,
			controlPresent: false,
			recordPresent: false,
			findings: [{ category, title, severity, detail: '' }],
		} as CheckResult;
	}

	/**
	 * Counter-fixture for a split-signal or legacy producer that independently
	 * affirms the control even though its record-presence probe reported false.
	 * Current DNSSEC results no longer emit this pair (#793), but the shared mapper
	 * remains intentionally tolerant of persisted/external CheckResult values.
	 */
	function absentRecordsButControlActive(category: string): CheckResult {
		return {
			category,
			passed: true,
			score: 85,
			controlPresent: true,
			recordPresent: false,
			// `info`, not `medium`: since #726 a medium-or-worse finding is itself
			// disqualifying, and grading THAT here would test the severity floor rather
			// than the recordPresent-rebuttal clause this fixture exists for. A note that
			// the zone's signing is registry-managed is informational anyway.
			findings: [{ category, title: 'DNSSEC is registry-managed', severity: 'info', detail: '' }],
		} as CheckResult;
	}

	it('does not pass NIST §4.4.3 when the DNSSEC check observed no published record', () => {
		const results = makeAllPassing().map((r) =>
			r.category === 'dnssec' ? absentButUnpenalized('dnssec', 'DNSSEC not enabled', 'high') : r,
		);
		const report = evaluateCompliance(results, 'no-dnssec.com', 82, 'B');

		const control = report.frameworks.nist_800_177.mappings.find((m) => m.controlId === '§4.4.3');
		expect(control).toBeDefined();
		expect(control!.status).not.toBe('pass');
	});

	it('does not pass NIST §5.2.4 when the DANE check observed no published record', () => {
		const results = makeAllPassing().map((r) => (r.category === 'dane' ? absentButUnpenalized('dane', 'No DANE records', 'medium') : r));
		const report = evaluateCompliance(results, 'no-dane.com', 82, 'B');

		const control = report.frameworks.nist_800_177.mappings.find((m) => m.controlId === '§5.2.4');
		expect(control).toBeDefined();
		expect(control!.status).not.toBe('pass');
	});

	/**
	 * An explicit affirmative signal must keep passing. This guards the generic
	 * CheckResult contract for external or persisted producers that have independent
	 * control evidence despite a negative record-presence observation.
	 */
	it('still passes a split-signal result whose control is affirmatively active', () => {
		const results = makeAllPassing().map((r) => (r.category === 'dnssec' ? absentRecordsButControlActive('dnssec') : r));
		const report = evaluateCompliance(results, 'affirmed-control.example', 88, 'B');

		const control = report.frameworks.nist_800_177.mappings.find((m) => m.controlId === '§4.4.3');
		expect(control).toBeDefined();
		expect(control!.status).toBe('pass');
	});

	/**
	 * Over-correction guard. `recordPresent: undefined` means "this check does not report
	 * the signal" (spf, dkim, ssl, ns, http_security never set it) or "the query failed".
	 * Neither is evidence of absence, so behaviour must be unchanged for those.
	 */
	it('still passes a control whose check does not report the presence signal at all', () => {
		const results = makeAllPassing(); // no recordPresent anywhere
		const report = evaluateCompliance(results, 'silent-signal.com', 95, 'A');

		for (const control of report.frameworks.nist_800_177.mappings) {
			expect(control.status).toBe('pass');
		}
	});

	/**
	 * The second over-correction guard, and the reason this fix is not a one-line
	 * predicate swap. On a `web_only`/`non_mail` domain the scan already declares the
	 * mail-only categories NOT APPLICABLE and nulls their scores. Those categories also
	 * report `recordPresent: false` (there genuinely is no MTA-STS record), so failing on
	 * absence alone would newly report "NIST §5.2.5 MTA-STS — FAIL" against a domain that
	 * accepts no mail. That trades a false PASS for a false FAIL: the same defect wearing
	 * the opposite sign. A control the scan declared inapplicable has no verdict to give.
	 */
	it('reports a not-applicable category as not_assessed rather than failing it on absence', () => {
		const results = makeAllPassing().map((r) =>
			r.category === 'mta_sts' ? absentButUnpenalized('mta_sts', 'No MTA-STS or TLS-RPT records found', 'low') : r,
		);
		const report = evaluateCompliance(results, 'web-only.com', 82, 'B', ['mta_sts']);

		const control = report.frameworks.nist_800_177.mappings.find((m) => m.controlId === '§5.2.5');
		expect(control).toBeDefined();
		expect(control!.status).toBe('not_assessed');
		// And it must leave the denominator, not sit in it as a silent zero.
		expect(report.frameworks.nist_800_177.notAssessed).toBeGreaterThan(0);
	});
});

/**
 * `map_compliance` must render the SAME letter as every other rating surface.
 *
 * `ScanScore.grade` carries the engine's canonical NINE-band grade (A+/A/B+/B/C+/…);
 * the display SSOT is `displayGradeFor`, which `format-report.ts` uses for
 * `scan_domain`. This tool passed the raw nine-band value straight through, so the same
 * domain at the same score rendered `B+` here and `B` in `scan_domain` — measured
 * 2026-08-19 on codewithbullet.com (82 → "B+" vs "B") and davidhf.com (92 → "A+" vs "A",
 * where A+ additionally means ≥95 on the display scale).
 */
describe('map_compliance grade uses the display band SSOT', () => {
	const { restore } = setupFetchMock();
	afterEach(() => restore());

	it('never emits a letter outside the six-band display scale', async () => {
		globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
			const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
			const domain = 'band-ssot.com';
			if (url.includes('cloudflare-dns.com')) {
				if (url.includes('type=TXT') || url.includes('type=16')) {
					if (url.includes('_dmarc.')) return Promise.resolve(txtResponse(`_dmarc.${domain}`, ['v=DMARC1; p=quarantine']));
					if (url.includes('_domainkey.')) return Promise.resolve(createDohResponse([], []));
					return Promise.resolve(txtResponse(domain, ['v=spf1 include:_spf.google.com ~all']));
				}
				if (url.includes('type=NS') || url.includes('type=2')) return Promise.resolve(nsResponse(domain, [`ns1.${domain}.`]));
				if (url.includes('type=CAA') || url.includes('type=257')) return Promise.resolve(createDohResponse([], []));
				if (url.includes('type=A') || url.includes('type=1')) return Promise.resolve(dnssecResponse(domain, false));
				return Promise.resolve(createDohResponse([], []));
			}
			return Promise.resolve(httpResponse('OK'));
		});

		const { mapCompliance } = await import('../src/tools/map-compliance');
		const { nistScoreToGrade } = await import('@blackveil/dns-checks/scoring');
		const report = await mapCompliance('band-ssot.com');

		// Fixture-reachability guard: a null score would make the assertions vacuous.
		expect(report.score).not.toBeNull();
		expect(report.grade).toBe(nistScoreToGrade(report.score!));
		expect(['A+', 'A', 'B', 'C', 'D', 'F']).toContain(report.grade);
	});
});

describe('scope notice (DNS-layer indicator, not an attestation)', () => {
	const cases: Array<[string, () => CheckResult[]]> = [
		['mixed results', () => [makeCheckResult('spf', true), makeCheckResult('dmarc', false, [{ title: 'p=none', severity: 'medium' }])]],
		['all-pass', makeAllPassing],
		['no evidence', () => []],
	];

	it.each(cases)('is in structured and both text outputs for %s', (_name, build) => {
		const report = evaluateCompliance(build(), 'scope.example', 70, 'C');
		expect(report.scopeNotice).toBe(COMPLIANCE_SCOPE_NOTICE);
		expect(report.scopeNotice).toMatch(/not an audit, certification or attestation/);
		expect(report.scopeNotice.split(/\s+/).length).toBeLessThan(60);
		expect(formatCompliance(report, 'compact')).toContain(COMPLIANCE_SCOPE_NOTICE);
		expect(formatCompliance(report, 'full')).toContain(COMPLIANCE_SCOPE_NOTICE);
	});
});
