// SPDX-License-Identifier: BUSL-1.1
import { afterEach, describe, expect, it } from 'vitest';
import { setupFetchMock } from './helpers/dns-mock';
import { collectEmailFindings } from './helpers/email-finding-scenarios';

const { restore } = setupFetchMock();
afterEach(() => restore());

/** Finding titles that report something absent; the explanation must not call it present. */
const REPORTS_ABSENCE =
	/^No (?:SPF|DMARC|DKIM records|MTA-STS|TLS-RPT|BIMI record|DANE|PTR|A record|MX and)|^TLS-RPT record missing$/;
/** Explanation wording that claims the record is there. */
const CLAIMS_PRESENCE =
	/Records? Present|Record Published(?! Without)|record is published|records? (?:is|are) published|is configured|Record Configured|Validated/i;
/** Explanation wording that claims the record is absent. */
const CLAIMS_ABSENCE = /^No .*(?:Record|Published)|No (?:v=spf1 )?(?:TXT )?record was found|No DKIM public key was found/i;
/** Titles about a record that exists. */
const REPORTS_PRESENCE =
	/^(?:Multiple|Invalid|Dangling MX|MX points|MX records found|Single MX|Permissive|Revoked|Weak|Legacy|Malformed|DMARC (?:policy|properly|not applied)|MTA-STS (?:policy|properly|in testing|max_age|missing id)|TLS-RPT (?:record configured|record missing reporting|invalid)|BIMI (?:record|logo)|Listed on|MX server IP listed|SPF record configured)/;

describe('explain_finding on the findings the email checks emit', () => {
	it('explains each finding at its own severity without contradicting what is published', async () => {
		const { explainFinding } = await import('../src/tools/explain-finding');
		const findings = await collectEmailFindings();
		const problems: string[] = [];

		for (const finding of findings) {
			const result = explainFinding(finding.category, finding.severity, finding.detail);
			const said = `${result.title}. ${result.explanation}`;
			const where = `${finding.category} ${finding.severity} "${finding.title}" -> ${result.matchedSignature ?? result.title}`;
			if (!result.matchedSignature) problems.push(`no explanation of this finding: ${where}`);
			if (result.severity !== finding.severity) problems.push(`severity became ${result.severity}: ${where}`);
			if (REPORTS_ABSENCE.test(finding.title) && CLAIMS_PRESENCE.test(said.replace(/\bNo\b[^.]*/g, ''))) problems.push(`claims presence: ${where}`);
			if (REPORTS_PRESENCE.test(finding.title) && (CLAIMS_ABSENCE.test(result.title) || CLAIMS_ABSENCE.test(result.explanation))) {
				problems.push(`claims absence: ${where}`);
			}
		}

		expect([...new Set(problems)]).toEqual([]);
		// The scenarios must keep reaching the checks: a broken mock would leave only error findings.
		expect([...new Set(findings.map((finding) => finding.category))].sort()).toEqual(
			['bimi', 'dane', 'dkim', 'dmarc', 'mta_sts', 'mx', 'mx_reputation', 'rbl', 'spf', 'subdomailing', 'tlsrpt'],
		);
		expect(new Set(findings.map((finding) => finding.title.replace(/z\d+\.test/, 'Z'))).size).toBeGreaterThan(150);
	});

	it.each([
		['RBL', 'high', '192.0.2.10 is listed on SpamCop.', 'RBL_LISTED'],
		['MX', 'info', 'No MX records, and SPF publishes "-all" (hard fail).', 'MX_NON_MAIL_HARD_FAIL'],
		['SPF', 'info', 'No SPF (v=spf1) TXT record found for a.test. (expected — no MX records)', 'SPF_NO_RECORD'],
		['DMARC', 'info', 'No DMARC record found at _dmarc.a.test. (not applicable — this non-apex host has no MX)', 'DMARC_NO_RECORD'],
		['DMARC', 'critical', 'No DMARC record found at _dmarc.a.test. (escalated — lookalike domains)', 'DMARC_NO_RECORD'],
		['DKIM', 'info', 'No DKIM records were found for a.test (expected — domain SPF policy rejects all outbound mail)', 'DKIM_NO_RECORDS'],
		['MTA_STS', 'info', 'No MTA-STS TXT record found at _mta-sts.a.test. (not applicable)', 'MTA_STS_ABSENT'],
		['SPF', 'high', 'Check timed out', 'SPF_CHECK_ERROR'],
	])('keeps %s %s after a downgrade, escalation or listing', async (checkType, severity, detail, signature) => {
		const { explainFinding } = await import('../src/tools/explain-finding');
		const result = explainFinding(checkType, severity, detail);
		expect(result.matchedSignature).toBe(signature);
		expect(result.severity).toBe(severity);
	});

	it.each([
		['an include', ['v=spf1 include:o.test -all'], 'SPF_TARGET_ALLOWS_ANY', /remove the include or redirect.*owner of the target/i],
		['a redirect', ['v=spf1 redirect=o.test'], 'SPF_TARGET_ALLOWS_ANY', /remove the include or redirect.*owner of the target/i],
		['a direct +all', ['v=spf1 +all'], 'SPF_PERMISSIVE_ALL', /^Replace "\+all"/],
	])('advises on the record at fault when %s lets anyone send', async (_label, own, signature, advice) => {
		const { checkSPF } = await import('@blackveil/dns-checks');
		const { explainFinding } = await import('../src/tools/explain-finding');
		const zone: Record<string, string[]> = { 'a.test': own, 'o.test': ['v=spf1 +all'] };
		const finding = (await checkSPF('a.test', async (name) => zone[name] ?? [])).findings.find((f) => f.severity === 'critical')!;
		const result = explainFinding('SPF', finding.severity, finding.detail);
		expect(result.matchedSignature).toBe(signature);
		expect(result.severity).toBe('critical');
		expect(result.recommendation).toMatch(advice);
		expect(explainFinding('SPF', finding.severity, `${finding.title}. ${finding.detail}`).matchedSignature).toBe(signature);
	});

	it.each([
		['the own record', ['v=spf1 ip4:0.0.0.0/0 -all']],
		['an include', ['v=spf1 include:o.test -all']],
	])('advises on the address range when one in %s lets anyone send', async (_label, own) => {
		const { checkSPF } = await import('@blackveil/dns-checks');
		const { explainFinding } = await import('../src/tools/explain-finding');
		const zone: Record<string, string[]> = { 'a.test': own, 'o.test': ['v=spf1 ip6:::/0 -all'] };
		const finding = (await checkSPF('a.test', async (name) => zone[name] ?? [])).findings.find((f) => f.severity === 'critical')!;
		for (const detail of [finding.detail, `${finding.title}. ${finding.detail}`]) {
			const result = explainFinding('SPF', finding.severity, detail);
			expect(result.matchedSignature).toBe('SPF_ALLOWS_EVERY_ADDRESS');
			expect(result.recommendation).toMatch(/^Replace the range/);
		}
	});

	it('keeps the severity and asserts no presence when an email detail is unknown or absent', async () => {
		const { explainFinding } = await import('../src/tools/explain-finding');
		for (const checkType of ['RBL', 'MX_REPUTATION', 'TLSRPT', 'SPF']) {
			const result = explainFinding(checkType, 'info');
			expect(result.title).not.toBe('Security Check Complete');
			expect(result.severity).toBe('info');
		}
		expect(explainFinding('RBL', 'high').severity).toBe('high');
		expect(explainFinding('MX', 'high').severity).toBe('high');
		expect(explainFinding('MX', 'info').title).not.toMatch(/present/i);
		expect(explainFinding('SUBDOMAILING', 'info').title).not.toMatch(/no .*risk/i);
	});
});
