// SPDX-License-Identifier: BUSL-1.1

/**
 * Validate Fix tool.
 * Re-checks a specific DNS control after a user applies a fix.
 * Bypasses the scan result cache, runs the single check and evaluates the result. DNS caches still apply.
 * Returns a verdict: fixed, partial, not_fixed — or not_assessed when the check
 * itself did not complete (`checkStatus` 'error' | 'timeout'), because `passed` is
 * "did not penalize", NOT a verdict, and a transient scanner-side failure returns
 * `passed: false, score: 0` (issue #889; the `passed`-as-verdict class of #705/#706/#725/#809).
 */

import type { OutputFormat } from '../handlers/tool-args';
import { isDmarcRecord } from '@blackveil/dns-checks';
import type { CheckResult, Finding, Severity } from '@blackveil/dns-checks/scoring';
import { dmarcPolicyTag, dmarcRecordInheritedFromParent, sanitizeMetadataString } from '@blackveil/dns-checks/scoring';
import { queryTxtRecordsWithRcode, type DohResponse, type QueryDnsOptions } from '../lib/dns';
import { sanitizeOutputText } from '../lib/output-sanitize';
import { checkSpf } from './check-spf';
import { checkDmarc, hasRepeatedDmarcPolicy } from './check-dmarc';
import { checkDkim } from './check-dkim';
import { checkDnssec } from './check-dnssec';
import { checkSsl } from './check-ssl';
import { checkMtaSts } from './check-mta-sts';
import { checkNs } from './check-ns';
import { checkCaa } from './check-caa';
import { checkBimi } from './check-bimi';
import { checkTlsrpt } from './check-tlsrpt';
import { checkHttpSecurity } from './check-http-security';
import { checkDane } from './check-dane';
import { isCompletedCheck } from '../lib/ungraded-display';

/** Map of check names to their check functions. */
const CHECK_FUNCTIONS: Record<string, (domain: string, dnsOptions?: QueryDnsOptions) => Promise<CheckResult>> = {
	spf: (d, o) => checkSpf(d, o),
	dmarc: (d, o) => checkDmarc(d, o),
	dkim: (d, o) => checkDkim(d, undefined, o),
	dnssec: (d, o) => checkDnssec(d, o),
	ssl: (d) => checkSsl(d),
	mta_sts: (d, o) => checkMtaSts(d, o),
	ns: (d, o) => checkNs(d, o),
	caa: (d, o) => checkCaa(d, o),
	bimi: (d, o) => checkBimi(d, o),
	tlsrpt: (d, o) => checkTlsrpt(d, o),
	http_security: (d) => checkHttpSecurity(d),
	dane: (d, o) => checkDane(d, o),
};

/**
 * Verdict types for a validation check.
 *
 * `not_assessed` is NOT a soft `not_fixed` — it is the ABSENCE of a verdict (same vocabulary
 * as map_compliance's `ComplianceStatus`): the live re-check never completed, so nothing
 * about the fix was observed. The caller should retry, not remediate.
 */
export type ValidateFixVerdict = 'fixed' | 'partial' | 'not_fixed' | 'not_assessed';

/** Result of validating a fix. */
export interface ValidateFixResult {
	domain: string;
	check: string;
	verdict: ValidateFixVerdict;
	liveRecord: string | null;
	expectedMatch: boolean | null;
	resolvedFindings: string[];
	remainingFindings: string[];
	newFindings: string[];
	hint: string | null;
}

/** Severity levels considered blocking for a "fixed" verdict. */
const BLOCKING_SEVERITIES = new Set<Severity>(['critical', 'high']);

/** Severity levels that indicate partial progress (not fully fixed but improved). */
const PARTIAL_SEVERITIES = new Set<Severity>(['medium', 'low']);

/**
 * Extract the most relevant live record from check result findings.
 * Looks for record content in finding details.
 */
function extractLiveRecord(findings: Finding[]): string | null {
	for (const f of findings) {
		// Look for common DNS record patterns in finding detail text
		if (f.detail && f.severity !== 'critical') {
			const recordPatterns = [/v=spf1[^"']*/i, /v=DMARC1[^"']*/i, /v=DKIM1[^"']*/i, /v=STSv1[^"']*/i, /v=TLSRPTv1[^"']*/i];
			for (const pattern of recordPatterns) {
				const match = f.detail.match(pattern);
				if (match) return match[0].trim();
			}
		}
	}
	// Fallback: use first non-critical finding detail as the live record indicator
	const nonCritical = findings.find((f) => f.severity !== 'critical' && f.detail.length > 0);
	return nonCritical ? sanitizeOutputText(nonCritical.detail, 500) : null;
}

type RecordEvidence = Pick<ValidateFixResult, 'liveRecord' | 'expectedMatch'> & { observation: string; repeatedPolicy?: boolean };

/**
 * Reuse the same per-call TXT answer as the check. Finding details are prose
 * and display metadata is sanitized and truncated. Neither proves publication.
 */
async function readTxtEvidence(
	domain: string,
	check: 'spf' | 'dmarc',
	result: CheckResult,
	expected: string | undefined,
	options: QueryDnsOptions,
): Promise<RecordEvidence> {
	const unknown = { liveRecord: null, expectedMatch: null };
	if (check === 'dmarc' && dmarcRecordInheritedFromParent(result)) {
		return { ...unknown, observation: 'Inherited DMARC policy. No local record to compare.' };
	}

	const name = check === 'dmarc' ? `_dmarc.${domain}` : domain;
	const answer = await queryTxtRecordsWithRcode(name, options);
	const records = answer.records.filter(check === 'dmarc' ? isDmarcRecord : (text) => /^v=spf1(?:\s|$)/i.test(text.trim()));
	if (answer.rcode !== 0 || records.length !== 1) {
		return { ...unknown, observation: 'No unique local TXT record to compare.' };
	}

	const observed = records[0];
	const expectedMatch = expected?.trim() ? observed === expected : null;
	if (check === 'spf') {
		return { liveRecord: sanitizeOutputText(sanitizeMetadataString(observed), 512), expectedMatch, observation: '' };
	}

	// Neither the expected value nor the published DMARC string belongs in
	// output or logs. Reporting addresses can appear inside malformed tags.
	if (hasRepeatedDmarcPolicy(observed)) {
		return {
			liveRecord: null,
			expectedMatch,
			repeatedPolicy: true,
			observation: 'Repeated policy tags. Review the record and keep one p= tag.',
		};
	}
	const policy = dmarcPolicyTag(result);
	const observation = policy === 'reject' || policy === 'quarantine' || policy === 'none' ? `Observed DMARC policy p=${policy}.` : '';
	return { liveRecord: null, expectedMatch, observation };
}

/**
 * Validate whether a DNS fix has been applied by re-running the relevant check.
 *
 * @param domain - Validated, sanitized domain
 * @param check - Check name (e.g., 'spf', 'dmarc')
 * @param expected - Optional expected DNS record value to verify
 * @param dnsOptions - Optional DNS query options
 * @returns Validation result with verdict
 */
export async function validateFix(
	domain: string,
	check: string,
	expected?: string,
	dnsOptions?: QueryDnsOptions,
): Promise<ValidateFixResult> {
	const checkFn = CHECK_FUNCTIONS[check];
	if (!checkFn) {
		throw new Error(`Invalid check name: ${check}`);
	}

	// Share a per-verification cache so the comparison sees the very same TXT
	// answer as the check. A new request still starts with a fresh measurement.
	const txtCheck = check === 'dmarc' || check === 'spf';
	const options = txtCheck ? { ...dnsOptions, queryCache: dnsOptions?.queryCache ?? new Map<string, Promise<DohResponse>>() } : dnsOptions;
	const result = await checkFn(domain, options);

	// The check did not COMPLETE (transient DNS/fetch failure, robots abstention, WAF stall →
	// `checkStatus` 'error' | 'timeout'). Its `passed: false` / `score: 0` describe the
	// abstention, not the fix, so reading them as a verdict would report a live-but-
	// unmeasured control as `not_fixed`. Short-circuit to the absence-of-verdict value.
	if (!isCompletedCheck(result)) {
		const abstention = result.findings.find((f: Finding) => f.metadata?.inconclusive === true) ?? result.findings[0];
		return {
			domain,
			check,
			verdict: 'not_assessed',
			liveRecord: null,
			expectedMatch: null,
			resolvedFindings: [],
			remainingFindings: [],
			newFindings: [],
			hint:
				abstention && check !== 'dmarc'
					? `NOT ASSESSED: ${sanitizeOutputText(abstention.title, 200)} — ${sanitizeOutputText(abstention.detail, 300)} Retry to re-measure.`
					: 'NOT ASSESSED: the live re-check did not complete. Retry to re-measure.',
		};
	}

	// Classify findings by severity
	const blockingFindings = result.findings.filter((f: Finding) => BLOCKING_SEVERITIES.has(f.severity));
	const partialFindings = result.findings.filter((f: Finding) => PARTIAL_SEVERITIES.has(f.severity));
	const remainingTitles = [...blockingFindings, ...partialFindings].map((f) => f.title);
	const resolvedTitles: string[] = [];

	// Determine verdict
	let verdict: ValidateFixVerdict;
	if (blockingFindings.length === 0 && result.passed) {
		verdict = partialFindings.length > 0 || (txtCheck && result.partial) ? 'partial' : 'fixed';
	} else {
		verdict = 'not_fixed';
	}

	let liveRecord: string | null;
	let expectedMatch: boolean | null = null;
	let observation = '';
	if (txtCheck && options) {
		const evidence = await readTxtEvidence(domain, check, result, expected, options);
		({ liveRecord, expectedMatch, observation } = evidence);
		if (evidence.repeatedPolicy) verdict = 'not_fixed';
		if (expectedMatch === false) {
			observation += ' The published record differs from the expected value.';
			verdict = 'not_fixed';
		} else if (expected?.trim() && expectedMatch === null && verdict === 'fixed') {
			verdict = 'not_assessed';
		}
		if (result.partial) observation += ' Some checks could not complete. Retry to verify them.';
	} else {
		liveRecord = extractLiveRecord(result.findings);
		if (expected?.trim()) {
			expectedMatch = liveRecord
				? liveRecord.includes(expected) || expected.includes(liveRecord)
				: result.findings.some((f: Finding) => f.detail.includes(expected));
		}
	}

	// Generate a hint for not_fixed results
	let hint: string | null = null;
	if (verdict === 'not_fixed' && blockingFindings.length > 0) {
		const topFinding = blockingFindings[0];
		hint = `${topFinding.severity.toUpperCase()}: ${sanitizeOutputText(topFinding.title, 200)}`;
		if (check !== 'dmarc') hint += ` — ${sanitizeOutputText(topFinding.detail, 300)}`;
	}

	if (observation) hint = [observation.trim(), hint].filter(Boolean).join(' ');

	return {
		domain,
		check,
		verdict,
		liveRecord,
		expectedMatch,
		resolvedFindings: resolvedTitles,
		remainingFindings: remainingTitles,
		newFindings: [],
		hint,
	};
}

/**
 * Format a ValidateFixResult as human-readable text.
 *
 * @param result - The validation result to format
 * @param format - Output format ('compact' or 'full')
 */
export function formatValidateFix(result: ValidateFixResult, format: OutputFormat = 'full'): string {
	const verdictLabel = result.verdict.toUpperCase().replace('_', ' ');

	if (format === 'compact') {
		const parts = [`Validate Fix: ${result.domain} [${result.check}] — ${verdictLabel}`];
		if (result.liveRecord) {
			parts.push(`Live: ${sanitizeOutputText(result.liveRecord, 200)}`);
		}
		if (result.expectedMatch !== null) {
			parts.push(`Expected match: ${result.expectedMatch ? 'yes' : 'no'}`);
		}
		if (result.remainingFindings.length > 0) {
			parts.push(`Remaining: ${result.remainingFindings.map((f) => sanitizeOutputText(f, 100)).join(', ')}`);
		}
		if (result.hint) {
			parts.push(`Hint: ${sanitizeOutputText(result.hint, 300)}`);
		}
		return parts.join('\n');
	}

	// Full format
	const lines: string[] = [];
	lines.push(`# Fix Validation: ${result.domain}`);
	lines.push(`Check: ${result.check}`);
	lines.push(`Verdict: ${verdictLabel}`);
	lines.push('');

	if (result.liveRecord) {
		lines.push('## Live Record');
		lines.push(`  ${sanitizeOutputText(result.liveRecord, 500)}`);
		lines.push('');
	}

	if (result.expectedMatch !== null) {
		lines.push(`Expected Record Match: ${result.expectedMatch ? 'YES' : 'NO'}`);
		lines.push('');
	}

	if (result.remainingFindings.length > 0) {
		lines.push('## Remaining Findings');
		for (const finding of result.remainingFindings) {
			lines.push(`  - ${sanitizeOutputText(finding, 200)}`);
		}
		lines.push('');
	}

	if (result.hint) {
		lines.push('## Suggested Next Step');
		lines.push(`  ${sanitizeOutputText(result.hint, 500)}`);
	}

	return lines.join('\n');
}
