// SPDX-License-Identifier: BUSL-1.1

/**
 * NS (Name Server) check tool.
 * Thin wrapper around @blackveil/dns-checks — delegates all logic to the shared package.
 */

import { checkNS } from '@blackveil/dns-checks';
import type { ZoneContext } from '@blackveil/dns-checks';
import { analyzeDelegationConsistency } from '../lib/authoritative-dns-infra/delegation-analysis';
import {
	type InfraProbeBinding,
	fetchDelegationConsistencyEvidence,
} from '../lib/authoritative-dns-infra/probe-client';
import { queryDns } from '../lib/dns';
import { makeQueryDNS } from '../lib/dns-query-adapter';
import { resolveZoneApex } from '../lib/zone-apex';
import type { QueryDnsOptions } from '../lib/dns-types';
import { buildCheckResult, type CheckResult, type Finding } from '../lib/scoring';

const HEALTHY_TITLE = 'Nameservers properly configured';
const NO_RESULT_NOTE =
	'Asking the delegated nameservers directly gave no result this time, so whether each one answers authoritatively was not measured.';
const CUT_SHORT_NOTE =
	'The direct check of the delegated nameservers was cut short at its time limit, so it is incomplete: a nameserver that was not heard from was not measured.';

export interface NsCheckOptions {
	/** Optional service binding that can query parent and child authoritative servers directly over TCP/53. */
	infraProbe?: InfraProbeBinding;
}

/**
 * Say on the healthy summary that the direct check gave no result. It goes in the detail,
 * not in a finding of its own: an outage comes and goes, and the title must not.
 */
function withDirectCheckNote(findings: Finding[], note = NO_RESULT_NOTE): Finding[] {
	return findings.map((finding) =>
		finding.title === HEALTHY_TITLE
			? {
					...finding,
					detail: `${finding.detail} ${note}`,
				}
			: finding,
	);
}

/** Say it on the healthy summary, or on the first finding when there is no such summary, so the text always says it. */
function withCutShortNote(findings: Finding[]): Finding[] {
	if (findings.some((finding) => finding.title === HEALTHY_TITLE)) return withDirectCheckNote(findings, CUT_SHORT_NOTE);
	return findings.map((finding, index) => (index === 0 ? { ...finding, detail: `${finding.detail} ${CUT_SHORT_NOTE}` } : finding));
}

/**
 * Check nameserver configuration for a domain.
 * Validates NS records, diversity, SOA posture, and — when BV_INFRA_PROBE is
 * available — parent/child delegation, authoritative AA, and glue consistency.
 */
export async function checkNs(
	domain: string,
	dnsOptions?: QueryDnsOptions,
	zone?: ZoneContext,
	options: NsCheckOptions = {},
): Promise<CheckResult> {
	const resolvedZone = zone ?? (await resolveZoneApex(domain, dnsOptions));
	const base = await checkNS(
		domain,
		makeQueryDNS(dnsOptions),
		{
			timeout: dnsOptions?.timeoutMs ?? 5000,
			zone: resolvedZone,
			rawQueryDNS: async (d, type, dnssecFlag) => {
				const resp = await queryDns(d, type as Parameters<typeof queryDns>[1], dnssecFlag ?? false, dnsOptions);
				// `Status` is the DoH rcode: it lets the package tell a measured empty answer
				// (NOERROR/NXDOMAIN) from a SERVFAIL/REFUSED it must not read as "no address".
				return { AD: resp.AD, Answer: resp.Answer, Status: resp.Status };
			},
		},
	) as CheckResult;

	// An inherited subdomain is not itself delegated, and a failed core check
	// lacks enough evidence to safely enrich. Self-hosts without the optional
	// binding retain the exact worker-only behavior.
	if (!options.infraProbe || !resolvedZone.isApex || base.checkStatus === 'error') return base;

	try {
		const evidence = await fetchDelegationConsistencyEvidence(resolvedZone.zoneApex, options.infraProbe);
		const analysis = analyzeDelegationConsistency(evidence);
		const riskFindings = analysis.findings.filter((finding) => finding.severity !== 'info');
		// The analyzer draws nothing from a server that did not answer, so a defect it finds in a
		// cut-short probe was proved and is scored. Its info findings are not kept: they would
		// be a clean verdict on servers nobody heard from.
		if (evidence.partial) {
			const answered = evidence.childObservations.filter((observation) => !observation.error).map((observation) => observation.nameserver);
			const outcome =
				riskFindings.length > 0
					? buildCheckResult('ns', withCutShortNote([...base.findings.filter((finding) => finding.title !== HEALTHY_TITLE), ...riskFindings]))
					: { findings: withCutShortNote(base.findings) };
			return {
				...base,
				...outcome,
				// Keeps the unfinished answer out of the cache, so the next direct check asks again. Scoring does not read it.
				partial: true,
				metadata: {
					...base.metadata,
					delegationEvidenceMode: 'partial',
					delegationCheckedAt: evidence.checkedAt,
					delegationAnswered: answered,
					delegationUnanswered: evidence.parentDelegationNs.filter((nameserver) => !answered.includes(nameserver)),
					...(riskFindings.length > 0 ? { delegationFailedChecks: analysis.failedChecks } : {}),
				},
			};
		}
		if (analysis.findings.length === 0) {
			return {
				...base,
				findings: withDirectCheckNote(base.findings),
				metadata: { ...base.metadata, delegationEvidenceMode: 'inconclusive' },
			};
		}

		const hasRiskFinding = riskFindings.length > 0;
		// No server answered authoritatively and nothing was found wrong: report who was
		// asked without recomputing the core result.
		if (!hasRiskFinding && !analysis.conclusive) {
			return {
				...base,
				findings: [...base.findings, ...analysis.findings],
				metadata: { ...base.metadata, delegationEvidenceMode: 'inconclusive' },
			};
		}
		const baseFindings = hasRiskFinding
			? base.findings.filter((finding) => finding.title !== HEALTHY_TITLE)
			: base.findings;
		const rebuilt = buildCheckResult('ns', [...baseFindings, ...analysis.findings]);
		return {
			...base,
			...rebuilt,
			metadata: {
				...base.metadata,
				delegationEvidenceMode: 'direct_dns_tcp',
				delegationCheckedAt: evidence.checkedAt,
				delegationFailedChecks: analysis.failedChecks,
			},
		};
	} catch {
		// Optional enrichment is fail-soft. A probe outage is not evidence that the
		// domain's delegation is bad and must never alter the core NS score.
		return {
			...base,
			findings: withDirectCheckNote(base.findings),
			metadata: { ...base.metadata, delegationEvidenceMode: 'probe_unavailable' },
		};
	}
}
