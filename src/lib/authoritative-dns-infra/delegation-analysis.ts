// SPDX-License-Identifier: BUSL-1.1

import { type Finding, createFinding } from '../scoring';
import { describeRcode } from '@blackveil/dns-checks';
import { SUBJECT_TERMS_METADATA_KEY } from '@blackveil/dns-checks/scoring';
import type { DelegationConsistencyEvidence } from './delegation-types';

function canonical(values: string[]): string {
	return [...new Set(values.map((value) => value.replace(/\.$/, '').toLowerCase()))].sort().join('|');
}

function sameSet(left: string[], right: string[]): boolean {
	return canonical(left) === canonical(right);
}

function addressesDiffer(parent: string[], current: string[] | undefined): boolean {
	if (current === undefined || current.length === 0) return false;
	return !sameSet(parent, current);
}

/** Which delegated servers were asked, and which of those gave no usable answer. */
function childCoverage(evidence: DelegationConsistencyEvidence) {
	const asked = new Set(evidence.childObservations.map((observation) => observation.nameserver));
	const notAsked = evidence.parentDelegationNs.filter((nameserver) => !asked.has(nameserver));
	const rejected: string[] = [];
	const unmeasured: string[] = [];
	for (const { nameserver, error, rcode, aaFlag } of evidence.childObservations) {
		if (!error && rcode !== undefined && rcode !== 0) rejected.push(`${nameserver} (${describeRcode(rcode)})`);
		else if (error || rcode === undefined || aaFlag === undefined) unmeasured.push(nameserver);
	}

	const total = Math.max(evidence.parentDelegationNs.length, asked.size);
	const askedText = `asked ${asked.size} of ${total} delegated nameservers for ${evidence.hostname}`;
	const gaps = [
		rejected.length > 0 ? `Refused or failed the query: ${rejected.join(', ')}.` : '',
		unmeasured.length > 0 ? `Not measured, because the query timed out or the connection failed: ${unmeasured.join(', ')}.` : '',
		notAsked.length > 0 ? `Not asked: ${notAsked.join(', ')}.` : '',
	]
		.filter(Boolean)
		.join(' ');

	return { askedText, gaps, rejected, unmeasured, notAsked };
}

export interface DelegationAnalysis {
	findings: Finding[];
	conclusive: boolean;
	failedChecks: string[];
}

/** Convert raw direct-DNS evidence into conservative, scored NS findings. */
export function analyzeDelegationConsistency(evidence: DelegationConsistencyEvidence): DelegationAnalysis {
	const findings: Finding[] = [];
	const failedChecks: string[] = [];
	const conclusiveChildren = evidence.childObservations.filter(
		(observation) => !observation.error && observation.rcode === 0 && typeof observation.aaFlag === 'boolean',
	);

	const parentSets = evidence.parentObservations
		.filter((observation) => !observation.error && observation.rcode === 0 && (observation.delegationNs?.length ?? 0) > 0)
		.map((observation) => canonical(observation.delegationNs ?? []));
	if (new Set(parentSets).size > 1) {
		failedChecks.push('parent_consistency');
		findings.push(
			createFinding(
				'ns',
				'Parent nameservers disagree on delegation',
				'medium',
				`Authoritative nameservers for ${evidence.parentZone} returned different NS delegations for ${evidence.hostname}. This can produce resolver-dependent routing during an incomplete registrar or registry update.`,
				{ parentObservations: evidence.parentObservations },
			),
		);
	}

	const nonAuthoritative = conclusiveChildren
		.filter((observation) => observation.aaFlag === false)
		.map((observation) => observation.nameserver);
	if (nonAuthoritative.length > 0) {
		failedChecks.push('authoritative_aa');
		const nonAuthoritativeList = nonAuthoritative.join(', ');
		findings.push(
			createFinding(
				'ns',
				'Delegated nameserver is not authoritative',
				'high',
				`The parent delegates ${evidence.hostname} to ${nonAuthoritativeList}, but direct RD=0 queries did not return the authoritative AA flag. Remove stale registrar delegation entries or provision the zone on those nameservers.`,
				{
					nonAuthoritativeNameservers: nonAuthoritative,
					evidenceMode: 'direct_dns_tcp',
					[SUBJECT_TERMS_METADATA_KEY]: [evidence.hostname, nonAuthoritativeList],
				},
			),
		);
	}

	const childMismatches = conclusiveChildren.filter(
		(observation) => observation.aaFlag === true && !sameSet(observation.publishedNs ?? [], evidence.parentDelegationNs),
	);
	if (childMismatches.length > 0) {
		failedChecks.push('parent_child_ns_match');
		const mismatchedNameservers = childMismatches.map((observation) => observation.nameserver).join(', ');
		findings.push(
			createFinding(
				'ns',
				'Parent and child NS sets do not match',
				'high',
				`The parent delegation for ${evidence.hostname} does not match the NS set published by ${mismatchedNameservers}. Resolvers may use stale or unintended authoritative servers until both sides are aligned.`,
				{
					parentNs: evidence.parentDelegationNs,
					childObservations: childMismatches,
					evidenceMode: 'direct_dns_tcp',
					[SUBJECT_TERMS_METADATA_KEY]: [evidence.hostname, mismatchedNameservers],
				},
			),
		);
	}

	const missingGlue = evidence.glue
		.filter((observation) => observation.parentIpv4.length === 0 && observation.parentIpv6.length === 0)
		.map((observation) => observation.nameserver);
	if (missingGlue.length > 0) {
		failedChecks.push('in_bailiwick_glue');
		findings.push(
			createFinding(
				'ns',
				'In-bailiwick nameserver glue is missing',
				'high',
				`${missingGlue.join(', ')} ${missingGlue.length === 1 ? 'is' : 'are'} inside ${evidence.hostname} but the parent referral supplied no A or AAAA glue. This creates a circular dependency that can make the delegation unreachable. Publish glue at the registrar or registry.`,
				// SQ-74: a circular in-bailiwick delegation is a genuinely broken control, not a
				// graded deficiency — declared structurally so a reword cannot silently un-zero `ns`
				// (a critical category in every profile), matching SQ-68's precedent for DNSSEC.
				{ missingGlueNameservers: missingGlue, evidenceMode: 'direct_dns_tcp', missingControl: true },
			),
		);
	}

	const staleGlue = evidence.glue.filter(
		(observation) =>
			addressesDiffer(observation.parentIpv4, observation.currentIpv4) ||
			addressesDiffer(observation.parentIpv6, observation.currentIpv6),
	);
	if (staleGlue.length > 0) {
		failedChecks.push('glue_address_match');
		findings.push(
			createFinding(
				'ns',
				'Parent glue addresses are stale',
				'medium',
				`Parent glue for ${staleGlue.map((observation) => observation.nameserver).join(', ')} does not match the nameservers' current A/AAAA records. Update host/glue records at the registrar to prevent intermittent delegation failures.`,
				{ staleGlue, evidenceMode: 'direct_dns_tcp' },
			),
		);
	}

	const conclusive = evidence.parentDelegationNs.length > 0 && conclusiveChildren.some((observation) => observation.aaFlag === true);
	const coverage = childCoverage(evidence);
	const coverageMetadata = {
		evidenceMode: 'direct_dns_tcp',
		checkedAt: evidence.checkedAt,
		[SUBJECT_TERMS_METADATA_KEY]: [evidence.hostname, ...evidence.parentDelegationNs],
	};
	if (findings.length === 0 && conclusive) {
		const answered = conclusiveChildren.length;
		const detail =
			`Direct DNS-over-TCP checks ${coverage.askedText}; ${answered} answered authoritatively with an NS set that matches ` +
			`the parent delegation, and required in-bailiwick glue is present.`;
		findings.push(
			createFinding(
				'ns',
				'Parent/child delegation and glue are consistent',
				'info',
				coverage.gaps ? `${detail} ${coverage.gaps}` : detail,
				coverageMetadata,
			),
		);
	} else if (coverage.rejected.length > 0) {
		// A refusal is the server's own answer. A timeout alone is not reported as a finding:
		// it comes and goes between runs, and a finding that does reads as a change.
		findings.push(
			createFinding(
				'ns',
				'Some delegated nameservers gave no usable answer',
				'info',
				`Direct DNS-over-TCP checks ${coverage.askedText}. ${coverage.gaps}`,
				coverageMetadata,
			),
		);
	}

	return { findings, conclusive, failedChecks };
}
