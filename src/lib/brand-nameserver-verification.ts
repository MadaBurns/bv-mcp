// SPDX-License-Identifier: BUSL-1.1

/**
 * Confirms a candidate's nameserver evidence where it is decided, instead of from the candidate's own answers.
 *
 * Two facts are needed, both read over TCP/53 by the existing delegation-consistency probe
 * (`BV_INFRA_PROBE`, route `/probe/delegation-consistency`):
 *
 *   1. the parent zone delegates the candidate to nameservers under the brand's apex, all of them;
 *   2. at least one of those nameservers answers authoritatively (AA=1) with the candidate's NS records.
 *
 * The second fact is the brand's own statement: only the operator of the brand's nameservers can serve the zone.
 *
 * Probes run one at a time. One probe opens up to four sockets, and a Worker invocation shares its six
 * outgoing connections with the sidecar it calls.
 */

import { isBrandNameserver } from '../tenants/discovery/ns-correlator';
import { fetchDelegationConsistencyEvidence, INFRA_PROBE_TIMEOUT_MS, type InfraProbeBinding } from './authoritative-dns-infra/probe-client';
import type { DelegationConsistencyEvidence } from './authoritative-dns-infra/delegation-types';
import type { BrandEvidenceObservation, NameserverVerification } from './brand-evidence';
import { getRegistrableDomain } from './public-suffix';

/** Most probe calls one audit makes, repeats included. Candidates past it stay unverified. */
export const MAX_NAMESERVER_PROBES = 40;
/** Most wall-clock time one audit spends on probes, inside the audit's own deadline. */
export const NAMESERVER_PROBE_BUDGET_MS = 45_000;

const UNAVAILABLE: NameserverVerification = { status: 'unavailable' };

function normalizeHost(host: string): string {
	return host.trim().toLowerCase().replace(/\.$/, '');
}

/**
 * True when the candidate's nameserver evidence points at the brand's own nameservers, so checking it at the
 * source can settle ownership. A plain overlap on a third party's nameservers cannot, so it is never probed.
 */
export function claimsBrandNameservers(observations: readonly BrandEvidenceObservation[] | undefined, brandDomain: string): boolean {
	const brandApex = getRegistrableDomain(brandDomain) ?? brandDomain;
	return (observations ?? []).some(({ signal, tier, metadata }) => {
		if (signal === 'ns' && metadata?.matchType === 'in_bailiwick') return true;
		if (tier !== 1 || !Array.isArray(metadata?.signalTypes) || !metadata.signalTypes.includes('ns')) return false;
		// The graph keeps the value of the strongest signal only. When that is the nameserver, it must be the brand's.
		if (metadata.signalType !== 'ns' || typeof metadata.signalValue !== 'string') return true;
		return metadata.signalValue.split(/[\s,;|]+/).some((host) => isBrandNameserver(host, brandApex));
	});
}

/** Read the two facts out of one probe answer. */
export function assessBrandDelegation(
	candidate: string,
	brandDomain: string,
	evidence: DelegationConsistencyEvidence,
): NameserverVerification {
	const delegated = evidence.parentDelegationNs.map(normalizeHost);
	if (normalizeHost(evidence.hostname ?? '') !== normalizeHost(candidate) || delegated.length === 0) return UNAVAILABLE;

	const brandApex = getRegistrableDomain(brandDomain) ?? brandDomain;
	if (!delegated.every((host) => isBrandNameserver(host, brandApex))) return { status: 'not_confirmed' };

	const servers = evidence.childObservations.filter((answer) => delegated.includes(normalizeHost(answer.nameserver)));
	const authoritative = servers.filter(
		(answer) => !answer.error && answer.rcode === 0 && answer.aaFlag === true && (answer.publishedNs ?? []).length > 0,
	);
	if (authoritative.length > 0) {
		return { status: 'verified', nameservers: authoritative.map((answer) => normalizeHost(answer.nameserver)) };
	}
	// A brand nameserver that did not answer could have confirmed the zone, so silence is not a refusal.
	const everyServerAnswered = servers.length > 0 && servers.every((answer) => !answer.error && typeof answer.rcode === 'number');
	return everyServerAnswered ? { status: 'not_confirmed' } : UNAVAILABLE;
}

export interface VerifyBrandNameserversOptions {
	infraProbe?: InfraProbeBinding;
	/** Epoch-ms deadline of the audit. No probe starts that could outlive it. */
	deadlineMs?: number;
	signal?: AbortSignal;
	now?: () => number;
}

/**
 * Check each candidate, in order, within the probe count and time limits. A candidate that was not reached,
 * or whose probe failed twice, is `unavailable`. Never throws.
 */
export async function verifyBrandNameservers(
	candidates: readonly string[],
	brandDomain: string,
	options: VerifyBrandNameserversOptions = {},
): Promise<Map<string, NameserverVerification>> {
	const results = new Map<string, NameserverVerification>(candidates.map((candidate) => [candidate, UNAVAILABLE]));
	const { infraProbe, signal } = options;
	if (!infraProbe) return results;

	const now = options.now ?? Date.now;
	const stopAt = Math.min(options.deadlineMs ?? Infinity, now() + NAMESERVER_PROBE_BUDGET_MS);
	let probes = 0;
	const runPass = async (pending: readonly string[]): Promise<void> => {
		for (const candidate of pending) {
			if (signal?.aborted || probes >= MAX_NAMESERVER_PROBES || now() + INFRA_PROBE_TIMEOUT_MS > stopAt) return;
			probes++;
			try {
				results.set(
					candidate,
					assessBrandDelegation(candidate, brandDomain, await fetchDelegationConsistencyEvidence(candidate, infraProbe)),
				);
			} catch {
				// Stays `unavailable`.
			}
		}
	};
	await runPass(candidates);
	// One repeat for the unanswered: a lost packet must not move a domain between report sections.
	await runPass(candidates.filter((candidate) => results.get(candidate)?.status === 'unavailable'));
	return results;
}
