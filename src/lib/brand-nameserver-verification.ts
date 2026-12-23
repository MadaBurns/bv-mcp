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
 * The second fact is the statement of whoever operates the brand's nameservers: nobody else can make them serve
 * the zone. That is the brand, unless the brand sells DNS hosting on the same hostnames it uses itself. Then a
 * customer's zone also verifies. `isBrandNameserver` leaves out the providers whose customer hostnames are known
 * and separate from their own; for any other DNS provider audited as the brand this limit remains.
 *
 * Probes run one at a time, so that a probe that stopped answering is noticed after a few calls.
 */

import { isBrandNameserver } from '../tenants/discovery/ns-correlator';
import { fetchDelegationConsistencyEvidence, INFRA_PROBE_TIMEOUT_MS, type InfraProbeBinding } from './authoritative-dns-infra/probe-client';
import type { DelegationConsistencyEvidence } from './authoritative-dns-infra/delegation-types';
import type { BrandEvidenceObservation, NameserverVerification } from './brand-evidence';
import { getRegistrableDomain } from './public-suffix';

/** Most probe calls one audit makes, repeats included. Candidates past it stay unverified. */
export const MAX_NAMESERVER_PROBES = 16;
/** Failed probes in a row after which the probe counts as down and the audit stops asking. */
const MAX_CONSECUTIVE_FAILURES = 3;
const NXDOMAIN = 3;
/** DNS response codes that settle a question: no error, no such name, refused. A server failure does not. */
const SETTLED_RCODES: ReadonlySet<number> = new Set([0, NXDOMAIN, 5]);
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
	if (normalizeHost(evidence.hostname ?? '') !== normalizeHost(candidate)) return UNAVAILABLE;
	if (delegated.length === 0) {
		// Every parent server asked says there is no such name: nothing is delegated to the brand. Any other empty answer is open.
		const parents = evidence.parentObservations;
		const nameIsGone = parents.length > 0 && parents.every((answer) => !answer.error && answer.rcode === NXDOMAIN);
		return nameIsGone ? { status: 'not_confirmed' } : UNAVAILABLE;
	}

	const brandApex = getRegistrableDomain(brandDomain) ?? brandDomain;
	if (!delegated.every((host) => isBrandNameserver(host, brandApex))) return { status: 'not_confirmed' };

	const servers = evidence.childObservations.filter((answer) => delegated.includes(normalizeHost(answer.nameserver)));
	const authoritative = servers.filter(
		(answer) => !answer.error && answer.rcode === 0 && answer.aaFlag === true && (answer.publishedNs ?? []).length > 0,
	);
	if (authoritative.length > 0) {
		return { status: 'verified', nameservers: authoritative.map((answer) => normalizeHost(answer.nameserver)) };
	}
	// A brand nameserver that did not answer, or failed, could have confirmed the zone, so that is not a refusal.
	const everyServerAnswered =
		servers.length > 0 && servers.every((answer) => !answer.error && answer.rcode !== undefined && SETTLED_RCODES.has(answer.rcode));
	return everyServerAnswered ? { status: 'not_confirmed' } : UNAVAILABLE;
}

/**
 * True when the probe answered but could not reach the domain's parent zone, so it learned nothing about the domain.
 * A broken domain is not that: its parent still answers.
 */
function probeWasCutOff({ parentObservations, errors }: DelegationConsistencyEvidence): boolean {
	if (errors?.includes('parent_ns_lookup_failed')) return true;
	return parentObservations.length > 0 && parentObservations.every((answer) => answer.error !== undefined);
}

export interface VerifyBrandNameserversOptions {
	infraProbe?: InfraProbeBinding;
	/** Calls this request has left for the probe, when that is fewer than `MAX_NAMESERVER_PROBES`. */
	maxProbes?: number;
	/** Epoch-ms deadline of the audit. No probe starts that could outlive it. */
	deadlineMs?: number;
	signal?: AbortSignal;
	now?: () => number;
}

/**
 * Check each candidate within the probe count and time limits. A candidate that was not reached, or whose probe
 * failed twice, is `unavailable`. The order is by name: another candidate never changes which of two is asked
 * first, and past the limit the same ones are left out on every run. Never throws.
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
	const maxProbes = Math.min(MAX_NAMESERVER_PROBES, options.maxProbes ?? MAX_NAMESERVER_PROBES);
	const ordered = [...results.keys()].sort();
	let probes = 0;
	// Counts what says something about the probe itself. An answer about a broken domain does not.
	let failuresInARow = 0;
	const runPass = async (pending: readonly string[]): Promise<void> => {
		for (const candidate of pending) {
			if (signal?.aborted || probes >= maxProbes || failuresInARow >= MAX_CONSECUTIVE_FAILURES) return;
			if (now() + INFRA_PROBE_TIMEOUT_MS > stopAt) return;
			probes++;
			try {
				const evidence = await fetchDelegationConsistencyEvidence(candidate, infraProbe);
				failuresInARow = probeWasCutOff(evidence) ? failuresInARow + 1 : 0;
				results.set(candidate, assessBrandDelegation(candidate, brandDomain, evidence));
			} catch {
				// Stays `unavailable`.
				failuresInARow++;
			}
		}
	};
	await runPass(ordered);
	// One repeat for the unanswered: a lost packet must not move a domain between report sections.
	await runPass(ordered.filter((candidate) => results.get(candidate)?.status === 'unavailable'));
	return results;
}
