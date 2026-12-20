// SPDX-License-Identifier: BUSL-1.1

/**
 * Phased DMARC enforcement rollout plan generator.
 *
 * Checks current DMARC/SPF/DKIM state, identifies prerequisites,
 * and produces time-boxed review phases with example DNS records.
 */

import type { OutputFormat } from '../handlers/tool-args';
import { deriveCheckVerdict, spfAllQualifier, type CheckResult } from '@blackveil/dns-checks/scoring';
import type { QueryDnsOptions } from '../lib/dns-types';
import { checkSpf } from './check-spf';
import { checkDkim } from './check-dkim';
import { checkDmarcForDraft } from './generate-records';

/** A single phase in the DMARC rollout plan. */
export interface RolloutPhase {
	name: string;
	record: string;
	duration: string;
	successCriteria: string;
	rollback: string;
}

/** Complete rollout plan result. */
export interface RolloutPlanResult {
	domain: string;
	currentPolicy: string;
	targetPolicy: string;
	timeline: string;
	atTarget: boolean;
	prerequisites: string[];
	phases: RolloutPhase[];
	estimatedDuration: string;
}

type Timeline = 'aggressive' | 'standard' | 'conservative';
type TargetPolicy = 'quarantine' | 'reject';

/** Duration table keyed by timeline and phase stage. */
const DURATIONS = {
	aggressive: { monitor: '1 week', quarantine: '3 days' },
	standard: { monitor: '2 weeks', quarantine: '1 week' },
	conservative: { monitor: '3 weeks', quarantine: '2 weeks' },
} satisfies Record<Timeline, { monitor: string; quarantine: string }>;

function identifyPrerequisites(spfResult: CheckResult, dkimResult: CheckResult): string[] {
	const prerequisites = [
		'Treat records as drafts. Save the DNS state before each change and preserve existing reporting, alignment and subdomain settings.',
		'Confirm receipt of aggregate reports and aligned SPF or DKIM for every legitimate sender before tightening policy.',
		'Review testing and subdomain overrides. Receivers can apply a stricter policy immediately.',
	];
	if (deriveCheckVerdict(spfResult) === 'not_assessed' || spfResult.partial || spfAllQualifier(spfResult) === undefined) {
		prerequisites.push('Verify the SPF record and authorised senders with the mail provider.');
	}
	if (deriveCheckVerdict(dkimResult) === 'not_assessed' || dkimResult.partial || !dkimResult.controlPresent) {
		prerequisites.push('Confirm DKIM signing and active selectors with the mail provider.');
	}
	return prerequisites;
}

/** RFC 9989 Appendix A.6 removed percentage ramps. A receiver can apply the new policy immediately. */
function buildPhases(domain: string, currentPolicy: string, targetPolicy: TargetPolicy, timeline: Timeline): RolloutPhase[] {
	const phases: RolloutPhase[] = [];
	const durations = DURATIONS[timeline];
	const rua = `rua=mailto:dmarc-reports@${domain}`;
	const rollback = 'Restore the saved DNS state from before this phase and verify the result.';

	if (currentPolicy === 'absent' || currentPolicy === 'none') {
		phases.push({
			name: 'Monitor',
			record: `v=DMARC1; p=none; ${rua}`,
			duration: durations.monitor,
			successCriteria: 'Confirm you receive aggregate reports and every legitimate sender passes with aligned SPF or DKIM.',
			rollback,
		});
		phases.push({
			name: 'Quarantine',
			record: `v=DMARC1; p=quarantine; ${rua}`,
			duration: targetPolicy === 'quarantine' ? 'ongoing' : durations.quarantine,
			successCriteria: 'Review reports and delivery complaints. Resolve legitimate mail failures before requesting rejection.',
			rollback,
		});
	}
	if (targetPolicy === 'reject') {
		phases.push({
			name: 'Reject',
			record: `v=DMARC1; p=reject; ${rua}`,
			duration: 'ongoing',
			successCriteria: 'Recheck the published record and investigate legitimate mail failures in reports and delivery logs.',
			rollback,
		});
	}
	return phases;
}

/** Calculate total estimated duration from phases. */
function calculateEstimatedDuration(phases: RolloutPhase[]): string {
	let totalDays = 0;
	for (const phase of phases) {
		const dur = phase.duration.toLowerCase();
		if (dur === 'ongoing') continue;
		const match = dur.match(/(\d+)\s*(week|day)/);
		if (match) {
			const num = parseInt(match[1], 10);
			totalDays += match[2] === 'week' ? num * 7 : num;
		}
	}
	// `already at target` is owned SOLELY by the at-target branch in
	// `generateRolloutPlan`, which returns before this function is ever called.
	// A zero total here therefore never means "nothing to do" — it means the
	// phases that exist carry no numeric duration, which is exactly the
	// quarantine->reject case (its single `Reject` phase is `ongoing`). Emitting
	// the at-target sentinel there told an operator no work was required while the
	// same payload said `atTarget: false` with a populated `phases[]` (#1053).
	if (phases.length === 0) return 'unknown';
	if (totalDays === 0) return 'ongoing';

	const weeks = Math.floor(totalDays / 7);
	const days = totalDays % 7;
	if (weeks > 0 && days > 0) return `~${weeks} week${weeks > 1 ? 's' : ''} ${days} day${days > 1 ? 's' : ''}`;
	if (weeks > 0) return `~${weeks} week${weeks > 1 ? 's' : ''}`;
	return `~${days} day${days > 1 ? 's' : ''}`;
}

/**
 * Generate a phased DMARC enforcement rollout plan.
 *
 * @param domain - Validated, sanitized domain
 * @param targetPolicy - Target DMARC policy (default: reject)
 * @param timeline - Rollout speed (default: standard)
 * @param dnsOptions - Optional DNS query options
 * @returns Phased rollout plan with draft records, or a reason to defer changes
 */
export async function generateRolloutPlan(
	domain: string,
	targetPolicy: TargetPolicy = 'reject',
	timeline: Timeline = 'standard',
	dnsOptions?: QueryDnsOptions,
): Promise<RolloutPlanResult> {
	// Run checks in parallel
	const [{ policy: currentPolicy, hold }, spfResult, dkimResult] = await Promise.all([
		checkDmarcForDraft(domain, dnsOptions),
		checkSpf(domain, dnsOptions),
		checkDkim(domain, undefined, dnsOptions),
	]);

	if (hold) {
		return {
			domain,
			currentPolicy,
			targetPolicy,
			timeline,
			atTarget: false,
			prerequisites: [hold],
			phases: [],
			estimatedDuration: 'unknown',
		};
	}

	// Check if already at target
	if (
		(targetPolicy === 'reject' && currentPolicy === 'reject') ||
		(targetPolicy === 'quarantine' && (currentPolicy === 'quarantine' || currentPolicy === 'reject'))
	) {
		return {
			domain,
			currentPolicy,
			targetPolicy,
			timeline,
			atTarget: true,
			prerequisites: [],
			phases: [],
			estimatedDuration: 'already at target',
		};
	}

	const prerequisites = identifyPrerequisites(spfResult, dkimResult);
	const phases = buildPhases(domain, currentPolicy, targetPolicy, timeline);
	const estimatedDuration = calculateEstimatedDuration(phases);

	return {
		domain,
		currentPolicy,
		targetPolicy,
		timeline,
		atTarget: false,
		prerequisites,
		phases,
		estimatedDuration,
	};
}

/** Format rollout plan as human-readable text. */
export function formatRolloutPlan(result: RolloutPlanResult, format: OutputFormat = 'full'): string {
	if (result.atTarget) {
		const review = 'Review testing, legacy percentage tags, subdomain overrides, aggregate reports and actual mail delivery.';
		const message = `Published policy p=${result.currentPolicy} is already at or above the requested policy.`;
		if (format === 'compact') return `DMARC Rollout: ${result.domain} — ${message} ${review}`;
		return [`# DMARC Rollout Plan: ${result.domain}`, '', `Target policy: ${result.targetPolicy}`, '', message, review].join('\n');
	}
	if (!result.phases.length) {
		return [`DMARC rollout on hold for ${result.domain}.`, ...result.prerequisites].join('\n');
	}

	if (format === 'compact') {
		const lines: string[] = [];
		lines.push(`DMARC Rollout: ${result.domain} — ${result.currentPolicy} -> ${result.targetPolicy} (${result.timeline})`);
		lines.push(`Estimated: ${result.estimatedDuration} | ${result.phases.length} phase${result.phases.length !== 1 ? 's' : ''}`);
		if (result.prerequisites.length > 0) {
			lines.push(`Prerequisites: ${result.prerequisites.join('; ')}`);
		}
		for (let i = 0; i < result.phases.length; i++) {
			const p = result.phases[i];
			lines.push(`${i + 1}. ${p.name} (${p.duration}): ${p.record}`);
		}
		return lines.join('\n');
	}

	const lines: string[] = [];
	lines.push(`# DMARC Rollout Plan: ${result.domain}`);
	lines.push('');
	lines.push(`Current policy: ${result.currentPolicy}`);
	lines.push(`Target policy: ${result.targetPolicy}`);
	lines.push(`Timeline: ${result.timeline}`);
	lines.push(`Estimated duration: ${result.estimatedDuration}`);

	if (result.prerequisites.length > 0) {
		lines.push('');
		lines.push('## Prerequisites');
		for (const prereq of result.prerequisites) {
			lines.push(`  - ${prereq}`);
		}
	}

	lines.push('');
	lines.push('## Phases');
	for (let i = 0; i < result.phases.length; i++) {
		const phase = result.phases[i];
		lines.push('');
		lines.push(`### Phase ${i + 1}: ${phase.name}`);
		lines.push(`  Duration: ${phase.duration}`);
		lines.push(`  Draft DNS Record: \`${phase.record}\``);
		lines.push(`  Success Criteria: ${phase.successCriteria}`);
		lines.push(`  Rollback: ${phase.rollback}`);
	}

	return lines.join('\n');
}
