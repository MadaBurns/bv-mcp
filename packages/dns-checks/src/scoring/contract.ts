// SPDX-License-Identifier: BUSL-1.1

import { PARITY_CORPUS_VERSION } from '../parity-fixtures';
import { CATEGORY_TIERS } from '../types';
import { DEFAULT_SCORING_CONFIG } from './config';
import { NIST_GRADE_THRESHOLDS } from './engine';
import { PROFILE_CRITICAL_CATEGORIES, PROFILE_EMAIL_BONUS_ELIGIBLE, PROFILE_WEIGHTS, type DomainProfile } from './profiles';

export const SCORING_CONTRACT_SCHEMA_VERSION = 2; // v2 (#1481): adds tierSplit, thresholds, grades (9-band), categoryTiers

export type ProfileComparisonClass = 'ordinary-domain' | 'limited-footprint' | 'specialist-dns';

export interface ScoringProfileSemantics {
	comparisonClass: ProfileComparisonClass;
	emailPostureIncluded: boolean;
	autoSelectable: boolean;
	selectionReason: string;
}

const PROFILE_SEMANTIC_ENTRIES: ReadonlyArray<readonly [DomainProfile, ScoringProfileSemantics]> = [
	[
		'mail_enabled',
		{
			comparisonClass: 'ordinary-domain',
			emailPostureIncluded: true,
			autoSelectable: true,
			selectionReason: 'mail-routing-detected',
		},
	],
	[
		'enterprise_mail',
		{
			comparisonClass: 'ordinary-domain',
			emailPostureIncluded: true,
			autoSelectable: true,
			selectionReason: 'enterprise-mail-and-enforcing-dmarc-detected',
		},
	],
	[
		'non_mail',
		{
			comparisonClass: 'ordinary-domain',
			emailPostureIncluded: true,
			autoSelectable: true,
			selectionReason: 'no-receiving-mail-or-web-presence-detected',
		},
	],
	[
		'web_only',
		{
			comparisonClass: 'ordinary-domain',
			// true since scoring model 1.20.0: web_only weights the non-sender
			// lockdown (spf 2 / dmarc 3 / mx 1), so email posture IS part of the
			// score — matching non_mail, which carries the same identity weights.
			emailPostureIncluded: true,
			autoSelectable: true,
			selectionReason: 'web-presence-without-receiving-mail-detected',
		},
	],
	[
		'minimal',
		{
			comparisonClass: 'limited-footprint',
			emailPostureIncluded: true,
			autoSelectable: true,
			selectionReason: 'more-than-half-of-measured-checks-failed',
		},
	],
	[
		'authoritative_dns_infra',
		{
			comparisonClass: 'specialist-dns',
			emailPostureIncluded: false,
			autoSelectable: false,
			selectionReason: 'explicit-specialist-profile-only',
		},
	],
];

export const PROFILE_SEMANTICS = Object.freeze(Object.fromEntries(PROFILE_SEMANTIC_ENTRIES)) as Readonly<
	Record<DomainProfile, ScoringProfileSemantics>
>;

/**
 * Machine-readable scoring behavior contract. Object keys are normalized by
 * `canonicalScoringContractJson`; release tooling hashes those canonical bytes.
 */
function deepFreeze<T>(value: T): T {
	if (value !== null && typeof value === 'object' && !Object.isFrozen(value)) {
		Object.freeze(value);
		for (const child of Object.values(value as Record<string, unknown>)) deepFreeze(child);
	}
	return value;
}

/**
 * Machine-readable scoring behavior contract. Object keys are normalized by
 * `canonicalScoringContractJson`; release tooling hashes those canonical bytes.
 *
 * Built from a `structuredClone` and deep-frozen: the live weight tables
 * (`PROFILE_WEIGHTS`, ...) are NOT aliased by this export, so mutating the contract
 * (when frozen-ness is bypassed) or freezing it can never move a live score (#1481).
 */
export const SCORING_CONTRACT = deepFreeze(
	structuredClone({
		schemaVersion: SCORING_CONTRACT_SCHEMA_VERSION,
		packageVersion: PARITY_CORPUS_VERSION,
		// NIST 6-band DISPLAY scale (customer-facing letters). The score-bearing 9-band table is `grades`.
		gradeThresholds: NIST_GRADE_THRESHOLDS,
		// Canonical 9-band grade table used by `scoreToGrade`.
		grades: DEFAULT_SCORING_CONFIG.grades,
		// Core/protective/hardening point split the scorer partitions weights by.
		tierSplit: DEFAULT_SCORING_CONFIG.tierSplit,
		// Ceilings, evidence sufficiency, email bonus and critical penalty.
		thresholds: DEFAULT_SCORING_CONFIG.thresholds,
		// Category -> tier map the scorer uses to partition profile weights.
		categoryTiers: CATEGORY_TIERS,
		profiles: Object.fromEntries(
			(Object.keys(PROFILE_WEIGHTS) as DomainProfile[]).map((profile) => [
				profile,
				{
					weights: PROFILE_WEIGHTS[profile],
					criticalCategories: PROFILE_CRITICAL_CATEGORIES[profile],
					emailBonusEligible: PROFILE_EMAIL_BONUS_ELIGIBLE[profile],
					semantics: PROFILE_SEMANTICS[profile],
				},
			]),
		),
	}),
);

function normalize(value: unknown): unknown {
	if (Array.isArray(value)) return value.map(normalize);
	if (value !== null && typeof value === 'object') {
		return Object.fromEntries(
			Object.entries(value as Record<string, unknown>)
				.sort(([left], [right]) => left.localeCompare(right))
				.map(([key, child]) => [key, normalize(child)]),
		);
	}
	return value;
}

/** Stable bytes used for hashing, attestation and cross-repository comparison. */
export function canonicalScoringContractJson(contract: unknown = SCORING_CONTRACT): string {
	return `${JSON.stringify(normalize(contract), null, 2)}\n`;
}
