// SPDX-License-Identifier: BUSL-1.1

/**
 * MTA-STS analysis helpers.
 * Pure functions for analyzing MTA-STS TXT records, policy files, and TLS-RPT records.
 *
 * Copyright (c) 2023-2026 BLACKVEIL Security
 * Licensed under BUSL-1.1
 */

import type { Finding } from '../types';
import { createFinding } from '../check-utils';
import { parseTlsRptRua } from './tls-rpt-utils';

/**
 * MTA_STS_ABSENCE_IS_GRADED_NOT_ZEROING — why no MTA-STS absence path sets `missingControl: true`.
 *
 * A `missingControl: true` finding zeroes its whole category (`passed` false, score 0).
 * That is the right shape for a control whose absence genuinely distinguishes domains.
 * MTA-STS is not one: measured over a 1,000-domain corpus (2026-08-03), the `mta_sts`
 * category had a mean score of 3.3 with **96.5% of the 687 measured domains scoring
 * exactly 0**. A control ~nobody deploys separates nobody — it is a flat constant
 * penalty consuming 3 of the ~80 base points on almost every domain, not a discriminator.
 * Independent review also found no documented incident attributable to a missing MTA-STS
 * policy, against a ~29.6% misconfiguration rate among the domains that do adopt it.
 *
 * So MTA-STS absence is now a GRADED finding (severity `medium`/`low`, ordinary severity
 * penalty) rather than a category-zeroing missing control — the same treatment CAA,
 * SVCB-HTTPS and TLS-RPT already get for exactly this reason.
 *
 * This applies only to ABSENCE. A DEPLOYED-BUT-BROKEN policy (bad `version:`, missing
 * `mode:`, MX set not covered, unfetchable policy file) keeps its confident `high`/`medium`
 * finding — those already carry no `missingControl`, and they are genuine, observable
 * defects in a control the operator chose to run.
 *
 * The weight (3, protective tier) and the severities are deliberately UNCHANGED.
 */

/**
 * Parse the `_mta-sts` TXT RRset into findings. Reports absence, duplicate records, and a
 * missing `id=` tag; the caller supplies the domain-specific detail via
 * {@link finalizeMissingMtaStsRecordFinding}.
 */
export function getMtaStsTxtFindings(records: string[]): { findings: Finding[]; hasTxtRecord: boolean } {
	const findings: Finding[] = [];
	const mtaStsRecords = records.filter((record) => /^v=stsv1[;\s]/i.test(record));

	if (mtaStsRecords.length === 0) {
		// NO `missingControl: true` — see MTA_STS_ABSENCE_IS_GRADED_NOT_ZEROING above.
		// Absence is a graded `medium`, not a category-zeroing missing control.
		return {
			findings: [createFinding('mta_sts', 'No MTA-STS record found', 'medium', '')],
			hasTxtRecord: false,
		};
	}

	if (mtaStsRecords.length > 1) {
		findings.push(
			createFinding('mta_sts', 'Multiple MTA-STS records', 'medium', `Found ${mtaStsRecords.length} MTA-STS records. Only one should exist.`),
		);
	}

	if (!mtaStsRecords[0].includes('id=')) {
		findings.push(
			createFinding(
				'mta_sts',
				'MTA-STS missing id tag',
				'medium',
				'MTA-STS record is missing the "id=" tag. This tag is required for policy versioning.',
			),
		);
	}

	return { findings, hasTxtRecord: true };
}

/**
 * Re-emits the placeholder "No MTA-STS record found" finding with the domain-specific
 * detail text. Carries NO `missingControl` — see MTA_STS_ABSENCE_IS_GRADED_NOT_ZEROING.
 */
export function finalizeMissingMtaStsRecordFinding(findings: Finding[], domain: string): Finding[] {
	return findings.map((finding) =>
		finding.title === 'No MTA-STS record found'
			? createFinding(
					'mta_sts',
					'No MTA-STS record found',
					'medium',
					`No MTA-STS TXT record found at _mta-sts.${domain}. MTA-STS enforces TLS for incoming email, preventing downgrade attacks.`,
				)
			: finding,
	);
}

export function getMtaStsPolicyFindings(body: string, policyUrl: string): Finding[] {
	const findings: Finding[] = [];
	const versionMatch = body.match(/version:\s*(\S+)/i);
	if (!versionMatch || versionMatch[1] !== 'STSv1') {
		findings.push(
			createFinding(
				'mta_sts',
				'MTA-STS policy missing or invalid version',
				'high',
				'The MTA-STS policy must contain "version: STSv1" as required by RFC 8461.',
				// SQ-74: a deployed policy that fails RFC 8461 conformance does not function —
				// declared structurally so a reword cannot silently un-zero `mta_sts`.
				{ missingControl: true },
			),
		);
	}

	const modeMatch = body.match(/mode:\s*(enforce|testing|none)/i);

	if (!modeMatch) {
		findings.push(
			// SQ-74: no mode: directive means the policy is inert — declared structurally (see
			// missingControl below) so a reword cannot silently un-zero `mta_sts`.
			createFinding('mta_sts', 'MTA-STS policy missing mode', 'high', 'MTA-STS policy file does not contain a valid "mode:" directive.', {
				missingControl: true,
			}),
		);
	} else {
		const mode = modeMatch[1].toLowerCase();
		if (mode === 'testing') {
			findings.push(
				createFinding('mta_sts', 'MTA-STS in testing mode', 'low', 'MTA-STS policy is in "testing" mode. Consider switching to "enforce" once verified.'),
			);
		} else if (mode === 'none') {
			findings.push(
				createFinding('mta_sts', 'MTA-STS policy disabled', 'medium', 'MTA-STS policy mode is "none", effectively disabling MTA-STS protection.'),
			);
		}
	}

	if (!body.includes('mx:')) {
		findings.push(
			createFinding(
				'mta_sts',
				'MTA-STS policy missing MX entries',
				'high',
				'MTA-STS policy file does not contain any "mx:" entries. At least one MX pattern is required.',
				// SQ-74: a policy covering no host protects no inbound mail path — declared
				// structurally so a reword cannot silently un-zero `mta_sts`.
				{ missingControl: true },
			),
		);
	}

	const maxAgeMatch = body.match(/max_age:\s*(\d+)/i);
	if (!maxAgeMatch) {
		findings.push(
			createFinding(
				'mta_sts',
				'MTA-STS policy missing max_age',
				'high',
				'The max_age directive is required by RFC 8461. Without it, the policy is technically invalid.',
				// SQ-74: without max_age the policy cannot be cached or applied — declared
				// structurally so a reword cannot silently un-zero `mta_sts`.
				{ missingControl: true },
			),
		);
	} else {
		const maxAge = parseInt(maxAgeMatch[1], 10);
		if (maxAge < 86400) {
			findings.push(
				createFinding(
					'mta_sts',
					'MTA-STS max_age too short',
					'low',
					`MTA-STS max_age is ${maxAge} seconds (less than 1 day). A short max_age reduces the effectiveness of MTA-STS protection.`,
				),
			);
		} else if (maxAge > 31557600) {
			findings.push(
				createFinding(
					'mta_sts',
					'MTA-STS max_age exceeds one year',
					'info',
					`MTA-STS max_age is ${maxAge} seconds (more than 1 year), above the RFC 8461 maximum of 31557600. Lower it to that value or less.`,
				),
			);
		}
	}

	if (findings.length === 0) {
		return [];
	}

	return findings.map((finding) =>
		finding.title === 'MTA-STS policy missing mode' || finding.title === 'MTA-STS policy missing MX entries'
			? // SQ-74: preserve metadata (missingControl: true) through this rewrite — a bare
				// reconstruction without it would silently drop the structural declaration and
				// fall back to prose for these two titles.
				createFinding(
					'mta_sts',
					finding.title,
					finding.severity,
					finding.detail.replace('MTA-STS policy file', `MTA-STS policy file at ${policyUrl}`),
					finding.metadata,
				)
			: finding,
	);
}

export function extractPolicyMxPatterns(body: string): string[] {
	return [...body.matchAll(/mx:\s*(\S+)/gi)].map((match) => match[1].toLowerCase());
}

function normalizeMxName(name: string): string {
	const lower = name.toLowerCase();
	return lower.endsWith('.') ? lower.slice(0, -1) : lower;
}

/**
 * RFC 8461 §4.1: a `*.` pattern matches only the left-most single label, so
 * `*.example.com` matches `mx1.example.com` but NOT `a.b.example.com` or the bare
 * apex `example.com`. Names compare case-insensitively with one trailing dot stripped.
 */
export function matchesMxPattern(hostname: string, pattern: string): boolean {
	const host = normalizeMxName(hostname);
	const normalizedPattern = normalizeMxName(pattern);

	if (normalizedPattern.startsWith('*.')) {
		const suffix = normalizedPattern.slice(1);
		if (!host.endsWith(suffix)) {
			return false;
		}
		const label = host.slice(0, host.length - suffix.length);
		return label.length > 0 && !label.includes('.');
	}

	return host === normalizedPattern;
}

export function getUncoveredMxHostFindings(mxHosts: string[], policyMxPatterns: string[]): Finding[] {
	return mxHosts.flatMap((mxHost) => {
		const hostname = mxHost.toLowerCase();
		const covered = policyMxPatterns.some((pattern) => matchesMxPattern(hostname, pattern));
		if (covered) {
			return [];
		}

		return [
			createFinding(
				'mta_sts',
				`MTA-STS policy does not cover MX host ${mxHost}`,
				'high',
				`The MX host ${mxHost} is not matched by any mx: entry in the MTA-STS policy. Mail delivered to this MX will fail MTA-STS validation.`,
			),
		];
	});
}

export function hasValidTlsRptRecord(records: string[]): boolean {
	return records.some((record) => record.toLowerCase().startsWith('v=tlsrptv1'));
}

export function getTlsRptRecordFindings(records: string[]): { findings: Finding[]; hasTlsRptRecord: boolean } {
	const validRecords = records.filter((record) => record.toLowerCase().startsWith('v=tlsrptv1'));
	if (validRecords.length === 0) {
		return {
			findings: [
				createFinding(
					'mta_sts',
					'TLS-RPT record missing',
					'low',
					'',
				),
			],
			hasTlsRptRecord: false,
		};
	}

	const tlsrptRecord = validRecords[0];
	// Shared with the `tlsrpt` category's reader of the same record, so one `_smtp._tls`
	// policy cannot be graded valid here and invalid there (see tls-rpt-utils).
	const rua = parseTlsRptRua(tlsrptRecord);
	if (!rua.present || rua.uris.length === 0) {
		return {
			findings: [
				createFinding(
					'mta_sts',
					'TLS-RPT missing rua directive',
					'low',
					'TLS-RPT record does not contain a "rua=" directive. The rua URI is needed to receive TLS failure reports.',
				),
			],
			hasTlsRptRecord: true,
		};
	}

	if (rua.invalid.length > 0) {
		return {
			findings: [
				createFinding(
					'mta_sts',
					'TLS-RPT invalid rua format',
					'medium',
					`TLS-RPT rua value "${rua.invalid.join(', ')}" is not a valid mailto: or https: URI.`,
				),
			],
			hasTlsRptRecord: true,
		};
	}

	return { findings: [], hasTlsRptRecord: true };
}

export function finalizeMissingTlsRptRecordFinding(findings: Finding[], domain: string): Finding[] {
	return findings.map((finding) =>
		finding.title === 'TLS-RPT record missing'
			? createFinding(
					'mta_sts',
					'TLS-RPT record missing',
					'low',
					`No TLS-RPT record found at _smtp._tls.${domain}. Consider adding a TLS-RPT record for reporting SMTP TLS issues.`,
				)
			: finding,
	);
}

export function shouldSummarizeMissingMailProtections(findings: Finding[], hasTxtRecord: boolean, tlsRptChecked: boolean, hasTlsRptRecord: boolean): boolean {
	const hasDnsErrorFindings = findings.some((finding) => finding.title.includes('DNS query failed'));
	return !hasTxtRecord && tlsRptChecked && !hasTlsRptRecord && !hasDnsErrorFindings;
}
