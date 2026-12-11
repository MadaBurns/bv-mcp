// SPDX-License-Identifier: BUSL-1.1

/**
 * count_cohort_fields: counts the DMARC policy, inbound mail provider and DNSSEC state across the
 * stored results of finished `batch_scan_start` jobs. Pure over already-loaded jobs: it reads
 * nothing and scans nothing.
 *
 * Counting rules, stated once:
 * - A domain repeated across jobs counts once (case-insensitive). A scanned row wins over an
 *   unscanned one; otherwise the first job in the caller's order wins.
 * - Domains that do not exist, have a broken delegation, or were not scanned are counted apart and
 *   left out of every share and every not-assessed total.
 * - Each share is `count / assessed`, where `assessed` is the number of domains whose field carries
 *   a measurement. A not-assessed domain is never in a denominator. With no assessed domain a share
 *   is `null` (not computable), never 0 or 1.
 * - A stored row written before the fields existed has none of them: it is not assessed with the
 *   reason `not_recorded`.
 */

import type { AsyncBatchJob } from './batch-scan-async';

export const COHORT_NOT_RECORDED = 'not_recorded';
/** A stored field that is present but not in the shape this tool reads; distinct from a result stored before the fields existed. */
export const COHORT_MALFORMED = 'malformed_value';
/** Status reported for a job marked completed whose stored result is missing. */
export const JOB_RESULT_MISSING = 'completed_result_missing';

export const DUPLICATE_RULE =
	'A domain in more than one job is counted once: a scanned row replaces a not-scanned one, otherwise the first job in the order given wins.';

const APART_MEANINGS = {
	doesNotExist: 'The domain does not exist in DNS.',
	brokenDelegation:
		'DNS resolution is broken: the delegation is unresolvable, or the zone fails DNSSEC validation. Includes domains whose DNSSEC validation failed, which are not in the DNSSEC figures.',
	notScanned: 'The scan did not run or did not finish for this domain (for example the batch budget ran out).',
} as const;

const DMARC_VALUES = ['reject', 'quarantine', 'none', 'invalid', 'no_record'] as const;
const DNSSEC_VALUES = ['signed', 'unsigned', 'not_validating'] as const;
const MAIL_KINDS = ['detected', 'unrecognized', 'no_inbound_mail'] as const;

/** Plain-language meaning for the buckets a reader could mistake for a neighbouring one. */
const MEANINGS: Readonly<Record<string, string>> = {
	invalid: 'A record is published but unusable (no valid p tag, or more than one record). Not the same as no record or p=none.',
	not_validating:
		'DNSSEC material is published but there is no working chain of trust, including keys without a DS at the parent. Not the same as unsigned.',
	no_record: 'The DMARC lookup concluded and found no record.',
	none: 'A DMARC record is published with p=none: monitoring only, no enforcement.',
	unrecognized: 'MX records exist and none matched a known inbound mail provider.',
	no_inbound_mail: 'The domain publishes no MX, a null MX, or only invalid MX records.',
};

export interface CohortBucket {
	value: string;
	count: number;
	/** `count / assessed`, or `null` when no domain was assessed. */
	share: number | null;
	meaning?: string;
}

export interface CohortFieldCounts {
	/** The denominator of every share below: domains where this field was assessed. */
	assessed: number;
	notAssessed: { total: number; byReason: Record<string, number> };
	shareComputable: boolean;
	buckets: CohortBucket[];
}

export interface CohortCountsResult {
	jobsCounted: string[];
	jobsNotCounted: Array<{ jobId: string; status: string }>;
	/** Domain rows in the counted jobs, before de-duplication. */
	domainsSubmitted: number;
	duplicatesIgnored: number;
	/** Which row is kept when a domain appears in more than one job. */
	duplicateRule: string;
	domainsCounted: number;
	apart: { doesNotExist: number; brokenDelegation: number; notScanned: number };
	/** What each apart group contains. `brokenDelegation` includes DNSSEC validation failures. */
	apartMeaning: Record<'doesNotExist' | 'brokenDelegation' | 'notScanned', string>;
	/** Domains that enter the field counts: `domainsCounted` minus the three apart groups. */
	domainsInShares: number;
	mixedVersions: boolean;
	versions: Array<{ scoringModelVersion: string; dnsChecksPackageVersion: string; scoringConfigHash: string; jobIds: string[] }>;
	dmarcPolicy: CohortFieldCounts;
	/** DMARC among domains whose inbound mail provider is detected or unrecognized. */
	dmarcAmongInboundMail: CohortFieldCounts & { domains: number };
	mailProvider: CohortFieldCounts & {
		byProvider: Array<{ provider: string; count: number; share: number | null }>;
		/** Domains with more than one detected provider; each is counted under every one of them. */
		multipleProviders: number;
	};
	dnssecState: CohortFieldCounts;
}

type Parsed<T> = { assessed: true; value: T } | { assessed: false; reason: string };
type MailValue = { kind: (typeof MAIL_KINDS)[number]; providers: string[] };

interface StoredRow {
	domain: string;
	resolves?: unknown;
	error?: unknown;
	dmarcPolicy?: unknown;
	mailProvider?: unknown;
	dnssecState?: unknown;
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Read one stored field, or say why it has no measurement. Anything not in the stored shape is `not_recorded`. */
function parseField<T>(raw: unknown, accept: (value: unknown) => T | undefined): Parsed<T> {
	if (raw === undefined || raw === null) return { assessed: false, reason: COHORT_NOT_RECORDED };
	if (!isRecord(raw)) return { assessed: false, reason: COHORT_MALFORMED };
	if (raw.status === 'not_assessed') {
		return { assessed: false, reason: typeof raw.reason === 'string' && raw.reason.length > 0 ? raw.reason : COHORT_MALFORMED };
	}
	if (raw.status !== 'assessed') return { assessed: false, reason: COHORT_MALFORMED };
	const value = accept(raw.value);
	return value === undefined ? { assessed: false, reason: COHORT_MALFORMED } : { assessed: true, value };
}

const acceptFrom =
	<T extends string>(allowed: readonly T[]) =>
	(value: unknown): T | undefined =>
		allowed.find((candidate) => candidate === value);

function acceptMail(value: unknown): MailValue | undefined {
	if (!isRecord(value)) return undefined;
	const kind = MAIL_KINDS.find((candidate) => candidate === value.kind);
	if (kind === undefined) return undefined;
	if (kind !== 'detected') return { kind, providers: [] };
	const providers = Array.isArray(value.providers) ? value.providers.filter((p): p is string => typeof p === 'string' && p.length > 0) : [];
	return providers.length > 0 ? { kind, providers: [...new Set(providers)] } : undefined;
}

function share(count: number, assessed: number): number | null {
	return assessed === 0 ? null : Math.round((count / assessed) * 10_000) / 10_000;
}

function summarise(values: readonly string[], parsed: Array<Parsed<string>>): CohortFieldCounts {
	const tally = new Map<string, number>(values.map((v) => [v, 0]));
	const reasons: Record<string, number> = {};
	let assessed = 0;
	for (const field of parsed) {
		if (field.assessed) {
			assessed += 1;
			tally.set(field.value, (tally.get(field.value) ?? 0) + 1);
		} else {
			reasons[field.reason] = (reasons[field.reason] ?? 0) + 1;
		}
	}
	return {
		assessed,
		notAssessed: { total: parsed.length - assessed, byReason: reasons },
		shareComputable: assessed > 0,
		buckets: values.map((value) => ({
			value,
			count: tally.get(value) ?? 0,
			share: share(tally.get(value) ?? 0, assessed),
			...(MEANINGS[value] === undefined ? {} : { meaning: MEANINGS[value] }),
		})),
	};
}

type Apart = 'doesNotExist' | 'brokenDelegation' | 'notScanned';

function apartGroup(row: StoredRow): Apart | null {
	if (row.error !== undefined && row.error !== null) return 'notScanned';
	if (row.resolves === false) return 'doesNotExist';
	if (row.resolves === 'broken') return 'brokenDelegation';
	return null;
}

function storedRows(job: AsyncBatchJob): StoredRow[] {
	const rows: unknown = job.result?.results;
	if (!Array.isArray(rows)) return [];
	return rows.filter((r): r is StoredRow => isRecord(r) && typeof r.domain === 'string' && r.domain.length > 0);
}

/** Count the fields across `jobs` (already read and owner-checked, in the caller's order). */
export function countCohortFields(jobs: readonly AsyncBatchJob[]): CohortCountsResult {
	const counted = jobs.filter((job) => job.status === 'completed' && job.result !== undefined);
	const jobsNotCounted = jobs
		.filter((job) => !counted.includes(job))
		.map((job) => ({ jobId: job.jobId, status: job.status === 'completed' ? JOB_RESULT_MISSING : job.status }));

	const chosen = new Map<string, StoredRow>();
	let domainsSubmitted = 0;
	for (const job of counted) {
		for (const row of storedRows(job)) {
			domainsSubmitted += 1;
			const key = row.domain.toLowerCase();
			const existing = chosen.get(key);
			if (existing === undefined || (apartGroup(existing) === 'notScanned' && apartGroup(row) !== 'notScanned')) chosen.set(key, row);
		}
	}

	const apart = { doesNotExist: 0, brokenDelegation: 0, notScanned: 0 };
	const inShares: StoredRow[] = [];
	for (const row of chosen.values()) {
		const group = apartGroup(row);
		if (group === null) inShares.push(row);
		else apart[group] += 1;
	}

	const dmarc = inShares.map((r) => parseField(r.dmarcPolicy, acceptFrom(DMARC_VALUES)));
	const dnssec = inShares.map((r) => parseField(r.dnssecState, acceptFrom(DNSSEC_VALUES)));
	const mail = inShares.map((r) => parseField(r.mailProvider, acceptMail));

	const mailKinds: Array<Parsed<string>> = mail.map((m) => (m.assessed ? { assessed: true, value: m.value.kind } : m));
	const mailAssessed = mail.filter((m): m is { assessed: true; value: MailValue } => m.assessed);

	const providerCounts = new Map<string, number>();
	let multipleProviders = 0;
	for (const m of mailAssessed) {
		if (m.value.providers.length > 1) multipleProviders += 1;
		for (const provider of m.value.providers) providerCounts.set(provider, (providerCounts.get(provider) ?? 0) + 1);
	}

	const inboundIndexes = mail.flatMap((m, i) => (m.assessed && m.value.kind !== 'no_inbound_mail' ? [i] : []));
	const dmarcStrings: Array<Parsed<string>> = dmarc;

	const versionGroups = new Map<string, { scoringModelVersion: string; dnsChecksPackageVersion: string; scoringConfigHash: string; jobIds: string[] }>();
	for (const job of counted) {
		const key = [job.scoringModelVersion, job.dnsChecksPackageVersion, job.scoringConfigHash].join('|');
		const group = versionGroups.get(key) ?? {
			scoringModelVersion: job.scoringModelVersion,
			dnsChecksPackageVersion: job.dnsChecksPackageVersion,
			scoringConfigHash: job.scoringConfigHash,
			jobIds: [],
		};
		group.jobIds.push(job.jobId);
		versionGroups.set(key, group);
	}

	return {
		jobsCounted: counted.map((job) => job.jobId),
		jobsNotCounted,
		domainsSubmitted,
		duplicatesIgnored: domainsSubmitted - chosen.size,
		duplicateRule: DUPLICATE_RULE,
		domainsCounted: chosen.size,
		apart,
		apartMeaning: APART_MEANINGS,
		domainsInShares: inShares.length,
		mixedVersions: versionGroups.size > 1,
		versions: [...versionGroups.values()],
		dmarcPolicy: summarise(DMARC_VALUES, dmarcStrings),
		dmarcAmongInboundMail: {
			...summarise(
				DMARC_VALUES,
				inboundIndexes.map((i) => dmarcStrings[i]),
			),
			domains: inboundIndexes.length,
		},
		mailProvider: {
			...summarise(MAIL_KINDS, mailKinds),
			byProvider: [...providerCounts.entries()]
				.sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
				.map(([provider, count]) => ({ provider, count, share: share(count, mailAssessed.length) })),
			multipleProviders,
		},
		dnssecState: summarise(DNSSEC_VALUES, dnssec),
	};
}
