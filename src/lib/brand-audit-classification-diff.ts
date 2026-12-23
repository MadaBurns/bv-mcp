// SPDX-License-Identifier: BUSL-1.1

/**
 * Classification hash + diff helpers for the brand-audit watch webhook path.
 *
 * `computeClassificationHash` produces a SHA-256 hex digest of the sorted
 * (domain, bucket) tuples in a brand-audit CheckResult. Order-independent,
 * summary-row-independent, deterministic. Storage layer (`brand_audit_watches.
 * last_classification_hash`) only needs to compare hashes to detect drift.
 *
 * `computeDiff` returns the actual added/removed/modified candidate sets when
 * drift is detected — fills the `changes` field on `BrandAuditWatchWebhookPayload`.
 *
 * Both functions are pure: no I/O, no clock, no random. Trivially testable.
 */

import type { CheckResult, Finding } from './scoring';
import type { BrandAuditBucket, BrandAuditWatchDiffEntry } from '../schemas/brand-audit-watch-webhook';
import { ANSWERED_SIGNAL_STATUSES, type KnownCandidate, type KnownCandidateLookup } from '../tools/discover-brand-domains';
import { isCompletedCheck } from './ungraded-display';

interface CandidateTuple {
	domain: string;
	bucket: BrandAuditBucket;
}

function extractCandidates(result: CheckResult): CandidateTuple[] {
	const out: CandidateTuple[] = [];
	for (const f of result.findings as Finding[]) {
		const m = f.metadata;
		if (!m || typeof m.candidate !== 'string' || typeof m.bucket !== 'string') continue;
		out.push({ domain: m.candidate as string, bucket: m.bucket as BrandAuditBucket });
	}
	return out;
}

/** True when the result lists at least one classified domain. */
export function hasCandidates(result: CheckResult): boolean {
	return extractCandidates(result).length > 0;
}

function sortedKey(c: CandidateTuple[]): string {
	return c
		.slice()
		.sort((a, b) => (a.domain < b.domain ? -1 : a.domain > b.domain ? 1 : 0))
		.map((t) => `${t.domain}:${t.bucket}`)
		.join('|');
}

/** SHA-256 hex digest of the sorted (domain, bucket) tuples. */
export async function computeClassificationHash(result: CheckResult): Promise<string> {
	const key = sortedKey(extractCandidates(result));
	const bytes = new TextEncoder().encode(key);
	const digest = await crypto.subtle.digest('SHA-256', bytes);
	return Array.from(new Uint8Array(digest))
		.map((b) => b.toString(16).padStart(2, '0'))
		.join('');
}

/**
 * Version of the ownership rules a stored result was classified with, or null for a result written before
 * results carried one. Read from the summary finding, which is where the pipeline stamps it.
 */
export function classificationRuleVersion(result: CheckResult | null): number | null {
	const summary = result?.findings.find((f) => f?.metadata?.summary === true);
	const version = summary?.metadata?.classificationRuleVersion;
	return typeof version === 'number' ? version : null;
}

/**
 * A missing domain is kept through this many completed runs in which it was asked about and a lookup gave no answer.
 * After that it counts as removed: a dead mail include or web server would otherwise hide it for good.
 */
const MAX_UNANSWERED_RUNS = 3;

type RunCount = 'unansweredRuns' | 'unaskedRuns';
const runs = (f: Finding, key: RunCount): number => (typeof f.metadata?.[key] === 'number' ? (f.metadata[key] as number) : 0);

/** The finding with these counts. A count of zero is left out, so a domain that was just seen carries none. */
function withRuns(f: Finding, unansweredRuns: number, unaskedRuns: number): Finding {
	const { unansweredRuns: _unanswered, unaskedRuns: _unasked, ...metadata } = f.metadata ?? {};
	return { ...f, metadata: { ...metadata, ...(unansweredRuns > 0 ? { unansweredRuns } : {}), ...(unaskedRuns > 0 ? { unaskedRuns } : {}) } };
}

const OWNED_BUCKETS: ReadonlySet<unknown> = new Set<BrandAuditBucket>(['consolidated', 'shadowIt']);

function candidateFindings(result: CheckResult): Map<string, Finding> {
	return new Map(
		(result.findings as Finding[]).filter((f) => typeof f?.metadata?.candidate === 'string').map((f) => [f.metadata!.candidate as string, f]),
	);
}

/**
 * Take the nameserver check out of a watch comparison, so that a check that could not run never looks like a
 * change. `nameserverCheck` is on a finding only when that check decides its bucket.
 *
 * - `current`: a domain whose check is unavailable now keeps its baseline finding when a verified check made it
 *   owned, or when its bucket is the same. An outage of any length then leaves the baseline as it was, and the
 *   first settled answer is compared with the last settled one. A domain that was owned on other evidence has
 *   lost that evidence, which is a change.
 * - `baseline`: a domain whose baseline was taken while its check was unavailable takes over the bucket of a
 *   check that has verified it since. Any other difference stays visible.
 * - `settled`: a domain now rests on something else than in the baseline: its check has an answer it did not have,
 *   or its bucket no longer depends on the check. The baseline needs storing even when no bucket moved, because the
 *   next outage is read against it. The same holds when the count of unanswered runs moved.
 */
export function reconcileNameserverChecks(
	baseline: CheckResult,
	current: CheckResult,
): { baseline: CheckResult; current: CheckResult; settled: boolean } {
	const before = candidateFindings(baseline);
	const after = candidateFindings(current);
	const isOpen = (f: Finding | undefined): boolean => f?.metadata?.nameserverCheck === 'unavailable';
	return {
		current: {
			...current,
			findings: current.findings.map((f) => {
				const previous = isOpen(f) ? before.get(f.metadata!.candidate as string) : undefined;
				if (!previous || isOpen(previous)) return f;
				const { bucket, nameserverCheck } = previous.metadata ?? {};
				const ownedByCheck = OWNED_BUCKETS.has(bucket) && nameserverCheck === 'verified';
				if (!ownedByCheck && bucket !== f.metadata!.bucket) return f;
				// The domain was seen in this run, so its unanswered runs start over.
				return withRuns(previous, 0, 0);
			}),
		},
		baseline: {
			...baseline,
			findings: baseline.findings.map((f) => {
				const next = isOpen(f) ? after.get(f.metadata!.candidate as string) : undefined;
				return next?.metadata?.nameserverCheck === 'verified' ? { ...f, metadata: { ...f.metadata, bucket: next.metadata.bucket } } : f;
			}),
		},
		settled: [...before].some(([domain, f]) => {
			const next = after.get(domain);
			if (next && (['unansweredRuns', 'unaskedRuns'] as const).some((key) => runs(next, key) !== runs(f, key))) return true;
			return next !== undefined && !isOpen(next) && next.metadata?.nameserverCheck !== f.metadata?.nameserverCheck;
		}),
	};
}

/** What a result lists, in the form the next discovery needs to ask about the same domains again. */
export function knownCandidates(result: CheckResult): KnownCandidate[] {
	return [...candidateFindings(result)].map(([domain, finding]) => {
		const { metadata } = finding;
		const unaskedRuns = runs(finding, 'unaskedRuns');
		// The infrastructure graph reports a domain under the name of a live lookup. That lookup did not find it.
		const graphSignal = (metadata?.graphEvidence as { signalType?: unknown } | undefined)?.signalType;
		const signals = Array.isArray(metadata?.signals) ? (metadata.signals as string[]) : [];
		return {
			domain,
			signals: signals.filter((signal) => signal !== (graphSignal === 'cert_san' ? 'san' : graphSignal)),
			...(unaskedRuns > 0 ? { unaskedRuns } : {}),
		};
	});
}

type StatusMap = Record<string, { status?: unknown } | undefined>;

/** `'domain'` or `'tier'` when a lookup or a stored tier that found this domain gave no full answer in the run described by `summary`. */
function lookupUnanswered(finding: Finding, summary: Record<string, unknown>): 'domain' | 'tier' | 'not_asked' | null {
	const { tier, graphEvidence, signals } = finding.metadata ?? {};
	const tierStatusKeys = [
		...(tier === 0 ? ['tier0Status'] : []),
		...(graphEvidence ? ['tier1Status'] : []),
		// Tier 2 and tier 4 observations come from the same lookup.
		...(tier === 2 || tier === 4 ? ['tier2Status'] : []),
	];
	const tiers = summary.tiers as Record<string, unknown> | undefined;
	if (tiers && tierStatusKeys.some((key) => tiers[key] !== 'ok')) return 'tier';

	// The discovery was told about this domain and says which of its lookups gave no answer about it.
	const lookups = summary.knownCandidateLookups as KnownCandidateLookup[] | undefined;
	if (Array.isArray(lookups)) {
		const lookup = lookups.find(({ domain }) => domain === finding.metadata?.candidate);
		if (lookup?.notAsked) return 'not_asked';
		return lookup === undefined || lookup.unanswered.length > 0 ? 'domain' : null;
	}

	// A discovery that was not told: only the status of each lookup as a whole is left.
	const statuses = (summary.discoverySignalStatus ?? {}) as StatusMap;
	const unanswered = (Array.isArray(signals) ? signals : []).some((signal: string) => {
		const status = statuses[signal]?.status;
		// A tier reports its domains under signal names it did not look up itself, so there the tier status decides.
		if (status === undefined || (status === 'skipped_tiered' && tierStatusKeys.length > 0)) return false;
		return !ANSWERED_SIGNAL_STATUSES.has(status);
	});
	return unanswered ? 'domain' : null;
}

/**
 * Put back the baseline domains that a watch run cannot speak about, so that a failed lookup never looks like a
 * removal. The next run in which those lookups answer is then compared with the last answer they gave.
 *
 * - The discovery did not complete (a primary lookup failed): every baseline domain stays as it was. Only domains
 *   that are new in this run count.
 * - Otherwise: a missing domain stays when a lookup that found it gave no full answer this time. Judged per
 *   domain, because some side lookups fail on every run of a brand and must not silence its removals for good.
 *   For the same reason it stays for {@link MAX_UNANSWERED_RUNS} such runs at most. A run that had no room to ask,
 *   or whose stored tier was down, is not one of them.
 */
export function keepUnansweredCandidates(baseline: CheckResult, current: CheckResult): CheckResult {
	const after = candidateFindings(current);
	const summary = current.findings.find((f) => f?.metadata?.summary === true)?.metadata ?? {};
	const discoveryCompleted = isCompletedCheck(current);
	const kept = new Map<string, Finding>();
	for (const [domain, f] of candidateFindings(baseline)) {
		if (!discoveryCompleted) {
			// Seen again, if only in an incomplete run: its unanswered runs start over.
			kept.set(domain, after.has(domain) ? withRuns(f, 0, 0) : f);
			continue;
		}
		const reason = after.has(domain) ? null : lookupUnanswered(f, summary);
		if (reason === null) continue;
		const unansweredRuns = runs(f, 'unansweredRuns') + (reason === 'domain' ? 1 : 0);
		if (unansweredRuns > MAX_UNANSWERED_RUNS) continue;
		kept.set(domain, withRuns(f, unansweredRuns, reason === 'not_asked' ? runs(f, 'unaskedRuns') + 1 : 0));
	}
	if (kept.size === 0) return current;
	return { ...current, findings: [...current.findings.filter((f) => !kept.has(f?.metadata?.candidate as string)), ...kept.values()] };
}

export interface ClassificationDiff {
	added: BrandAuditWatchDiffEntry[];
	removed: BrandAuditWatchDiffEntry[];
	modified: BrandAuditWatchDiffEntry[];
}

/** Compute `{ added, removed, modified }` between two CheckResults. */
export function computeDiff(previous: CheckResult, current: CheckResult): ClassificationDiff {
	const prev = new Map<string, BrandAuditBucket>();
	for (const c of extractCandidates(previous)) prev.set(c.domain, c.bucket);
	const curr = new Map<string, BrandAuditBucket>();
	for (const c of extractCandidates(current)) curr.set(c.domain, c.bucket);

	const added: BrandAuditWatchDiffEntry[] = [];
	const removed: BrandAuditWatchDiffEntry[] = [];
	const modified: BrandAuditWatchDiffEntry[] = [];

	for (const [domain, bucket] of curr.entries()) {
		const prevBucket = prev.get(domain);
		if (prevBucket === undefined) {
			added.push({ domain, bucket });
		} else if (prevBucket !== bucket) {
			modified.push({ domain, bucket, previousBucket: prevBucket });
		}
	}
	for (const [domain, bucket] of prev.entries()) {
		if (!curr.has(domain)) removed.push({ domain, bucket });
	}

	const byDomain = (a: BrandAuditWatchDiffEntry, b: BrandAuditWatchDiffEntry) => (a.domain < b.domain ? -1 : 1);
	added.sort(byDomain);
	removed.sort(byDomain);
	modified.sort(byDomain);
	return { added, removed, modified };
}
