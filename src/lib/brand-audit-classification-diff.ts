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
 *   next outage is read against it.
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
				return ownedByCheck || bucket === f.metadata!.bucket ? previous : f;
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
			return next !== undefined && !isOpen(next) && next.metadata?.nameserverCheck !== f.metadata?.nameserverCheck;
		}),
	};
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
