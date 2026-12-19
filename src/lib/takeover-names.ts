// SPDX-License-Identifier: BUSL-1.1

/**
 * Names for the free stale-alias check (`check_subdomain_takeover`, and the same check inside
 * `scan_domain`) to sweep, drawn from the owned certificate index (`bv-ct-index`, reached through
 * the BV_CERTSTREAM binding) instead of only the 15 built-in guesses.
 *
 * Deliberately small: a capped sample, one bounded request, no pagination. The full enumerations
 * stay with `discover_subdomains` and its paid tier. A failed or empty read is NOT an error here;
 * the caller sweeps the built-in names alone and its headline says so.
 */

import { certstreamHeaders } from './certstream-headers';

/** Most index names added to a sweep. Each costs a CNAME lookup, so the sample is capped. */
export const TAKEOVER_CT_NAME_CAP = 100;

/** One request, bounded: this runs inside `scan_domain`'s per-check budget. */
const CT_NAME_TIMEOUT_MS = 2_500;

/** Largest index body read. A larger one is dropped, never parsed. */
const CT_NAME_MAX_BYTES = 2 * 1024 * 1024;

/** Why the index added no names: not bound, did not answer usably, or answered with no eligible host. */
export type TakeoverNameFallback = 'unbound' | 'failed' | 'empty';

export interface TakeoverNameSample {
	/** Hosts under the domain, wildcard-free, apex-free, deduped, at most {@link TAKEOVER_CT_NAME_CAP}. */
	names: string[];
	/** How many distinct eligible hosts the index returned before the cap. */
	available: number;
}

export type TakeoverNameLookup = { sample: TakeoverNameSample; fallback?: undefined } | { sample: null; fallback: TakeoverNameFallback };

interface IndexEntry {
	name?: unknown;
	notAfter?: unknown;
}

function isHostUnder(name: string, domain: string): boolean {
	return name.length > domain.length + 1 && name.endsWith(`.${domain}`) && !name.includes('*') && !/\s/.test(name);
}

/** Latest-expiring certificates first: those are the aliases most likely still wired up. Index order breaks ties. */
function orderByNotAfter(names: string[], entries: unknown): string[] {
	if (!Array.isArray(entries)) return names;
	const notAfter = new Map<string, number>();
	for (const e of entries as IndexEntry[]) {
		if (typeof e?.name !== 'string' || typeof e.notAfter !== 'string') continue;
		const t = Date.parse(e.notAfter);
		if (Number.isFinite(t)) notAfter.set(e.name.toLowerCase(), t);
	}
	if (notAfter.size === 0) return names;
	return names
		.map((name, i) => ({ name, i, t: notAfter.get(name) ?? 0 }))
		.sort((a, b) => b.t - a.t || a.i - b.i)
		.map((x) => x.name);
}

/**
 * Read up to {@link TAKEOVER_CT_NAME_CAP} names for `domain` from the owned index. Returns a `fallback` reason (and no sample) when
 * the index is not bound, did not answer in time, answered an error, or had no usable name; the
 * caller then sweeps the built-in names only.
 */
export async function fetchTakeoverNamesFromCtIndex(
	domain: string,
	certstream: { fetch: typeof fetch } | undefined,
	certstreamAuthToken: string | undefined,
	signal?: AbortSignal,
): Promise<TakeoverNameLookup> {
	if (!certstream) return { sample: null, fallback: 'unbound' };
	const timeout = AbortSignal.timeout(CT_NAME_TIMEOUT_MS);
	const composed = signal ? AbortSignal.any([timeout, signal]) : timeout;
	try {
		const response = await certstream.fetch(`https://certstream/enumerate?domain=${encodeURIComponent(domain)}`, {
			headers: certstreamHeaders(certstreamAuthToken),
			signal: composed,
		});
		if (!response.ok) {
			void response.body?.cancel().catch(() => undefined);
			return { sample: null, fallback: 'failed' };
		}
		const length = Number(response.headers.get('content-length') ?? 0);
		if (length > CT_NAME_MAX_BYTES) {
			void response.body?.cancel().catch(() => undefined);
			return { sample: null, fallback: 'failed' };
		}
		const text = await response.text();
		if (text.length > CT_NAME_MAX_BYTES) return { sample: null, fallback: 'failed' };
		const body = JSON.parse(text) as { error?: unknown; subdomains?: unknown; entries?: unknown };
		if (body.error || !Array.isArray(body.subdomains)) return { sample: null, fallback: 'failed' };
		const suffixless = domain.toLowerCase();
		const seen = new Set<string>();
		for (const raw of body.subdomains) {
			if (typeof raw !== 'string') continue;
			const name = raw.trim().toLowerCase();
			if (isHostUnder(name, suffixless)) seen.add(name);
		}
		if (seen.size === 0) return { sample: null, fallback: 'empty' };
		const ordered = orderByNotAfter([...seen], body.entries);
		return { sample: { names: ordered.slice(0, TAKEOVER_CT_NAME_CAP), available: ordered.length } };
	} catch {
		return { sample: null, fallback: 'failed' };
	}
}
