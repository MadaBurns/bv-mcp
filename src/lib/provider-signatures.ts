// SPDX-License-Identifier: BUSL-1.1

import {
	BUILT_IN_SIGNATURES,
	buildResult,
	DEFAULT_RETRIES,
	DEFAULT_TIMEOUT_MS,
	fetchProviderPayload,
	type LoadProviderSignaturesOptions,
	normalizeAllowedHosts,
	type ProviderSignature,
	type ProviderSourceResult,
	RUNTIME_SIGNATURE_CACHE_TTL_MS,
	validateRuntimeSourceUrl,
} from './provider-signature-source';

interface ProviderMatchEvidence {
	provider: string;
	matches: string[];
}

/** The last verified list for each setting (see `key` below); the settings come from the environment, so there are few. */
const lastKnownGood = new Map<string, ProviderSourceResult>();
let runtimeSignatureCache: {
	/** Address, allowed hosts and checksum: an answer is only good for callers with the same three settings. */
	key: string;
	result: ProviderSourceResult;
	expiresAt: number;
} | null = null;

function normalizeDomain(value: string): string {
	return value.trim().toLowerCase().replace(/\.$/, '');
}

function boundarySuffixMatch(hostname: string, suffix: string): boolean {
	const host = normalizeDomain(hostname);
	const normalizedSuffix = normalizeDomain(suffix);
	if (!host || !normalizedSuffix) return false;
	return host === normalizedSuffix || host.endsWith(`.${normalizedSuffix}`);
}


export async function loadProviderSignatures(options?: LoadProviderSignaturesOptions): Promise<ProviderSourceResult> {
	const timeoutMs = options?.timeoutMs ?? DEFAULT_TIMEOUT_MS;
	const retries = options?.retries ?? DEFAULT_RETRIES;
	const sourceUrl = options?.sourceUrl?.trim();
	const allowedHosts = normalizeAllowedHosts(options?.allowedHosts);
	const expectedSha256 = options?.expectedSha256?.trim();

	if (!sourceUrl) {
		return buildResult(BUILT_IN_SIGNATURES, 'built-in', false);
	}

	const now = Date.now();
	const key = JSON.stringify([sourceUrl, allowedHosts, expectedSha256]);
	if (runtimeSignatureCache && runtimeSignatureCache.key === key && runtimeSignatureCache.expiresAt > now) {
		return runtimeSignatureCache.result;
	}

	try {
		const validatedUrl = validateRuntimeSourceUrl(sourceUrl, allowedHosts);
		const payload = await fetchProviderPayload(validatedUrl.toString(), timeoutMs, retries, expectedSha256);
		if (!payload) {
			throw new Error('Provider signature source returned a redirect');
		}
		const result = buildResult(payload, 'runtime', false);
		lastKnownGood.set(key, result);
		runtimeSignatureCache = {
			key,
			result,
			expiresAt: now + RUNTIME_SIGNATURE_CACHE_TTL_MS,
		};
		return result;
	} catch {
		const previous = lastKnownGood.get(key);
		if (previous) {
			const staleResult = { ...previous, source: 'stale' as const, degraded: true, fetchedAt: new Date().toISOString() };
			runtimeSignatureCache = {
				key,
				result: staleResult,
				expiresAt: now + RUNTIME_SIGNATURE_CACHE_TTL_MS,
			};
			return staleResult;
		}
		const fallbackResult = buildResult(BUILT_IN_SIGNATURES, 'built-in', true);
		runtimeSignatureCache = {
			key,
			result: fallbackResult,
			expiresAt: now + RUNTIME_SIGNATURE_CACHE_TTL_MS,
		};
		return fallbackResult;
	}
}

/**
 * Test helper to reset provider signature loader state between cases.
 * @internal Exported for test use only.
 */
export function resetProviderSignatureState(): void {
	lastKnownGood.clear();
	runtimeSignatureCache = null;
}

export function detectProviderMatches(hosts: string[], signatures: ProviderSignature[]): ProviderMatchEvidence[] {
	const normalizedHosts = hosts.map((host) => normalizeDomain(host)).filter((host) => host.length > 0);
	const matches: ProviderMatchEvidence[] = [];

	for (const provider of signatures) {
		const providerMatches = new Set<string>();
		for (const host of normalizedHosts) {
			if (provider.domains.some((domain) => boundarySuffixMatch(host, domain))) {
				providerMatches.add(host);
			}
		}
		if (providerMatches.size > 0) {
			matches.push({ provider: provider.name, matches: Array.from(providerMatches) });
		}
	}

	return matches;
}

export function detectProviderMatchesBySelectors(selectors: string[], signatures: ProviderSignature[]): ProviderMatchEvidence[] {
	const normalizedSelectors = selectors.map((selector) => selector.trim().toLowerCase()).filter((selector) => selector.length > 0);
	const matches: ProviderMatchEvidence[] = [];

	for (const provider of signatures) {
		const hints = provider.selectorHints ?? [];
		if (hints.length === 0) continue;

		const providerMatches = normalizedSelectors.filter((selector) => hints.includes(selector));
		if (providerMatches.length > 0) {
			matches.push({ provider: provider.name, matches: Array.from(new Set(providerMatches)) });
		}
	}

	return matches;
}
