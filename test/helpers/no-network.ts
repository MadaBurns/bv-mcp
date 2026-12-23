// SPDX-License-Identifier: BUSL-1.1

/**
 * Keeps brand-discovery specs off the network.
 *
 * `forbidNetwork()` replaces the global fetch with one that records and throws.
 * The afterEach assertion is what fails the test: signal detectors swallow fetch
 * errors, so the throw alone would pass unnoticed.
 */

import { afterEach, beforeEach, expect, vi } from 'vitest';
import type { DiscoverBrandDomainsDeps } from '../../src/tools/discover-brand-domains';

export function forbidNetwork(): void {
	const requested: string[] = [];
	beforeEach(() => {
		requested.length = 0;
		vi.stubGlobal('fetch', async (input: RequestInfo | URL) => {
			const url = input instanceof Request ? input.url : String(input);
			requested.push(url);
			throw new Error(`unmocked fetch in a no-network spec: ${url}`);
		});
	});
	afterEach(() => {
		vi.unstubAllGlobals();
		expect(requested, 'unmocked fetch calls').toEqual([]);
	});
}

/** `detectAppLinks` dep for a seed that publishes no app-link files. */
export const noAppLinks: DiscoverBrandDomainsDeps['detectAppLinks'] = async (seedDomain) => ({
	seedDomain,
	coOwnedDomains: [],
	queryStatus: 'ok',
	wildcardScopes: [],
	fetchedSources: ['apple_app_site_association', 'android_asset_links'],
	failedSources: [],
});
