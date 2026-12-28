// SPDX-License-Identifier: BUSL-1.1
import { env } from 'cloudflare:test';
import type { IntelGatewayBinding } from '../../src/lib/brand-tier2-evidence';
import { buildBrandTierLookups } from '../../src/lib/brand-tier-lookups';

// Miniflare supplies this binding only to tests. Each request crosses the Worker boundary.
export const producer = (env as unknown as { TEST_BRAND_CONTRACT: Fetcher & IntelGatewayBinding }).TEST_BRAND_CONTRACT;
export function brandLookups(key = 'fixture-key') {
	return buildBrandTierLookups({
		BV_ENTERPRISE: producer,
		BV_INFRA_GRAPH: producer,
		BV_INTEL_GATEWAY: producer,
		BV_WEB_INTERNAL_KEY: key,
	});
}
