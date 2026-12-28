// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from 'vitest';
import { brandLookups } from './helpers/brand-contract';

describe('Tier 0 tenant lookup over a local service binding', () => {
	it('returns a registered domain with the producer tenant ID', async () => {
		const result = await brandLookups().tier0Lookup!('example.test');
		expect(result).toEqual({
			status: 'ok',
			optedOut: false,
			observations: [{ candidate: 'example.test', source: 'tenant_domains', tier: 0, confidence: 1, tenantId: 'fixture' }],
		});
	});

	it('suppresses registered domains that opted out', async () => {
		const result = await brandLookups().tier0Lookup!('private.example.test');
		expect(result).toEqual({ status: 'ok', optedOut: true, observations: [] });
	});

	it('degrades on a producer 503', async () => {
		const result = await brandLookups().tier0Lookup!('unavailable.example.test');
		expect(result).toMatchObject({ status: 'degraded', observations: [] });
	});
});
