// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from 'vitest';
import { brandLookups, producer } from './helpers/brand-contract';

describe('Tier 2 evidence over a local Worker RPC binding', () => {
	it('maps a known seed to its latest scan', async () => {
		const result = await brandLookups().tier2Lookup!('example.test');
		expect(result).toEqual({
			status: 'ok',
			observations: [
				{ candidate: 'example.test', source: 'gsi_evidence', tier: 2, confidence: 0.9, threatLevel: 'secure', capturedAt: 1779000000 },
			],
		});
	});

	it.each([
		['absent.example.test', 'not_in_corpus'],
		['private.example.test', 'opted_out'],
	])('returns no evidence for %s when the producer reports %s', async (domain, error) => {
		expect(await producer.getDomainEvidence({ domain })).toEqual({ ok: false, error });
		expect(await brandLookups().tier2Lookup!(domain)).toEqual({ status: 'skipped', observations: [] });
	});
});
