// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from 'vitest';
import { brandLookups, producer } from './helpers/brand-contract';

describe('Tier 1 graph lookup over a local service binding', () => {
	it('propagates freshness and returns one observation per related domain', async () => {
		const result = await brandLookups().tier1Lookup!('example.test');
		expect(result).toMatchObject({
			status: 'ok',
			triggerTier3Fallback: false,
			freshness: { overallStaleness: 'fresh', perSignalType: { ns: { capturedAt: 1779000000, ageHours: 2 } } },
		});
		expect(result.observations.map(({ candidate }) => candidate).sort()).toEqual(['pay.example.test', 'store.example.test']);
	});

	it('sends the required X-Contract-Version header', async () => {
		const withoutVersion = await producer.fetch('https://example.test/domain/example.test/related', {
			headers: { Authorization: 'Bearer fixture-key' },
		});
		expect(withoutVersion.status).toBe(400);
		expect(await withoutVersion.json()).toEqual({ error: 'unsupported_version' });
		expect((await brandLookups().tier1Lookup!('example.test')).status).toBe('ok');
	});

	it('combines shared signals and keeps the strongest one for a candidate', async () => {
		const result = await brandLookups().tier1Lookup!('example.test');
		expect(result.observations.find(({ candidate }) => candidate === 'pay.example.test')).toMatchObject({
			tier: 1,
			source: 'infra_graph_signal',
			numSharedSignals: 2,
			signalType: 'ns',
			specificityScore: 0.8,
			signalTypes: ['ns', 'mx'],
		});
	});

	it('requests fallback when the producer rejects the internal key', async () => {
		const result = await brandLookups('incorrect').tier1Lookup!('example.test');
		expect(result).toMatchObject({
			status: 'degraded',
			observations: [],
			degradedReason: 'http_401:internal_key_invalid',
			triggerTier3Fallback: true,
		});
	});
});
