// SPDX-License-Identifier: BUSL-1.1
import { WorkerEntrypoint } from 'cloudflare:workers';

// Test-only producer. Keep the wire contract independent of the consumer's schemas.
export default class BrandContractFixture extends WorkerEntrypoint {
	async fetch(request) {
		const { pathname } = new URL(request.url);
		if (request.method !== 'GET') return new Response(null, { status: 405 });
		if (request.headers.get('Authorization') !== 'Bearer fixture-key') {
			return Response.json({ error: 'internal_key_invalid' }, { status: 401 });
		}
		if (pathname === '/internal/tenant-domains/unavailable.example.test') return new Response(null, { status: 503 });
		if (pathname === '/internal/tenant-domains/example.test' || pathname === '/internal/tenant-domains/private.example.test') {
			return Response.json({ isRegistered: true, tenantId: 'fixture', isOptedOut: pathname.endsWith('/private.example.test') });
		}
		if (pathname !== '/domain/example.test/related') return new Response(null, { status: 404 });
		if (request.headers.get('X-Contract-Version') !== '1') {
			return Response.json({ error: 'unsupported_version' }, { status: 400 });
		}
		return Response.json({
			domain: 'example.test',
			totalRelated: 2,
			clusters: [{ id: 'one', name: null, type: 'organization', riskLevel: 'low', domainCount: 2, matchScore: 0.8 }],
			sharedSignals: [
				{
					signalType: 'ns',
					signalValue: 'ns.example.test',
					specificityScore: 0.8,
					coOccurringDomains: ['store.example.test', 'pay.example.test'],
				},
				{ signalType: 'mx', signalValue: 'mx.example.test', specificityScore: 0.4, coOccurringDomains: ['pay.example.test'] },
			],
			freshness: { overallStaleness: 'fresh', perSignalType: { ns: { capturedAt: 1779000000, ageHours: 2 } } },
		});
	}

	async getDomainEvidence({ domain }) {
		if (domain === 'private.example.test') return { ok: false, error: 'opted_out' };
		if (domain === 'absent.example.test') return { ok: false, error: 'not_in_corpus' };
		if (domain !== 'example.test') throw new Error('Unexpected fixture domain');
		return {
			ok: true,
			domain,
			region: 'AMER',
			latestScan: { capturedAt: 1779000000, score: 85, threatLevel: 'secure' },
			scanHistory: [],
			scoreAlerts: [],
		};
	}
}
