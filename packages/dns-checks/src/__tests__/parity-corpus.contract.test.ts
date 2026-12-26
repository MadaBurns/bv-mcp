// SPDX-License-Identifier: BUSL-1.1
/**
 * Cross-repo scoring parity — bv-mcp side.
 *
 * Runs the REAL checkDMARC (full fact-extraction + classifier) over each corpus
 * fixture's records and asserts the canonical score + missingControl. bv-web runs
 * the SAME corpus through its own full check; with the version-lock, agreement is
 * transitive (bv-web == corpus == bv-mcp). `treeWalkOnly` fixtures are skipped
 * here — bv-mcp does not tree-walk (documented bounded-non-parity).
 *
 * Design: bv-web docs/superpowers/specs/2026-05-31-cross-repo-scoring-parity-gate-design.md
 */
import { assert, describe, it, expect } from 'vitest';
import {
	checkDMARC,
	checkDANEHTTPS,
	checkDANE,
	checkSVCBHTTPS,
	checkDNSSEC,
	checkCAA,
	checkMX,
	checkTLSRPT,
	checkSPF,
	checkDKIM,
	checkBIMI,
	checkMTASTS,
	checkNS,
} from '../checks';
import { scoreIndicatesMissingControl, spfAllowsAnySender } from '../scoring';
import pkg from '../../package.json';
import {
	DMARC_PARITY_FIXTURES,
	DANE_HTTPS_PARITY_FIXTURES,
	DANE_EMAIL_PARITY_FIXTURES,
	SVCB_HTTPS_PARITY_FIXTURES,
	DNSSEC_PARITY_FIXTURES,
	CAA_PARITY_FIXTURES,
	MX_PARITY_FIXTURES,
	TLS_RPT_PARITY_FIXTURES,
	SPF_PARITY_FIXTURES,
	DKIM_PARITY_FIXTURES,
	BIMI_PARITY_FIXTURES,
	MTA_STS_PARITY_FIXTURES,
	NS_PARITY_FIXTURES,
	PARITY_CORPUS_VERSION,
} from '../parity-fixtures';

function missingControl(findings: Parameters<typeof scoreIndicatesMissingControl>[0]): boolean {
	return (
		scoreIndicatesMissingControl(findings) ||
		findings.some((f) => f.metadata?.missingControl === true)
	);
}

describe('DMARC parity corpus — bv-mcp full checkDMARC', () => {
	it('version-lock: package version === corpus version', () => {
		expect(pkg.version).toBe(PARITY_CORPUS_VERSION);
	});

	// bv-mcp now does the RFC 9989 §4.10 tree walk, so it asserts ALL DMARC
	// fixtures including the inheriting-subdomain case (formerly treeWalkOnly).
	for (const fx of DMARC_PARITY_FIXTURES) {
		it(`scores "${fx.name}" → ${fx.expectedScore} (missingControl=${fx.expectedMissingControl})`, async () => {
			const queryDNS = (async (name: string) => fx.records[name] ?? []) as never;
			const domain = fx.query.replace(/^_dmarc\./, '');
			const result = await checkDMARC(domain, queryDNS);
			expect({ score: result.score, missing: missingControl(result.findings) }).toEqual({
				score: fx.expectedScore,
				missing: fx.expectedMissingControl,
			});
		});
	}
});

describe('DANE-HTTPS parity corpus — bv-mcp full checkDANEHTTPS', () => {
	for (const fx of DANE_HTTPS_PARITY_FIXTURES) {
		it(`scores "${fx.name}" → ${fx.expectedScore} (missingControl=${fx.expectedMissingControl})`, async () => {
			const queryDNS = (async (name: string) =>
				name === `_443._tcp.${fx.domain}` ? fx.tlsa : []) as never;
			const rawQueryDNS = (async () => ({ AD: fx.ad })) as never;
			const result = await checkDANEHTTPS(fx.domain, queryDNS, { rawQueryDNS });
			expect({ score: result.score, missing: missingControl(result.findings) }).toEqual({
				score: fx.expectedScore,
				missing: fx.expectedMissingControl,
			});
		});
	}
});

describe('DANE-email parity corpus — bv-mcp full checkDANE', () => {
	for (const fx of DANE_EMAIL_PARITY_FIXTURES) {
		it(`scores "${fx.name}" → ${fx.expectedScore} (missingControl=${fx.expectedMissingControl})`, async () => {
			const queryDNS = (async (name: string, type: string) => {
				if (type === 'MX' && name === fx.domain) return fx.mx;
				if (type === 'TLSA') {
					const host = name.replace(/^_25\._tcp\./, '');
					return fx.tlsaByHost[host] ?? [];
				}
				return [];
			}) as never;
			// rawQueryDNS(mxHost, 'A', true) → AD flag of that MX host's zone (RFC 7672).
			const rawQueryDNS = (async (name: string) => ({ AD: fx.adByHost[name] ?? false })) as never;
			const result = await checkDANE(fx.domain, queryDNS, { rawQueryDNS });
			expect({ score: result.score, missing: missingControl(result.findings) }).toEqual({
				score: fx.expectedScore,
				missing: fx.expectedMissingControl,
			});
		});
	}
});

describe('SVCB-HTTPS parity corpus — bv-mcp full checkSVCBHTTPS', () => {
	for (const fx of SVCB_HTTPS_PARITY_FIXTURES) {
		it(`scores "${fx.name}" → ${fx.expectedScore} (missingControl=${fx.expectedMissingControl})`, async () => {
			const queryDNS = (async (name: string, type: string) =>
				type === 'HTTPS' && name === fx.domain ? fx.https : []) as never;
			const result = await checkSVCBHTTPS(fx.domain, queryDNS);
			expect({ score: result.score, missing: missingControl(result.findings) }).toEqual({
				score: fx.expectedScore,
				missing: fx.expectedMissingControl,
			});
		});
	}
});

describe('DNSSEC parity corpus — bv-mcp full checkDNSSEC', () => {
	for (const fx of DNSSEC_PARITY_FIXTURES) {
		it(`scores "${fx.name}" → ${fx.expectedScore} (missingControl=${fx.expectedMissingControl})`, async () => {
			const queryDNS = (async (_name: string, type: string) =>
				type === 'DNSKEY' ? fx.dnskey : type === 'DS' ? fx.ds : type === 'NSEC3PARAM' ? fx.nsec3param : []) as never;
			const rawQueryDNS = (async () => ({ AD: fx.ad })) as never;
			const result = await checkDNSSEC(fx.domain, queryDNS, { rawQueryDNS });
			expect({ score: result.score, missing: missingControl(result.findings) }).toEqual({
				score: fx.expectedScore,
				missing: fx.expectedMissingControl,
			});
		});
	}
});

describe('CAA parity corpus — bv-mcp full checkCAA', () => {
	for (const fx of CAA_PARITY_FIXTURES) {
		it(`scores "${fx.name}" → ${fx.expectedScore} (missingControl=${fx.expectedMissingControl})`, async () => {
			const queryDNS = (async (name: string, type: string) =>
				type === 'CAA' && name === fx.domain ? fx.caa : []) as never;
			const result = await checkCAA(fx.domain, queryDNS);
			expect({ score: result.score, missing: missingControl(result.findings) }).toEqual({
				score: fx.expectedScore,
				missing: fx.expectedMissingControl,
			});
		});
	}
});

describe('MX parity corpus — bv-mcp full checkMX', () => {
	for (const fx of MX_PARITY_FIXTURES) {
		it(`scores "${fx.name}" → ${fx.expectedScore} (missingControl=${fx.expectedMissingControl})`, async () => {
			const queryDNS = (async (name: string, type: string) => {
				if (type === 'MX' && name === fx.domain) return fx.mx;
				if (type === 'TXT' && name === fx.domain) return fx.txt;
				if (type === 'A') return fx.hostA[name] ?? [];
				return [];
			}) as never;
			const result = await checkMX(fx.domain, queryDNS);
			expect({ score: result.score, missing: missingControl(result.findings) }).toEqual({
				score: fx.expectedScore,
				missing: fx.expectedMissingControl,
			});
		});
	}
});

describe('TLS-RPT parity corpus — bv-mcp full checkTLSRPT', () => {
	for (const fx of TLS_RPT_PARITY_FIXTURES) {
		it(`scores "${fx.name}" → ${fx.expectedScore} (missingControl=${fx.expectedMissingControl})`, async () => {
			const queryDNS = (async (name: string, type: string) =>
				type === 'TXT' && name === `_smtp._tls.${fx.domain}` ? fx.txt : []) as never;
			const result = await checkTLSRPT(fx.domain, queryDNS);
			expect({ score: result.score, missing: missingControl(result.findings) }).toEqual({
				score: fx.expectedScore,
				missing: fx.expectedMissingControl,
			});
		});
	}
});

describe('SPF parity corpus — bv-mcp full checkSPF', () => {
	it.each([
		['permissive +all', 'critical', 60],
		['open include', 'critical', 60],
		['open redirect', 'critical', 60],
		['malformed target', null, 100],
		['neutral redirect', 'low', 100],
	] as const)('pins the sender verdict and score for %s', async (name, severity, score) => {
		const fx = SPF_PARITY_FIXTURES.find((fixture) => fixture.name === name);
		assert.isDefined(fx);
		const result = await checkSPF(fx.domain, async (host, type) => type === 'TXT' ? (fx.txtByName[host] ?? []) : []);
		expect(result.score).toBe(score);
		expect(spfAllowsAnySender(result)).toBe(severity === 'critical');
		expect(result.findings.filter((f) => f.severity !== 'info').map((f) => f.severity)).toEqual(severity ? [severity] : []);
	});

	for (const fx of SPF_PARITY_FIXTURES) {
		it(`scores "${fx.name}" → ${fx.expectedScore} (missingControl=${fx.expectedMissingControl})`, async () => {
			const queryDNS = (async (name: string, type: string) =>
				type === 'TXT' ? (fx.txtByName[name] ?? []) : []) as never;
			const result = await checkSPF(fx.domain, queryDNS);
			expect({ score: result.score, missing: missingControl(result.findings) }).toEqual({
				score: fx.expectedScore,
				missing: fx.expectedMissingControl,
			});
		});
	}
});

describe('DKIM parity corpus — bv-mcp full checkDKIM', () => {
	for (const fx of DKIM_PARITY_FIXTURES) {
		it(`scores "${fx.name}" → ${fx.expectedScore} (missingControl=${fx.expectedMissingControl})`, async () => {
			const queryDNS = (async (name: string, type: string) =>
				type === 'TXT' && name === `${fx.selector}._domainkey.${fx.domain}` ? fx.txt : []) as never;
			const result = await checkDKIM(fx.domain, queryDNS, { selector: fx.selector });
			expect({ score: result.score, missing: missingControl(result.findings) }).toEqual({
				score: fx.expectedScore,
				missing: fx.expectedMissingControl,
			});
		});
	}
});

describe('BIMI parity corpus — bv-mcp full checkBIMI', () => {
	for (const fx of BIMI_PARITY_FIXTURES) {
		it(`scores "${fx.name}" → ${fx.expectedScore} (missingControl=${fx.expectedMissingControl})`, async () => {
			// No fetchFn → logo is not fetched; corpus locks the DNS-derived bands only.
			const queryDNS = (async (name: string, type: string) => {
				if (type !== 'TXT') return [];
				if (name === `default._bimi.${fx.domain}`) return fx.bimi;
				if (name === `_dmarc.${fx.domain}`) return fx.dmarc;
				return [];
			}) as never;
			const result = await checkBIMI(fx.domain, queryDNS);
			expect({ score: result.score, missing: missingControl(result.findings) }).toEqual({
				score: fx.expectedScore,
				missing: fx.expectedMissingControl,
			});
		});
	}
});

describe('NS parity corpus — bv-mcp full checkNS', () => {
	for (const fx of NS_PARITY_FIXTURES) {
		it(`scores "${fx.name}" → ${fx.expectedScore} (lame confidence=${fx.expectedLameConfidence})`, async () => {
			const queryDNS = (async (name: string, type: string) => (type === 'NS' && name === fx.domain ? fx.ns : [])) as never;
			// The raw resolver is what the reachability AND claimability probes read. Unlisted
			// (name, type) pairs answer NOERROR/empty — "exists, no such record" — which must
			// never be mistaken for "unregistered".
			const rawQueryDNS = (async (name: string, type: string) => {
				const hit = fx.doh[name]?.[type as 'A' | 'AAAA' | 'NS' | 'SOA'];
				return hit ? { Status: hit.status, Answer: hit.answers ?? [] } : { Status: 0, Answer: [] };
			}) as never;

			const result = await checkNS(fx.domain, queryDNS, { rawQueryDNS });
			const lame = result.findings.find((f) => f.metadata?.lameDelegation === 'partial');

			expect({
				score: result.score,
				missing: missingControl(result.findings),
				confidence: (lame?.metadata?.confidence as string | undefined) ?? null,
			}).toEqual({
				score: fx.expectedScore,
				missing: fx.expectedMissingControl,
				confidence: fx.expectedLameConfidence,
			});
		});
	}
});

describe('MTA-STS parity corpus — bv-mcp full checkMTASTS', () => {
	for (const fx of MTA_STS_PARITY_FIXTURES) {
		it(`scores "${fx.name}" → ${fx.expectedScore} (missingControl=${fx.expectedMissingControl})`, async () => {
			const queryDNS = (async (name: string, type: string) => {
				if (type === 'MX' && name === fx.domain) return fx.mx;
				if (type === 'TXT' && name === `_mta-sts.${fx.domain}`) return fx.sts;
				if (type === 'TXT' && name === `_smtp._tls.${fx.domain}`) return fx.tlsrpt;
				return [];
			}) as never;
			// fetchFn serves the policy file body (or a 404 when policy === null).
			const fetchFn = (async () =>
				fx.policy === null ? new Response(null, { status: 404 }) : new Response(fx.policy, { status: 200 })) as never;
			const result = await checkMTASTS(fx.domain, queryDNS, { fetchFn });
			expect({ score: result.score, missing: missingControl(result.findings) }).toEqual({
				score: fx.expectedScore,
				missing: fx.expectedMissingControl,
			});
		});
	}
});
