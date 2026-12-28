// SPDX-License-Identifier: BUSL-1.1
//
// Regression suite for the CT ENUMERATION-HONESTY defect (follow-on to #573/#577).
//
// #577 fixed a real silent truncation and, in doing so, shipped a field named
// `enumerationComplete`. Its authored meaning was narrow and true — "we
// paginated the ONE source that answered to the end of its index" — but its
// NAME asserts something far larger, and a reasonable consumer reads
// `enumerationComplete: true` as "this is the estate".
//
// Measured against production on 2026-07-27 (bnz.co.nz):
//   - the tool returned 165 unique names, `sources: ["certspotter"]`,
//     `truncated: false`, `enumerationComplete: true`;
//   - crt.sh's full CT history for the same estate holds 420 unique names;
//   - four of the missing names — ams.privatebank / realme / cardsecurity /
//     myaccess .bnz.co.nz — resolve to live production IPs.
// So a `true` flag accompanied a ~60%-short answer about a bank's external
// attack surface. That is the same false-confidence class the whole #573/#575/
// #577 campaign exists to remove, one level up.
//
// What is locked here:
//   1. NO field on the result may assert estate-level completeness. The
//      `enumerationComplete` NAME is gone; the narrow truth it encoded lives on
//      as `sourceIndexExhausted`, which cannot be misread.
//   2. Every result carries a `coverage` record whose `basis` is the literal
//      'ct-sample' — a one-member union, so there is no representable value
//      meaning "inventory".
//   3. Coverage names which sources contributed, which were attempted and
//      failed, and which were never consulted at all — the production payload
//      showed `["certspotter"]` with no hint that crt.sh had been asked and had
//      failed, nor that Certspotter's free tier only sees a ~1-year window.
//   4. The rendered text ALWAYS carries the sample caveat, including on the
//      fully-successful single-source path — the exact case that read as
//      authoritative before.

import { describe, it, expect, afterEach, beforeEach, vi } from 'vitest';
import { setupFetchMock } from './helpers/dns-mock';

const { restore } = setupFetchMock();

afterEach(() => restore());

function entry(name: string, i: number) {
	return {
		name_value: name,
		issuer_name: "CN=R3, O=Let's Encrypt",
		not_before: `2026-01-01T00:00:00.${String(9_999 - i).padStart(4, '0')}Z`,
		not_after: '2030-01-01T00:00:00Z',
	};
}

/** One Certspotter issuance with an `id` (the pagination cursor). */
function issuance(id: number, names: string[]) {
	return {
		id: String(id),
		dns_names: names,
		not_before: '2026-02-01T00:00:00Z',
		not_after: '2030-05-01T00:00:00Z',
		issuer: { name: "C=US, O=Let's Encrypt, CN=R11" },
	};
}

describe('discover_subdomains — no field may assert estate completeness', () => {
	beforeEach(() => {
		vi.spyOn(console, 'log').mockImplementation(() => {});
	});
	afterEach(() => vi.restoreAllMocks());

	it('does not expose an `enumerationComplete` field at all', async () => {
		const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
		globalThis.fetch = vi.fn(async (url: string | URL | Request) => {
			const s = typeof url === 'string' ? url : url instanceof URL ? url.toString() : (url as Request).url;
			if (s.includes('crt.sh')) return Response.json([entry('a.example.com', 0)], { status: 200 });
			return Response.json({ Status: 0, Answer: [] }, { status: 200 });
		});

		const result = await discoverSubdomains('example.com');

		// The name is the defect. Not renamed-and-aliased — gone.
		expect(result).not.toHaveProperty('enumerationComplete');
		expect(JSON.stringify(result)).not.toContain('enumerationComplete');
	});

	it('reports the narrow per-source truth as `sourceIndexExhausted` while refusing the inventory claim', async () => {
		const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
		globalThis.fetch = vi.fn(async (url: string | URL | Request) => {
			const s = typeof url === 'string' ? url : url instanceof URL ? url.toString() : (url as Request).url;
			if (s.includes('crt.sh')) return Response.json([entry('a.example.com', 0), entry('b.example.com', 1)], { status: 200 });
			return Response.json({ Status: 0, Answer: [] }, { status: 200 });
		});

		const result = await discoverSubdomains('example.com');

		// We DID read crt.sh's answer to the end — that narrow claim survives…
		expect(result.sourceIndexExhausted).toBe(true);
		// …but it is explicitly NOT an estate inventory.
		expect(result.coverage?.basis).toBe('ct-sample');
		expect(result.coverage?.caveat).toMatch(/not (an )?(estate )?inventory/i);
	});
});

describe('discover_subdomains — per-source coverage record', () => {
	beforeEach(() => {
		vi.spyOn(console, 'log').mockImplementation(() => {});
	});
	afterEach(() => vi.restoreAllMocks());

	it('records a failed source alongside the one that answered (the production bnz.co.nz shape)', async () => {
		const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
		globalThis.fetch = vi.fn(async (url: string | URL | Request) => {
			const s = typeof url === 'string' ? url : url instanceof URL ? url.toString() : (url as Request).url;
			// crt.sh 502s — exactly what it did on 6 of 8 live samples on 2026-07-27.
			if (s.includes('crt.sh')) return Response.json({}, { status: 502 });
			if (s.includes('certspotter.com')) {
				return Response.json([issuance(1, ['api.example.com']), issuance(2, ['vpn.example.com'])], { status: 200 });
			}
			return Response.json({ Status: 0, Answer: [] }, { status: 200 });
		});

		const result = await discoverSubdomains('example.com');

		expect(result.sources).toEqual(['certspotter']);
		// The old payload stopped there. A caller could not tell that crt.sh had
		// been asked and had failed — i.e. that recall was degraded.
		const crtsh = result.coverage?.perSource.find((s) => s.source === 'crtsh');
		expect(crtsh).toBeDefined();
		expect(crtsh?.outcome).toBe('http_error');
		expect(crtsh?.contributed).toBe(false);
		expect(result.coverage?.contributing).toEqual(['certspotter']);
		expect(result.coverage?.degraded).toBe(true);
	});

	it('names the sources that were never consulted on the certstream fast path', async () => {
		const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
		const certstreamFetch = vi.fn(async () =>
			Response.json({
				domain: 'example.com',
				subdomains: ['api.example.com', 'vpn.example.com'],
				certificateCount: 2,
				timedOut: false,
				cached: false,
			}),
		);
		globalThis.fetch = vi.fn(async () => {
			throw new Error('direct sources must not be used when certstream answers');
		});

		const result = await discoverSubdomains('example.com', { fetch: certstreamFetch as unknown as typeof fetch });

		expect(result.coverage?.contributing).toEqual(['certstream']);
		// A fast-path answer is ONE source's view. crt.sh and Certspotter were
		// never asked, and the caller has to be able to see that.
		expect(result.coverage?.notConsulted).toContain('crtsh');
		expect(result.coverage?.notConsulted).toContain('certspotter');
	});

	// #738 item 4. Measured in production 2026-08-21: `BV_CERTSTREAM` was bound to a
	// worker that 404s every CT route, so the fast path was entered and failed on
	// EVERY call — 13/13 requests, confirmed by Cloudflare observability — while the
	// payload said "Not consulted on this call: certstream".
	//
	// `queryCertstreamEndpoint` returned `null` on `!response.ok` without recording an
	// attempt, and `buildCtCoverage` derives `notConsulted` as "known sources minus
	// ATTEMPTED", so a source that failed was indistinguishable from one never asked.
	// That inverts the meaning this module exists to protect (`ct-coverage.ts`: "sources
	// that were never consulted are named explicitly, so a fast-path single-source answer
	// cannot masquerade as a multi-source consensus"), and it hides a hard outage as a
	// benign configuration note — the operator sees "not consulted" and concludes the
	// binding is absent, when it is present and broken.
	describe('a certstream fast path that FAILED is never reported as never-asked', () => {
		// Every distinct way the fast path can fail. The bug was NOT specific to 404 —
		// it swallowed the whole `!response.ok` branch plus every throw — so the lock is
		// the INVARIANT across failure modes, not one literal status.
		const failureModes: Array<{ label: string; respond: () => Promise<Response>; outcome: string }> = [
			{
				label: '404 (wrong worker deployed at that name)',
				respond: async () => Response.json({ error: 'Not found' }, { status: 404 }),
				outcome: 'http_error',
			},
			{ label: '500 (upstream fault)', respond: async () => Response.json({ error: 'boom' }, { status: 500 }), outcome: 'http_error' },
			{
				label: '429 (quota spent)',
				respond: async () => Response.json({ error: 'rate limited' }, { status: 429 }),
				outcome: 'rate_limited',
			},
		];

		for (const mode of failureModes) {
			it(`records certstream as attempted-and-failed on ${mode.label}`, async () => {
				const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
				const certstreamFetch = vi.fn(mode.respond);
				globalThis.fetch = vi.fn(async (url: string | URL | Request) => {
					const s = typeof url === 'string' ? url : url instanceof URL ? url.toString() : (url as Request).url;
					if (s.includes('crt.sh')) return Response.json({}, { status: 502 });
					if (s.includes('certspotter.com')) return Response.json([issuance(1, ['api.example.com'])], { status: 200 });
					return Response.json({ Status: 0, Answer: [] }, { status: 200 });
				});

				const result = await discoverSubdomains('example.com', { fetch: certstreamFetch as unknown as typeof fetch });

				// The binding WAS exercised — assert the premise, so this test cannot pass
				// by the fast path silently never running.
				expect(certstreamFetch).toHaveBeenCalled();

				// The defect, stated directly.
				expect(result.coverage?.notConsulted).not.toContain('certstream');

				const certstream = result.coverage?.perSource.find((s) => s.source === 'certstream');
				expect(certstream).toBeDefined();
				expect(certstream?.outcome).toBe(mode.outcome);
				expect(certstream?.contributed).toBe(false);
				expect(result.coverage?.unavailable).toContain('certstream');

				// The prose a human actually reads must not call it never-asked either.
				expect(result.coverage?.caveat).not.toMatch(/Not consulted on this call:[^.]*certstream/);
			});
		}

		it('keeps the 429 when /enumerate is rate-limited and /sans then fails generically', async () => {
			// The fast path is a two-endpoint ladder, so the two calls can fail
			// differently. A 429 must survive: it is the one outcome whose correct
			// response is the OPPOSITE of the usual one — back off, because retrying
			// extends a lockout on a quota shared with the next domain scanned (#735).
			// Letting the later 500 win would tell the caller "retry, may be transient".
			const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
			const certstreamFetch = vi.fn(async (input: RequestInfo | URL) => {
				const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : (input as Request).url;
				return url.includes('/enumerate')
					? Response.json({ error: 'rate limited' }, { status: 429 })
					: Response.json({ error: 'boom' }, { status: 500 });
			});
			globalThis.fetch = vi.fn(async (url: string | URL | Request) => {
				const s = typeof url === 'string' ? url : url instanceof URL ? url.toString() : (url as Request).url;
				if (s.includes('crt.sh')) return Response.json({}, { status: 502 });
				if (s.includes('certspotter.com')) return Response.json([issuance(1, ['api.example.com'])], { status: 200 });
				return Response.json({ Status: 0, Answer: [] }, { status: 200 });
			});

			const result = await discoverSubdomains('example.com', { fetch: certstreamFetch as unknown as typeof fetch });

			// Both endpoints were exercised — otherwise this passes vacuously.
			expect(certstreamFetch).toHaveBeenCalledTimes(2);
			expect(result.coverage?.perSource.find((s) => s.source === 'certstream')?.outcome).toBe('rate_limited');
		});

		it('still reports certstream as notConsulted when the binding is genuinely absent', async () => {
			// The control. Unbinding restored a TRUE statement, and the fix must not
			// destroy it — otherwise "not consulted" becomes unreachable and the field
			// stops discriminating at all.
			const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
			globalThis.fetch = vi.fn(async (url: string | URL | Request) => {
				const s = typeof url === 'string' ? url : url instanceof URL ? url.toString() : (url as Request).url;
				if (s.includes('crt.sh')) return Response.json({}, { status: 502 });
				if (s.includes('certspotter.com')) return Response.json([issuance(1, ['api.example.com'])], { status: 200 });
				return Response.json({ Status: 0, Answer: [] }, { status: 200 });
			});

			const result = await discoverSubdomains('example.com');

			expect(result.coverage?.notConsulted).toContain('certstream');
			expect(result.coverage?.perSource.find((s) => s.source === 'certstream')).toBeUndefined();
		});
	});

	it('labels each source with the slice of CT history it can even see', async () => {
		const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
		globalThis.fetch = vi.fn(async (url: string | URL | Request) => {
			const s = typeof url === 'string' ? url : url instanceof URL ? url.toString() : (url as Request).url;
			if (s.includes('crt.sh')) return Response.json({}, { status: 502 });
			if (s.includes('certspotter.com')) return Response.json([issuance(1, ['api.example.com'])], { status: 200 });
			return Response.json({ Status: 0, Answer: [] }, { status: 200 });
		});

		const result = await discoverSubdomains('example.com');

		const cs = result.coverage?.perSource.find((s) => s.source === 'certspotter');
		expect(cs?.indexExhausted).toBe(false);
		expect(cs?.historyWindow).toBe('unexpired-only');

		// crt.sh is queried with `exclude=expired`, so even a healthy crt.sh only
		// ever shows currently-valid certificates.
		const crt = result.coverage?.perSource.find((s) => s.source === 'crtsh');
		expect(crt?.historyWindow).toBe('unexpired-only');
	});

	it('carries coverage through the MCP handler structuredContent', async () => {
		const { handleToolsCall } = await import('../src/handlers/tools');
		globalThis.fetch = vi.fn(async (url: string | URL | Request) => {
			const s = typeof url === 'string' ? url : url instanceof URL ? url.toString() : (url as Request).url;
			if (s.includes('crt.sh')) return Response.json([entry('a.example.com', 0)], { status: 200 });
			return Response.json({ Status: 0, Answer: [] }, { status: 200 });
		});

		const res = await handleToolsCall({ name: 'discover_subdomains', arguments: { domain: 'example.com' } }, undefined, undefined);
		const payload = res.structuredContent as Record<string, unknown>;

		expect(payload).not.toHaveProperty('enumerationComplete');
		expect((payload.coverage as { basis?: string } | undefined)?.basis).toBe('ct-sample');
	});
});

describe('discover_subdomains — issues[] carries the sample caveat', () => {
	beforeEach(() => {
		vi.spyOn(console, 'log').mockImplementation(() => {});
	});
	afterEach(() => vi.restoreAllMocks());

	it('always emits a ct_sample_not_inventory issue on a non-empty result', async () => {
		const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
		globalThis.fetch = vi.fn(async (url: string | URL | Request) => {
			const s = typeof url === 'string' ? url : url instanceof URL ? url.toString() : (url as Request).url;
			if (s.includes('crt.sh')) return Response.json([entry('a.example.com', 0)], { status: 200 });
			return Response.json([]);
		});

		const result = await discoverSubdomains('example.com');

		// Structured consumers that read ONLY `issues[]` (the failure mode the
		// `unconfirmed_zero` issue was added for) must also see the caveat.
		const caveat = result.issues.find((i) => i.type === 'ct_sample_not_inventory');
		expect(caveat).toBeDefined();
		expect(caveat?.detail).toMatch(/lower bound|not an inventory|not a complete/i);
	});

	it('keeps the caveat detail short enough to survive the 200-char compact sanitizer', async () => {
		const { discoverSubdomains, formatSubdomainDiscovery } = await import('../src/tools/discover-subdomains');
		globalThis.fetch = vi.fn(async (url: string | URL | Request) => {
			const s = typeof url === 'string' ? url : url instanceof URL ? url.toString() : (url as Request).url;
			if (s.includes('crt.sh')) return Response.json([entry('a.example.com', 0)], { status: 200 });
			return Response.json({ Status: 0, Answer: [] }, { status: 200 });
		});

		const result = await discoverSubdomains('example.com');
		const caveat = result.issues.find((i) => i.type === 'ct_sample_not_inventory');

		// `formatCompact` pushes issue details through `sanitizeOutputText(…, 200)`.
		// A caveat truncated mid-sentence loses the clause that carries the meaning,
		// so the rendered line must be a complete sentence.
		expect(caveat!.detail.length).toBeLessThanOrEqual(200);
		expect(formatSubdomainDiscovery(result, 'compact')).toContain(caveat!.detail);
	});

	it('prepends the caveat so a display-truncated issue list cannot drop it', async () => {
		const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
		globalThis.fetch = vi.fn(async (url: string | URL | Request) => {
			const s = typeof url === 'string' ? url : url instanceof URL ? url.toString() : (url as Request).url;
			if (s.includes('crt.sh')) {
				return Response.json(
					Array.from({ length: 40 }, (_, i) => entry(`shadow${i}.example.com`, i)),
					{ status: 200 },
				);
			}
			return Response.json({ Status: 0, Answer: [] }, { status: 200 });
		});

		const result = await discoverSubdomains('example.com');
		expect(result.issues[0].type).toBe('ct_sample_not_inventory');
	});
});

describe('discover_subdomains — rendered text always states the sample caveat', () => {
	beforeEach(() => {
		vi.spyOn(console, 'log').mockImplementation(() => {});
	});
	afterEach(() => vi.restoreAllMocks());

	async function renderLiveRun(format: 'full' | 'compact') {
		const { discoverSubdomains, formatSubdomainDiscovery } = await import('../src/tools/discover-subdomains');
		globalThis.fetch = vi.fn(async (url: string | URL | Request) => {
			const s = typeof url === 'string' ? url : url instanceof URL ? url.toString() : (url as Request).url;
			if (s.includes('crt.sh')) return Response.json({}, { status: 502 });
			if (s.includes('certspotter.com')) return Response.json([issuance(1, ['api.example.com'])], { status: 200 });
			return Response.json({ Status: 0, Answer: [] }, { status: 200 });
		});
		const result = await discoverSubdomains('example.com');
		return formatSubdomainDiscovery(result, format);
	}

	it('states the caveat in full format even when the single source was exhausted', async () => {
		const output = await renderLiveRun('full');
		expect(output).toMatch(/lower bound/i);
		expect(output).toMatch(/sample/i);
		// It must never read as an inventory.
		expect(output).not.toMatch(/complete inventory|full inventory|entire estate/i);
	});

	it('states the caveat in compact format too', async () => {
		const output = await renderLiveRun('compact');
		expect(output).toMatch(/lower bound/i);
	});

	it('names the failed source in the rendered coverage line', async () => {
		const output = await renderLiveRun('full');
		expect(output).toContain('crtsh');
		expect(output).toContain('certspotter');
	});

	// #735 — the total-failure banner told EVERY caller to "retry shortly".
	//
	// That is right for an upstream outage and wrong for a timeout. Measured
	// 2026-08-21: certspotter returned HTTP 504 {"code":"timeout"} for meta.com
	// ("domains with a huge number of sub-domains or certificates") while
	// answering anthropic.com with HTTP 200 in the same window. So the timeout is
	// a deterministic property of the domain's certificate population under an
	// unpaginated query, not a transient blip — retrying is guaranteed to fail
	// again, forever, on exactly the largest and most interesting estates.
	describe('total-failure banner distinguishes transient from deterministic (#735)', () => {
		async function renderUnavailable(perSource: Array<{ source: string; outcome: string }>, notConsulted: string[] = []) {
			const { formatSubdomainDiscovery } = await import('../src/tools/discover-subdomains');
			const { buildCtCoverage } = await import('../src/lib/ct-coverage');
			const coverage = buildCtCoverage(perSource.map((s) => ({ source: s.source, outcome: s.outcome as never, contributed: false })));
			return formatSubdomainDiscovery(
				{
					domain: 'meta.com',
					subdomains: [],
					totalSubdomains: 0,
					sourceUnavailable: true,
					coverage: { ...coverage, notConsulted },
				} as never,
				'full',
			);
		}

		it('does NOT tell the caller to retry when the source timed out', async () => {
			const output = await renderUnavailable([{ source: 'certspotter', outcome: 'timeout' }]);
			expect(output).not.toMatch(/retry shortly/i);
			// A timeout alone does not establish its cause or repeatability.
			expect(output).toMatch(/certspotter/);
			expect(output).toMatch(/not established|not measured/i);
		});

		it('still offers a retry when the failure was an upstream error', async () => {
			const output = await renderUnavailable([{ source: 'crtsh', outcome: 'http_error' }]);
			expect(output).toMatch(/retry/i);
		});

		it('tells a rate-limited caller to BACK OFF, never that a retry is worthwhile', async () => {
			const output = await renderUnavailable([{ source: 'certspotter', outcome: 'rate_limited' }]);
			expect(output).toMatch(/certspotter/);
			expect(output).toMatch(/back off|backoff|quota/i);
			// The dangerous wording: retrying is what EXTENDS a 429 lockout.
			expect(output).not.toMatch(/retry is worthwhile|retry shortly/i);
		});

		it('says the deployment has no configured fallback when the last source was never consulted', async () => {
			const output = await renderUnavailable(
				[
					{ source: 'crtsh', outcome: 'http_error' },
					{ source: 'certspotter', outcome: 'timeout' },
				],
				['certstream'],
			);
			expect(output).toMatch(/certstream/);
			expect(output).toMatch(/not configured|no configured fallback|never consulted/i);
			// The mixed case must retain uncertainty about the timeout cause.
			expect(output).toMatch(/not established|not measured/i);
		});
	});
});

// SQ-2 — an explicitly DECLARED provider restriction is not a transient error.
//
// Measured 2026-09-14 (diagnosis SQ-1, raw capture in that ticket's verification
// evidence): CertSpotter answered
// `…/v1/issuances?domain=<public-suffix apex>&include_subdomains=true…` with
// HTTP 403 in 0.65s carrying a machine-readable `code` of `not_allowed_by_plan`
// — a categorical refusal of that query, identical on every retry, forever.
// `httpFailureOutcome` mapped every non-429 status to `http_error`, so the
// total-failure banner told the caller "certspotter returned an upstream error,
// which may be transient — a retry is worthwhile" about a permanent refusal.
// Same defect class as #735 (429) and #738 (never-consulted): the outcome union
// could not carry the truth, so the prose stated a falsehood.
//
// Only the provider's machine-readable `code` is read, under a byte cap, and
// NOTHING from the upstream body reaches the output — so the fixtures below
// carry a placeholder `message`, never the upstream prose or its contact route.
describe('discover_subdomains — a declared provider restriction is not a retryable error (SQ-2)', () => {
	beforeEach(() => {
		vi.spyOn(console, 'log').mockImplementation(() => {});
	});
	afterEach(() => vi.restoreAllMocks());

	/** The observed refusal body, with the upstream prose replaced. */
	const declaredRestriction = { code: 'not_allowed_by_plan', message: '<upstream prose not reproduced>' };

	interface CtResponders {
		crtsh: () => Response;
		certspotter: () => Response;
	}

	async function run(responders: CtResponders) {
		const { discoverSubdomains, formatSubdomainDiscovery } = await import('../src/tools/discover-subdomains');
		globalThis.fetch = vi.fn(async (url: string | URL | Request) => {
			const s = typeof url === 'string' ? url : url instanceof URL ? url.toString() : (url as Request).url;
			if (s.includes('crt.sh')) return responders.crtsh();
			if (s.includes('certspotter.com')) return responders.certspotter();
			return Response.json({ Status: 0, Answer: [] }, { status: 200 });
		});
		const result = await discoverSubdomains('example.com');
		return { result, output: formatSubdomainDiscovery(result, 'full') };
	}

	function outcomeOf(result: { coverage?: { perSource: Array<{ source: string; outcome: string }> } }, source: string): string | undefined {
		return result.coverage?.perSource.find((s) => s.source === source)?.outcome;
	}

	it('records the declared refusal as provider_restricted, not as a generic http_error', async () => {
		const { result } = await run({
			crtsh: () => Response.json({}, { status: 503 }),
			certspotter: () => Response.json(declaredRestriction, { status: 403 }),
		});

		// The defect: a permanent refusal wore the label of a transient outage…
		expect(outcomeOf(result, 'certspotter')).toBe('provider_restricted');
		// …while a real 5xx in the SAME run must keep that label.
		expect(outcomeOf(result, 'crtsh')).toBe('http_error');
	});

	it('never turns a refusal into a successful zero', async () => {
		const { result } = await run({
			crtsh: () => Response.json(declaredRestriction, { status: 403 }),
			certspotter: () => Response.json(declaredRestriction, { status: 403 }),
		});

		expect(result.sourceUnavailable).toBe(true);
		expect(result.totalSubdomains).toBe(0);
		expect(result.issues.some((i) => i.type === 'unconfirmed_zero')).toBe(true);
		expect(result.countBasis).toBe('floor');
	});

	it('does not invite a retry when every source declared a restriction', async () => {
		const { output } = await run({
			crtsh: () => Response.json(declaredRestriction, { status: 403 }),
			certspotter: () => Response.json(declaredRestriction, { status: 403 }),
		});

		expect(output).toMatch(/REFUSED this query \(HTTP 403\)/);
		expect(output).toMatch(/not a transient error/i);
		expect(output).not.toMatch(/retry is worthwhile|retry shortly/i);
	});

	it('keeps the 5xx retry advice for the source that merely errored, alongside the refusal', async () => {
		const { output } = await run({
			crtsh: () => Response.json({}, { status: 503 }),
			certspotter: () => Response.json(declaredRestriction, { status: 403 }),
		});

		// Two failures, two different remediations — each attached to the source it
		// was measured on, never one verdict smeared over both.
		expect(output).toMatch(/crtsh returned an upstream error[^.]*retry is worthwhile/i);
		expect(output).toMatch(/certspotter REFUSED this query/);
	});

	it('states no claim the provider did not make about other access levels or children', async () => {
		const { output } = await run({
			crtsh: () => Response.json({}, { status: 503 }),
			certspotter: () => Response.json(declaredRestriction, { status: 403 }),
		});

		// A paid token / another source MIGHT cover this domain — nothing here
		// measured that, so the guidance must not rule it in or out.
		expect(output).toMatch(/not measured/i);
		expect(output).not.toMatch(/token cannot|will not help either|no source can/i);
	});

	it('never renders the upstream refusal body, its wording, or its contact route', async () => {
		const { result, output } = await run({
			crtsh: () => Response.json({}, { status: 503 }),
			certspotter: () =>
				Response.json({ code: 'not_allowed_by_plan', message: 'please contact refusals@example.invalid for options' }, { status: 403 }),
		});

		expect(output).not.toContain('refusals@example.invalid');
		expect(output).not.toMatch(/contact/i);
		// Raw upstream prose stays private; the recognized machine code is safe diagnostic evidence.
		expect(JSON.stringify(result)).not.toContain('refusals@example.invalid');
		expect(result.coverage?.perSource.find((s) => s.source === 'certspotter')?.apiErrorCode).toBe('not_allowed_by_plan');
	});

	// A 403 that does not DECLARE a restriction proves only that the request was
	// refused. Reading a plan/eligibility restriction into it would manufacture a
	// provider claim nobody made — the mirror image of the defect above.
	const unprovenRefusals: Array<{ label: string; respond: () => Response }> = [
		{ label: 'no body at all', respond: () => new Response(null, { status: 403 }) },
		{ label: 'a non-JSON body', respond: () => new Response('Forbidden', { status: 403, headers: { 'content-type': 'text/plain' } }) },
		{ label: 'an unrecognized code', respond: () => Response.json({ code: 'forbidden' }, { status: 403 }) },
		{ label: 'a non-string code', respond: () => Response.json({ code: { plan: false } }, { status: 403 }) },
		{
			label: 'a declared code buried in an over-cap body',
			respond: () => Response.json({ code: 'not_allowed_by_plan', pad: 'x'.repeat(8 * 1024) }, { status: 403 }),
		},
	];

	for (const mode of unprovenRefusals) {
		it(`records a 403 with ${mode.label} as access_denied, never as a proven restriction`, async () => {
			const { result, output } = await run({ crtsh: () => Response.json({}, { status: 503 }), certspotter: mode.respond });

			expect(outcomeOf(result, 'certspotter')).toBe('access_denied');
			expect(output).toMatch(/certspotter refused this request \(HTTP 403\) without declaring a reason/);
			// No invented reason, and no promise that retrying the same request helps.
			expect(output).not.toMatch(/access plan/);
			expect(output).not.toMatch(/certspotter[^.]*retry is worthwhile/i);
		});
	}

	it('still offers a retry when every source returned a 5xx', async () => {
		const { result, output } = await run({
			crtsh: () => Response.json({}, { status: 503 }),
			certspotter: () => Response.json({}, { status: 502 }),
		});

		expect(outcomeOf(result, 'crtsh')).toBe('http_error');
		expect(outcomeOf(result, 'certspotter')).toBe('http_error');
		expect(output).toMatch(/retry is worthwhile/i);
	});

	it('still records a 429 as rate_limited and tells the caller to back off', async () => {
		const { result, output } = await run({
			crtsh: () => Response.json({ code: 'rate_limited' }, { status: 429 }),
			certspotter: () => Response.json({ code: 'rate_limited' }, { status: 429 }),
		});

		expect(outcomeOf(result, 'certspotter')).toBe('rate_limited');
		expect(output).toMatch(/back off/i);
		expect(output).not.toMatch(/provider_restricted|access_denied/);
	});

	it('leaves a genuine empty 200 an empty answer, not a refusal', async () => {
		const { result } = await run({
			crtsh: () => Response.json([], { status: 200 }),
			certspotter: () => Response.json([], { status: 200 }),
		});

		expect(outcomeOf(result, 'crtsh')).toBe('empty');
		expect(outcomeOf(result, 'certspotter')).toBe('empty');
		expect(result.sourceUnavailable).toBeFalsy();
		// Still never a verified absence (#575).
		expect(result.issues.some((i) => i.type === 'unconfirmed_zero')).toBe(true);
	});
});

// US-12 / SQ-345 — the owned CT index (`bv-ct-index`) is repointed behind the `certstream`
// binding. It only holds names it OBSERVED since `indexStartedAt`, so until it is ~200 days
// old it is a contributing but NOT exhaustive source: it must be labelled `forward-from`,
// and a young (or truncated) answer must never suppress the crt.sh / CertSpotter fallbacks.
describe('discover_subdomains — owned CT index (bv-ct-index) honest coverage (SQ-345)', () => {
	const DAY_MS = 86_400_000;
	const daysAgo = (days: number): string => new Date(Date.now() - days * DAY_MS).toISOString();

	function ownedCoverage(indexAgeDays: number, extra: Record<string, unknown> = {}) {
		return {
			source: 'bv-ct-index',
			indexStartedAt: daysAgo(indexAgeDays),
			freshThrough: daysAgo(0),
			historyWindow: 'forward-from',
			truncated: false,
			...extra,
		};
	}

	/** A certstream binding whose `/enumerate` answers with `body` (owned index or legacy). */
	function enumerateBinding(subdomains: string[], coverage?: Record<string, unknown>, extra: Record<string, unknown> = {}) {
		return vi.fn(async () =>
			Response.json({
				domain: 'example.com',
				subdomains,
				certificateCount: subdomains.length,
				timedOut: false,
				cached: false,
				...(coverage ? { coverage, truncated: coverage.truncated === true } : {}),
				...extra,
			}),
		);
	}

	/** Minimal in-memory KV (get/put/delete) — all the subdomain cache touches. */
	function makeKv() {
		const store = new Map<string, string>();
		const kv = {
			store,
			get: async (key: string, type?: string) => {
				const raw = store.get(key);
				return raw === undefined ? null : type === 'json' ? JSON.parse(raw) : raw;
			},
			put: async (key: string, value: string) => {
				store.set(key, value);
			},
			delete: async (key: string) => {
				store.delete(key);
			},
		};
		return { kv: kv as unknown as KVNamespace, store };
	}

	/** Backdate entries past the fresh window but within the last-known-good lifetime. */
	function ageCache(store: Map<string, string>, ms: number) {
		for (const [key, raw] of store) {
			const entry = JSON.parse(raw) as { cachedAt?: number };
			if (typeof entry.cachedAt === 'number') store.set(key, JSON.stringify({ ...entry, cachedAt: entry.cachedAt - ms }));
		}
	}

	/** An `/enumerate` `entries[]` row, shaped per docs/design/bv-ct-index-query-api.md. */
	const indexEntry = (name: string, firstSeen: string, extra: Record<string, unknown> = {}) => ({
		name,
		firstSeen,
		notAfter: new Date(Date.now() + 60 * DAY_MS).toISOString(),
		issuer: 'R11',
		wildcard: false,
		...extra,
	});

	/** A global fetch serving crt.sh / Certspotter, recording which backends were asked. */
	function directBackends(handlers: { crtsh: () => Response; certspotter?: () => Response }) {
		const asked: string[] = [];
		globalThis.fetch = vi.fn(async (url: string | URL | Request) => {
			const s = typeof url === 'string' ? url : url instanceof URL ? url.toString() : (url as Request).url;
			if (s.includes('crt.sh')) {
				asked.push('crtsh');
				return handlers.crtsh();
			}
			if (s.includes('certspotter.com')) {
				asked.push('certspotter');
				if (s.includes('after=')) return Response.json([]);
				return handlers.certspotter ? handlers.certspotter() : Response.json([], { status: 200 });
			}
			return Response.json({ Status: 0, Answer: [] }, { status: 200 });
		});
		return asked;
	}

	const certstreamSource = (result: { coverage?: { perSource: Array<{ source: string }> } }) =>
		result.coverage?.perSource.find((s) => s.source === 'certstream');

	beforeEach(() => {
		vi.spyOn(console, 'log').mockImplementation(() => {});
	});
	afterEach(() => vi.restoreAllMocks());

	it('(a) maps a bv-ct-index answer to historyWindow forward-from with indexStartedAt and freshThrough in the caveat', async () => {
		const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
		const coverage = ownedCoverage(300);
		const binding = enumerateBinding(['api.example.com', 'vpn.example.com'], coverage);
		const asked = directBackends({ crtsh: () => Response.json([], { status: 200 }) });

		const result = await discoverSubdomains('example.com', { fetch: binding as unknown as typeof fetch });

		expect(certstreamSource(result)).toMatchObject({
			historyWindow: 'forward-from',
			indexStartedAt: coverage.indexStartedAt,
			freshThrough: coverage.freshThrough,
			indexExhausted: true,
		});
		expect(result.coverage?.caveat).toContain(`names observed since ${coverage.indexStartedAt}`);
		expect(result.coverage?.caveat).toContain(`fresh through ${coverage.freshThrough}`);
		// The label names the binding, not the vendor.
		expect(result.sources).toEqual(['certstream']);
		expect(asked).toEqual([]);
	});

	it('(b) a young index answer is contributing but not exhaustive and STILL consults crt.sh, merging both', async () => {
		const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
		const binding = enumerateBinding(['api.example.com'], ownedCoverage(30));
		const asked = directBackends({
			crtsh: () => Response.json([entry('old-host.example.com', 0), entry('api.example.com', 1)], { status: 200 }),
		});

		const result = await discoverSubdomains('example.com', { fetch: binding as unknown as typeof fetch });

		expect(asked).toEqual(['certspotter', 'crtsh']);
		// Union of the two: the index's name and crt.sh's historic one; shared names are deduped.
		expect(result.subdomains.map((s) => s.subdomain).sort()).toEqual(['api.example.com', 'old-host.example.com']);
		// crt.sh's richer record wins for a name both know.
		expect(result.subdomains.find((s) => s.subdomain === 'api.example.com')?.issuer).toBe('R3');
		expect(result.sources).toEqual(['certstream', 'crtsh']);
		expect(result.coverage?.perSource.map((s) => s.source)).toEqual(['certstream', 'certspotter', 'crtsh']);
		expect(certstreamSource(result)).toMatchObject({
			outcome: 'ok',
			contributed: true,
			indexExhausted: false,
			historyWindow: 'forward-from',
		});
		expect(result.coverage?.contributing).toEqual(['certstream', 'crtsh']);
		// crt.sh read its index to the end, so the merged answer is as exhaustive as crt.sh is.
		expect(result.sourceIndexExhausted).toBe(true);
	});

	it('(b) a young index answer with ZERO names is not a confident zero: crt.sh is consulted and its names are served', async () => {
		const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
		const binding = enumerateBinding([], ownedCoverage(30));
		const asked = directBackends({ crtsh: () => Response.json([entry('www.example.com', 0)], { status: 200 }) });

		const result = await discoverSubdomains('example.com', { fetch: binding as unknown as typeof fetch });

		expect(asked).toEqual(['certspotter', 'crtsh']);
		expect(result.totalSubdomains).toBe(1);
		expect(certstreamSource(result)).toMatchObject({ outcome: 'empty', contributed: false, indexExhausted: false });
		expect(result.coverage?.contributing).toEqual(['crtsh']);
		// An index that saw nothing is still bounded evidence.
		expect(result.coverage?.caveat).toMatch(/owned CT index, names observed since/);
	});

	it('(b) supplements the index with CertSpotter and avoids crt.sh on success', async () => {
		const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
		const binding = enumerateBinding(['api.example.com'], ownedCoverage(30));
		const asked = directBackends({
			crtsh: () => Response.json({}, { status: 502 }),
			certspotter: () => Response.json([issuance(1, ['vpn.example.com'])], { status: 200 }),
		});

		const result = await discoverSubdomains('example.com', { fetch: binding as unknown as typeof fetch });

		expect(asked).toEqual(['certspotter', 'certspotter']);
		expect(result.subdomains.map((s) => s.subdomain).sort()).toEqual(['api.example.com', 'vpn.example.com']);
		expect(result.coverage?.perSource.map((s) => `${s.source}=${s.outcome}`)).toEqual([
			'certstream=ok',
			'certspotter=ok',
		]);
		expect(result.coverage?.notConsulted).toContain('crtsh');
		expect(result.countBasis).toBe('sample');
	});

	it('(b) keeps the index names as a floor when every direct source fails', async () => {
		const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
		const binding = enumerateBinding(['api.example.com'], ownedCoverage(30));
		directBackends({ crtsh: () => Response.json({}, { status: 503 }), certspotter: () => Response.json({}, { status: 503 }) });

		const result = await discoverSubdomains('example.com', { fetch: binding as unknown as typeof fetch });

		expect(result.sourceUnavailable).toBeFalsy();
		expect(result.subdomains.map((s) => s.subdomain)).toEqual(['api.example.com']);
		expect(result.countBasis).toBe('floor');
		expect(result.sourceIndexExhausted).toBe(false);
		expect(result.coverage?.unavailable).toEqual(expect.arrayContaining(['crtsh', 'certspotter']));
	});

	it('a TRUNCATED page from a mature index is a floor and still consults crt.sh (contract v2 a)', async () => {
		const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
		const binding = enumerateBinding(['api.example.com'], ownedCoverage(400, { truncated: true }));
		const asked = directBackends({ crtsh: () => Response.json([entry('extra.example.com', 0)], { status: 200 }) });

		const result = await discoverSubdomains('example.com', { fetch: binding as unknown as typeof fetch });

		expect(asked).toEqual(['certspotter', 'crtsh']);
		expect(result.subdomains.map((s) => s.subdomain).sort()).toEqual(['api.example.com', 'extra.example.com']);
		expect(certstreamSource(result)).toMatchObject({ indexExhausted: false });
		expect(result.countBasis).toBe('floor');
		expect(result.sourceIndexExhausted).toBe(false);
		expect(result.minSubdomainsObserved).toBe(2);
	});

	it("(c) a mature index (>200 days) keeps today's short-circuit: crt.sh and Certspotter are never asked", async () => {
		const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
		const binding = enumerateBinding(['api.example.com'], ownedCoverage(250));
		const asked = directBackends({ crtsh: () => Response.json([entry('extra.example.com', 0)], { status: 200 }) });

		const result = await discoverSubdomains('example.com', { fetch: binding as unknown as typeof fetch });

		expect(asked).toEqual([]);
		expect(result.subdomains.map((s) => s.subdomain)).toEqual(['api.example.com']);
		expect(result.coverage?.notConsulted).toEqual(expect.arrayContaining(['crtsh', 'certspotter']));
		expect(certstreamSource(result)).toMatchObject({ historyWindow: 'forward-from', indexExhausted: true });
		expect(result.countBasis).toBe('sample');
	});

	it('(d) a legacy answer WITHOUT coverage is unchanged: short-circuit, historyWindow unknown', async () => {
		const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
		const binding = enumerateBinding(['api.example.com']);
		const asked = directBackends({ crtsh: () => Response.json([entry('extra.example.com', 0)], { status: 200 }) });

		const result = await discoverSubdomains('example.com', { fetch: binding as unknown as typeof fetch });

		expect(asked).toEqual([]);
		expect(result.subdomains.map((s) => s.subdomain)).toEqual(['api.example.com']);
		expect(certstreamSource(result)).toEqual({
			source: 'certstream',
			outcome: 'ok',
			contributed: true,
			indexExhausted: true,
			historyWindow: 'unknown',
		});
		expect(result.countBasis).toBe('sample');
	});

	it.each([
		['ct_index_timeout', 'timeout'],
		['ct_index_unavailable', 'http_error'],
		['index_not_ready', 'http_error'],
	])('records %s once and skips sibling-only /sans before the public fallback', async (error, outcome) => {
		const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
		const binding = vi.fn(async (_input: RequestInfo | URL) => Response.json({ error }, { status: 503 }));
		const asked = directBackends({ crtsh: () => Response.json([entry('www.example.com', 0)], { status: 200 }) });

		const result = await discoverSubdomains('example.com', { fetch: binding as unknown as typeof fetch });

		expect(binding).toHaveBeenCalledTimes(1);
		expect(String(binding.mock.calls[0]?.[0])).toContain('/enumerate?');
		expect(asked).toEqual(['certspotter', 'crtsh']);
		expect(result.totalSubdomains).toBe(1);
		const cs = certstreamSource(result);
		expect(cs).toMatchObject({ outcome, contributed: false });
		expect(result.coverage?.unavailable).toContain('certstream');
		expect(result.countBasis).toBe('floor');
	});

	it('a 503 with every direct source also down reports an outage, not an empty result', async () => {
		const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
		const binding = vi.fn(async () => Response.json({ error: 'index_not_ready' }, { status: 503 }));
		directBackends({ crtsh: () => Response.json({}, { status: 503 }), certspotter: () => Response.json({}, { status: 503 }) });

		const result = await discoverSubdomains('example.com', { fetch: binding as unknown as typeof fetch });

		expect(result.sourceUnavailable).toBe(true);
		expect(result.totalSubdomains).toBe(0);
	});

	describe('fresh cache eligibility with a bound index', () => {
		it('logs only live index reads and skips public queries on a complete owned result', async () => {
			const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
			const { kv } = makeKv();
			const binding = enumerateBinding(['owned.example.com'], ownedCoverage(400));
			const index = { fetch: binding as unknown as typeof fetch };
			const asked = directBackends({ crtsh: () => Response.json([]) });
			const trace = vi.spyOn(console, 'log').mockImplementation(() => {});
			try {
				const first = await discoverSubdomains('example.com', index, undefined, { cacheKv: kv });
				expect(first.subdomains.map((s) => s.subdomain)).toEqual(['owned.example.com']);
				expect((await discoverSubdomains('example.com', index, undefined, { cacheKv: kv })).cached).toBe(true);
				const expired = await discoverSubdomains('example.com', index, undefined, {
					cacheKv: kv,
					forceRefresh: true,
					deadlineMs: Date.now() - 1,
				});
				expect(expired).toMatchObject({ stale: true, partial: true });
				expect(binding).toHaveBeenCalledTimes(1);
				expect(asked).toEqual([]);
				const events = trace.mock.calls.map(([line]) => String(line)).filter((line) => line.includes('"category":"ct_source"'));
				expect(events).toHaveLength(1);
				expect(JSON.parse(events[0]!)).toMatchObject({ result: 'ok', details: { source: 'certstream', attempted: true } });
			} finally {
				trace.mockRestore();
			}
		});

		it.each(['unbound', 'legacy', 'failed'] as const)('rechecks results from a previously %s index', async (previous) => {
			const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
			const { kv } = makeKv();
			const old = previous === 'legacy' ? enumerateBinding(['old.example.com']) : vi.fn(async () => new Response(null, { status: 503 }));
			const previousIndex = previous === 'unbound' ? undefined : { fetch: old as unknown as typeof fetch };
			directBackends({ crtsh: () => Response.json([entry('old.example.com', 1)]) });
			const first = await discoverSubdomains('example.com', previousIndex, undefined, { cacheKv: kv });
			expect(first.totalSubdomains).toBe(1);

			const binding = enumerateBinding(['owned.example.com'], ownedCoverage(30));
			const index = { fetch: binding as unknown as typeof fetch };
			const asked = directBackends({ crtsh: () => Response.json([entry('other.example.com', 2)]) });
			const refreshed = await discoverSubdomains('example.com', index, undefined, { cacheKv: kv });
			expect(refreshed.cached).toBeFalsy();
			expect(refreshed.subdomains.map((s) => s.subdomain).sort()).toEqual(['other.example.com', 'owned.example.com']);
			expect(certstreamSource(refreshed)).toMatchObject({ historyWindow: 'forward-from', outcome: 'ok' });

			const hit = await discoverSubdomains('example.com', index, undefined, { cacheKv: kv });
			expect(hit.cached).toBe(true);
			expect(hit.subdomains).toEqual(refreshed.subdomains);
			expect(binding).toHaveBeenCalledTimes(1);
			expect(asked).toEqual(['certspotter', 'crtsh']);
		});

		it('accepts an empty owned read corroborated by a public source and still honors force refresh', async () => {
			const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
			const { kv } = makeKv();
			const binding = enumerateBinding([], ownedCoverage(30));
			const index = { fetch: binding as unknown as typeof fetch };
			const asked = directBackends({ crtsh: () => Response.json([entry('other.example.com', 1)]) });
			const first = await discoverSubdomains('example.com', index, undefined, { cacheKv: kv });
			expect(certstreamSource(first)).toMatchObject({ historyWindow: 'forward-from', outcome: 'empty', contributed: false });
			expect(first.sources).toEqual(['crtsh']);
			expect((await discoverSubdomains('example.com', index, undefined, { cacheKv: kv })).cached).toBe(true);
			const forced = await discoverSubdomains('example.com', index, undefined, { cacheKv: kv, forceRefresh: true });
			expect(forced.cached).toBeFalsy();
			expect(binding).toHaveBeenCalledTimes(2);
			expect(asked).toEqual(['certspotter', 'crtsh', 'certspotter', 'crtsh']);
		});

		it('preserves a direct-only entry for last-known-good rescue on a total outage', async () => {
			const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
			const { kv, store } = makeKv();
			directBackends({ crtsh: () => Response.json([entry('known.example.com', 1)]) });
			await discoverSubdomains('example.com', undefined, undefined, { cacheKv: kv });
			const saved = [...store.entries()];
			const down = vi.fn(async () => new Response(null, { status: 503 }));
			directBackends({ crtsh: () => new Response(null, { status: 503 }), certspotter: () => new Response(null, { status: 503 }) });
			const fallback = await discoverSubdomains('example.com', { fetch: down as unknown as typeof fetch }, undefined, { cacheKv: kv });
			expect(down).toHaveBeenCalled();
			expect(fallback.stale).toBe(true);
			expect(fallback.cached).toBeFalsy();
			expect(fallback.subdomains.map((s) => s.subdomain)).toEqual(['known.example.com']);
			expect([...store.entries()]).toEqual(saved);
		});
	});

	// ---- SQ-357: repairs from review SQ-356 --------------------------------------------------

	describe('a partial owned index never suppresses the fallbacks through the cache (M1/M2)', () => {
		const CACHE_KEY = 'cache:subdomains-lkg:example.com';

		it.each([
			{ label: 'young', ageDays: 30, stale: false },
			{ label: 'stale', ageDays: 400, stale: true },
		])('retains a $label owned floor when crt.sh times out and CertSpotter refuses the query (#1147)', async ({ ageDays, stale }) => {
			const { DISCOVER_SUBDOMAINS_SYNC_BUDGET_MS, discoverSubdomains, formatSubdomainDiscovery } =
				await import('../src/tools/discover-subdomains');
			const { kv, store } = makeKv();
			const consulted: string[] = [];
			const aborted: boolean[] = [];
			vi.useFakeTimers();
			try {
				const coverage = ownedCoverage(ageDays, stale ? { freshThrough: daysAgo(1) } : {});
				const binding = enumerateBinding(['api.example.com'], coverage);
				globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
					const url = String(input instanceof Request ? input.url : input);
					if (url.includes('crt.sh')) {
						consulted.push('crtsh');
						const signal = init?.signal;
						if (!signal) throw new Error('crt.sh request is missing its abort signal');
						// Exercise the real per-source timer and abort signal, rather than returning an HTTP error.
						return new Promise<Response>((_resolve, reject) => {
							signal.addEventListener(
								'abort',
								() => {
									aborted.push(signal.aborted);
									reject(new DOMException('Aborted', 'AbortError'));
								},
								{ once: true },
							);
						});
					}
					if (url.includes('certspotter.com')) {
						consulted.push('certspotter');
						return Response.json({ code: 'not_allowed_by_plan' }, { status: 403 });
					}
					return Response.json({ Status: 0, Answer: [] });
				});

				const pending = discoverSubdomains('example.com', { fetch: binding as unknown as typeof fetch }, undefined, {
					cacheKv: kv,
					deadlineMs: Date.now() + DISCOVER_SUBDOMAINS_SYNC_BUDGET_MS,
				});
				await vi.advanceTimersByTimeAsync(DISCOVER_SUBDOMAINS_SYNC_BUDGET_MS);
				const result = await pending;

				expect(consulted.slice(0, 2)).toEqual(['certspotter', 'crtsh']);
				expect(aborted.length).toBeGreaterThan(0);
				expect(aborted.every(Boolean)).toBe(true);
				expect(result.subdomains.map((s) => s.subdomain)).toEqual(['api.example.com']);
				expect(result.totalSubdomains).toBe(1);
				expect(result.countBasis).toBe('floor');
				expect(result.partial).toBe(true);
				expect(result.sourceUnavailable).toBeFalsy();
				expect(result.cached).toBeFalsy();
				expect(store.has(CACHE_KEY)).toBe(false);
				expect(result).not.toHaveProperty('enumerationComplete');
				expect(certstreamSource(result)).toMatchObject({
					outcome: 'ok',
					contributed: true,
					indexExhausted: false,
					historyWindow: 'forward-from',
					freshThrough: coverage.freshThrough,
				});
				expect(result.coverage?.perSource.find((attempt) => attempt.source === 'crtsh')).toMatchObject({
					outcome: 'timeout',
					contributed: false,
				});
				expect(result.coverage?.perSource.find((attempt) => attempt.source === 'certspotter')).toMatchObject({
					outcome: 'provider_restricted',
					httpStatus: 403,
					apiErrorCode: 'not_allowed_by_plan',
					contributed: false,
				});
				const output = formatSubdomainDiscovery(result, 'full');
				expect(output).toContain('crtsh=timeout');
				expect(output).toContain('HTTP 403');
				expect(output).toContain('LOWER BOUND');
			} finally {
				vi.useRealTimers();
			}
		});

		it('retains a stale owned index sample when both direct providers fail, with partial coverage and no fresh cache', async () => {
			const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
			const { kv, store } = makeKv();
			const coverage = ownedCoverage(400, { freshThrough: daysAgo(1) });
			const binding = enumerateBinding(['api.example.com'], coverage);
			const asked = directBackends({
				crtsh: () => Response.json({}, { status: 503 }),
				certspotter: () => Response.json({}, { status: 503 }),
			});

			const result = await discoverSubdomains('example.com', { fetch: binding as unknown as typeof fetch }, undefined, {
				cacheKv: kv,
				deadlineMs: Date.now() + 24_000,
			});

			expect([...new Set(asked)]).toEqual(['certspotter', 'crtsh']);
			expect(result.subdomains.map((s) => s.subdomain)).toEqual(['api.example.com']);
			expect(result.totalSubdomains).toBe(1);
			expect(result.countBasis).toBe('floor');
			expect(result.partial).toBe(true);
			expect(result.sourceUnavailable).toBeFalsy();
			expect(result.cached).toBeFalsy();
			expect(store.has(CACHE_KEY)).toBe(false);
			expect(result).not.toHaveProperty('enumerationComplete');
			expect(certstreamSource(result)).toMatchObject({
				outcome: 'ok',
				contributed: true,
				indexExhausted: false,
				historyWindow: 'forward-from',
				freshThrough: coverage.freshThrough,
			});
			expect(result.coverage?.degraded).toBe(true);
			expect(result.coverage?.caveat).toContain(`fresh through ${coverage.freshThrough}`);
			expect(result.coverage?.caveat).toContain('its answer is partial');
			for (const source of ['crtsh', 'certspotter']) {
				expect(result.coverage?.perSource.find((attempt) => attempt.source === source)).toMatchObject({
					outcome: 'http_error',
					httpStatus: 503,
					contributed: false,
				});
			}
		});

		it('M1: a young index with BOTH direct sources down leaves NO fresh cache entry, and the next call asks crt.sh again', async () => {
			const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
			const { kv, store } = makeKv();
			const binding = enumerateBinding(['api.example.com'], ownedCoverage(30));
			directBackends({ crtsh: () => Response.json({}, { status: 503 }), certspotter: () => Response.json({}, { status: 503 }) });

			const first = await discoverSubdomains('example.com', { fetch: binding as unknown as typeof fetch }, undefined, { cacheKv: kv });

			expect(first.subdomains.map((s) => s.subdomain)).toEqual(['api.example.com']);
			expect(first.countBasis).toBe('floor');
			expect(store.has(CACHE_KEY)).toBe(false);

			// crt.sh recovers a minute later: the repeat caller must reach it, not be handed the floor for an hour.
			const asked = directBackends({ crtsh: () => Response.json([entry('old-host.example.com', 0)], { status: 200 }) });
			const second = await discoverSubdomains('example.com', { fetch: binding as unknown as typeof fetch }, undefined, { cacheKv: kv });

			expect(asked).toEqual(['certspotter', 'crtsh']);
			expect(second.cached).toBeFalsy();
			expect(second.subdomains.map((s) => s.subdomain).sort()).toEqual(['api.example.com', 'old-host.example.com']);
		});

		it('M1 control: when a direct source DID answer, the merge is cached as before (the KV mock works)', async () => {
			const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
			const { kv, store } = makeKv();
			const binding = enumerateBinding(['api.example.com'], ownedCoverage(30));
			directBackends({ crtsh: () => Response.json([entry('old-host.example.com', 0)], { status: 200 }) });

			await discoverSubdomains('example.com', { fetch: binding as unknown as typeof fetch }, undefined, { cacheKv: kv });

			expect(store.has(CACHE_KEY)).toBe(true);
		});

		it('M2: a spent budget unions the index names with the last-known-good cache and flags the result partial', async () => {
			const { discoverSubdomains, formatSubdomainDiscovery } = await import('../src/tools/discover-subdomains');
			const { kv, store } = makeKv();
			// Seed a 7-day last-known-good the way production does: a clean crt.sh enumeration.
			directBackends({ crtsh: () => Response.json([entry('old-host.example.com', 0), entry('legacy.example.com', 1)], { status: 200 }) });
			await discoverSubdomains('example.com', undefined, undefined, { cacheKv: kv });
			expect(store.has(CACHE_KEY)).toBe(true);
			ageCache(store, 7 * 60 * 60 * 1000); // out of the 6 h fresh window, well inside the 7-day net

			const fetchSpy = vi.fn(async () => Response.json({}, { status: 404 }));
			globalThis.fetch = fetchSpy as unknown as typeof fetch;
			const slow = enumerateBinding(['api.example.com'], ownedCoverage(30));
			const binding = vi.fn(async (...args: Parameters<typeof fetch>) => {
				await new Promise((r) => setTimeout(r, 120));
				return (slow as unknown as (...a: Parameters<typeof fetch>) => Promise<Response>)(...args);
			}) as unknown as typeof fetch;

			const result = await discoverSubdomains('example.com', { fetch: binding }, undefined, { cacheKv: kv, deadlineMs: Date.now() + 60 });

			expect(fetchSpy).not.toHaveBeenCalled();
			expect(result.subdomains.map((s) => s.subdomain).sort()).toEqual(['api.example.com', 'legacy.example.com', 'old-host.example.com']);
			expect(result.partial).toBe(true);
			expect(result.stale).toBeFalsy();
			expect(result.countBasis).toBe('floor');
			expect(result.coverage?.notConsulted).toEqual(expect.arrayContaining(['crtsh', 'certspotter']));
			expect(formatSubdomainDiscovery(result, 'full')).toContain('PARTIAL RESULT');
			// A floor is not a cacheable answer: the 7-day net still holds the original enumeration, not this merge.
			expect(JSON.parse(store.get(CACHE_KEY) as string).result.subdomains.map((s: { subdomain: string }) => s.subdomain)).not.toContain(
				'api.example.com',
			);
		});

		it('M2: with no last-known-good the spent-budget path still serves the index names, partial', async () => {
			const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
			const { kv } = makeKv();
			const fetchSpy = vi.fn(async () => Response.json({}, { status: 404 }));
			globalThis.fetch = fetchSpy as unknown as typeof fetch;
			const slow = enumerateBinding(['api.example.com'], ownedCoverage(30));
			const binding = vi.fn(async (...args: Parameters<typeof fetch>) => {
				await new Promise((r) => setTimeout(r, 120));
				return (slow as unknown as (...a: Parameters<typeof fetch>) => Promise<Response>)(...args);
			}) as unknown as typeof fetch;

			const result = await discoverSubdomains('example.com', { fetch: binding }, undefined, { cacheKv: kv, deadlineMs: Date.now() + 60 });

			expect(result.subdomains.map((s) => s.subdomain)).toEqual(['api.example.com']);
			expect(result.partial).toBe(true);
			expect(result.sourceUnavailable).toBeFalsy();
		});

		// ---- SQ-359: repairs from review SQ-358 --------------------------------------------------

		/** Seed the seven-day last-known-good cache and age it out of the fresh window. */
		async function seedAgedLkg(kv: KVNamespace, store: Map<string, string>, names: string[]) {
			const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
			directBackends({
				crtsh: () =>
					Response.json(
						names.map((n, i) => entry(n, i)),
						{ status: 200 },
					),
			});
			await discoverSubdomains('example.com', undefined, undefined, { cacheKv: kv });
			expect(store.has(CACHE_KEY)).toBe(true);
			ageCache(store, 7 * 60 * 60 * 1000);
		}

		const cachedNames = (store: Map<string, string>) =>
			(JSON.parse(store.get(CACHE_KEY) as string).result.subdomains as Array<{ subdomain: string }>).map((s) => s.subdomain);

		it('L1: with a LIVE budget and both direct sources down, a young index is unioned with the last-known-good, partial and uncached', async () => {
			const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
			const { kv, store } = makeKv();
			await seedAgedLkg(kv, store, ['old-host.example.com', 'legacy.example.com']);
			const binding = enumerateBinding(['api.example.com'], ownedCoverage(30));
			directBackends({ crtsh: () => Response.json({}, { status: 503 }), certspotter: () => Response.json({}, { status: 503 }) });

			// The production caller's budget (24 s) is never spent here: this is not the deadline branch.
			const result = await discoverSubdomains('example.com', { fetch: binding as unknown as typeof fetch }, undefined, {
				cacheKv: kv,
				deadlineMs: Date.now() + 24_000,
			});

			expect(result.subdomains.map((s) => s.subdomain).sort()).toEqual(['api.example.com', 'legacy.example.com', 'old-host.example.com']);
			expect(result.partial).toBe(true);
			expect(result.stale).toBeFalsy();
			expect(result.sourceUnavailable).toBeFalsy();
			expect(result.countBasis).toBe('floor');
			expect(result.coverage?.unavailable).toEqual(expect.arrayContaining(['crtsh', 'certspotter']));
			// Not cached: the 7-day net still holds the original enumeration, not this union.
			expect(cachedNames(store)).not.toContain('api.example.com');
		});

		it('L1: the same union applies when no deadline is supplied at all', async () => {
			const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
			const { kv, store } = makeKv();
			await seedAgedLkg(kv, store, ['legacy.example.com']);
			const binding = enumerateBinding(['api.example.com'], ownedCoverage(30));
			directBackends({ crtsh: () => Response.json({}, { status: 503 }), certspotter: () => Response.json({}, { status: 503 }) });

			const result = await discoverSubdomains('example.com', { fetch: binding as unknown as typeof fetch }, undefined, { cacheKv: kv });

			expect(result.subdomains.map((s) => s.subdomain).sort()).toEqual(['api.example.com', 'legacy.example.com']);
			expect(result.partial).toBe(true);
			expect(cachedNames(store)).not.toContain('api.example.com');
		});

		it('L4: crt.sh answering [] while Certspotter fails does NOT cache the index-only floor as fresh', async () => {
			const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
			const { kv, store } = makeKv();
			const binding = enumerateBinding(['api.example.com'], ownedCoverage(30));
			directBackends({ crtsh: () => Response.json([], { status: 200 }), certspotter: () => Response.json({}, { status: 503 }) });

			const first = await discoverSubdomains('example.com', { fetch: binding as unknown as typeof fetch }, undefined, { cacheKv: kv });

			expect(first.subdomains.map((s) => s.subdomain)).toEqual(['api.example.com']);
			expect(first.countBasis).toBe('floor');
			expect(first.sourceIndexExhausted).toBe(false);
			expect(store.has(CACHE_KEY)).toBe(false);
			// Also bypass incomplete entries persisted before this guard was introduced.
			store.set(CACHE_KEY, JSON.stringify({ cachedAt: Date.now(), result: first }));

			// Both recover: the repeat caller must reach them rather than be handed the floor for an hour.
			const asked = directBackends({ crtsh: () => Response.json([entry('old-host.example.com', 0)], { status: 200 }) });
			const second = await discoverSubdomains('example.com', { fetch: binding as unknown as typeof fetch }, undefined, { cacheKv: kv });

			expect(asked).toEqual(['certspotter', 'crtsh']);
			expect(second.cached).toBeFalsy();
			expect(second.subdomains.map((s) => s.subdomain).sort()).toEqual(['api.example.com', 'old-host.example.com']);
		});
	});

	describe('ownedIndexIsPartial / isoOrUndefined (unit, SQ-359)', () => {
		const NOW = Date.parse('2026-10-17T12:00:00.000Z');
		const mature = '2025-01-01T00:00:00.000Z';
		it('uses the active maximum ahead of retired cursors and rejects stale or malformed snapshots', async () => {
			const { parseOwnedIndexCoverage, ownedIndexIsPartial } = await import('../src/lib/ct-coverage');
			const asOf = new Date(NOW).toISOString();
			const base = { source: 'bv-ct-index', indexStartedAt: mature, freshThrough: asOf, entriesBehind: 900000 };
			const check = (fields: object) => ownedIndexIsPartial(parseOwnedIndexCoverage({ ...base, ...fields })!, NOW);
			const lag = { asOf, maxEntriesBehind: 80_000, entriesBehind: 160_000 };
			expect(check({})).toBe(true);
			expect(check({ activeLag: lag })).toBe(false);
			expect(check({ activeLag: { ...lag, maxEntriesBehind: 100_000 } })).toBe(true);
			expect(check({ activeLag: { ...lag, asOf: mature } })).toBe(true);
			expect(check({ activeLag: { ...lag, maxEntriesBehind: -1 } })).toBe(true);
		});

		it('rejects every non-instant spelling that Date.parse would accept', async () => {
			const { isoOrUndefined } = await import('../src/lib/ct-coverage');

			for (const bad of ['1', '2026', '2026-01-01', '2026-01-01T00:00:00', 'Jan 1 2026', '2026-13-45T00:00:00Z', 7, null, undefined]) {
				expect(isoOrUndefined(bad), String(bad)).toBeUndefined();
			}
			expect(isoOrUndefined('2026-01-01T00:00:00Z')).toBe('2026-01-01T00:00:00.000Z');
			expect(isoOrUndefined('2026-01-01T01:00:00.5+01:00')).toBe('2026-01-01T00:00:00.500Z');
		});

		it('treats freshThrough as stale beyond 6 hours, missing, or invalid, and fresh at exactly 6 hours', async () => {
			const { ownedIndexIsPartial, OWNED_INDEX_MAX_STALENESS_MS } = await import('../src/lib/ct-coverage');
			const at = (msAgo: number) => new Date(NOW - msAgo).toISOString();

			expect(OWNED_INDEX_MAX_STALENESS_MS).toBe(6 * 3_600_000);
			expect(ownedIndexIsPartial({ indexStartedAt: mature, freshThrough: at(0), truncated: false }, NOW)).toBe(false);
			expect(ownedIndexIsPartial({ indexStartedAt: mature, freshThrough: at(OWNED_INDEX_MAX_STALENESS_MS), truncated: false }, NOW)).toBe(
				false,
			);
			expect(
				ownedIndexIsPartial({ indexStartedAt: mature, freshThrough: at(OWNED_INDEX_MAX_STALENESS_MS + 1), truncated: false }, NOW),
			).toBe(true);
			expect(ownedIndexIsPartial({ indexStartedAt: mature, truncated: false }, NOW)).toBe(true);
		});
	});

	it('M3: a MATURE index whose /enumerate faults but whose /sans answers is a source failure, never a confident zero', async () => {
		const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
		const asked: string[] = [];
		const binding = vi.fn(async (input: string | URL | Request) => {
			const url = String(input instanceof Request ? input.url : input);
			if (url.includes('/enumerate')) {
				asked.push('enumerate');
				return Response.json({ error: 'unknown_upstream_error' }, { status: 503 });
			}
			asked.push('sans');
			// The owned index's /sans lists OTHER-apex co-listed names, none under the domain asked about.
			return Response.json({
				domain: 'example.com',
				apex: 'example.com',
				names: ['sibling-brand.org'],
				certificateCount: 1,
				timedOut: false,
				cached: false,
				truncated: false,
				coverage: ownedCoverage(400),
			});
		});
		const backends = directBackends({ crtsh: () => Response.json([entry('www.example.com', 0)], { status: 200 }) });

		const result = await discoverSubdomains('example.com', { fetch: binding as unknown as typeof fetch });

		expect(asked).toEqual(['enumerate', 'sans']);
		expect(backends).toEqual(['certspotter', 'crtsh']);
		expect(result.subdomains.map((s) => s.subdomain)).toEqual(['www.example.com']);
		expect(certstreamSource(result)).toMatchObject({ outcome: 'http_error', contributed: false });
		expect(result.coverage?.unavailable).toContain('certstream');
		expect(result.sources).toEqual(['crtsh']);
	});

	it('M3 control: a LEGACY certstream (no coverage) still serves /sans as the enumeration when /enumerate faults', async () => {
		const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
		const binding = vi.fn(async (input: string | URL | Request) => {
			const url = String(input instanceof Request ? input.url : input);
			if (url.includes('/enumerate')) return Response.json({ error: 'boom' }, { status: 500 });
			return Response.json({
				domain: 'example.com',
				names: ['legacy.example.com'],
				certificateCount: 1,
				timedOut: false,
				truncated: false,
				cached: false,
			});
		});
		const backends = directBackends({ crtsh: () => Response.json([], { status: 200 }) });

		const result = await discoverSubdomains('example.com', { fetch: binding as unknown as typeof fetch });

		expect(result.subdomains.map((s) => s.subdomain)).toEqual(['legacy.example.com']);
		expect(backends).toEqual([]);
	});

	describe('what counts as a partial owned index on /enumerate (never a short-circuit)', () => {
		const cases: Array<{ label: string; binding: () => ReturnType<typeof enumerateBinding> }> = [
			{
				label: 'a MISSING indexStartedAt',
				binding: () => enumerateBinding(['api.example.com'], { ...ownedCoverage(400), indexStartedAt: undefined }),
			},
			{
				label: 'an INVALID indexStartedAt',
				binding: () => enumerateBinding(['api.example.com'], { ...ownedCoverage(400), indexStartedAt: 'yesterday-ish' }),
			},
			// `Date.parse` alone reads each of these as a date in the distant past, i.e. as a MATURE index.
			{
				label: 'a bare-number indexStartedAt ("1")',
				binding: () => enumerateBinding(['api.example.com'], { ...ownedCoverage(400), indexStartedAt: '1' }),
			},
			{
				label: 'a year-only indexStartedAt ("2026")',
				binding: () => enumerateBinding(['api.example.com'], { ...ownedCoverage(400), indexStartedAt: '2026' }),
			},
			{
				label: 'a date-only indexStartedAt',
				binding: () => enumerateBinding(['api.example.com'], { ...ownedCoverage(400), indexStartedAt: '2024-01-01' }),
			},
			{ label: 'a FUTURE indexStartedAt', binding: () => enumerateBinding(['api.example.com'], ownedCoverage(-5)) },
			{ label: 'an index just short of the 200-day boundary', binding: () => enumerateBinding(['api.example.com'], ownedCoverage(199.99)) },
			{
				label: 'a top-level-only `truncated` (coverage.truncated is false)',
				binding: () => enumerateBinding(['api.example.com'], ownedCoverage(400), { truncated: true }),
			},
			// A mature index must also be FRESH: a stalled or killed tailer (the ops_ledger kill switch) stops
			// moving `freshThrough`, and must not keep claiming completeness (SQ-359).
			{
				label: 'a MISSING freshThrough on a mature index',
				binding: () => enumerateBinding(['api.example.com'], { ...ownedCoverage(400), freshThrough: undefined }),
			},
			{
				label: 'an INVALID freshThrough ("1") on a mature index',
				binding: () => enumerateBinding(['api.example.com'], { ...ownedCoverage(400), freshThrough: '1' }),
			},
			{
				label: 'a freshThrough 7 hours old on a mature index',
				binding: () =>
					enumerateBinding(['api.example.com'], ownedCoverage(400, { freshThrough: new Date(Date.now() - 7 * 3_600_000).toISOString() })),
			},
		];
		for (const c of cases) {
			it(`${c.label} consults crt.sh, merges, and claims no completeness`, async () => {
				const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
				const asked = directBackends({ crtsh: () => Response.json([entry('extra.example.com', 0)], { status: 200 }) });

				const result = await discoverSubdomains('example.com', { fetch: c.binding() as unknown as typeof fetch });

				expect(asked).toEqual(['certspotter', 'crtsh']);
				expect(result.subdomains.map((s) => s.subdomain).sort()).toEqual(['api.example.com', 'extra.example.com']);
				expect(certstreamSource(result)).toMatchObject({ contributed: true, indexExhausted: false });
			});
		}

		it('a mature index whose newest batch is 5 hours old is still fresh: it keeps the short-circuit', async () => {
			const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
			const asked = directBackends({ crtsh: () => Response.json([entry('extra.example.com', 0)], { status: 200 }) });
			const freshThrough = new Date(Date.now() - 5 * 3_600_000).toISOString();

			const result = await discoverSubdomains('example.com', {
				fetch: enumerateBinding(['api.example.com'], ownedCoverage(400, { freshThrough })) as unknown as typeof fetch,
			});

			expect(asked).toEqual([]);
			expect(certstreamSource(result)).toMatchObject({ indexExhausted: true, freshThrough });
		});

		it('an index exactly 200 days old is mature: it keeps the short-circuit', async () => {
			const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
			const asked = directBackends({ crtsh: () => Response.json([entry('extra.example.com', 0)], { status: 200 }) });

			const result = await discoverSubdomains('example.com', {
				fetch: enumerateBinding(['api.example.com'], ownedCoverage(200)) as unknown as typeof fetch,
			});

			expect(asked).toEqual([]);
			expect(certstreamSource(result)).toMatchObject({ indexExhausted: true });
		});
	});

	it('finishes owned pages under one budget and retains folded wildcard provenance and timing', async () => {
		const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
		const coverage = ownedCoverage(400);
		const seen = daysAgo(7);
		const issued = daysAgo(1);
		const row = indexEntry('api.example.com', seen, { wildcard: true, lastIssued: { status: 'observed', at: issued } });
		const binding = vi.fn(async (input: RequestInfo | URL) => {
			const url = new URL(input instanceof Request ? input.url : String(input));
			const next = url.searchParams.get('cursor');
			return Response.json({
				domain: 'example.com', certificateCount: 1, timedOut: false,
				subdomains: next ? ['api.example.com', '*.api.example.com'] : ['www.example.com'],
				entries: next ? [row] : [], cursor: next ? null : 'opaque+/=',
				truncated: !next, coverage: { ...coverage, truncated: !next },
			});
		});
		const asked = directBackends({ crtsh: () => Response.json([]) });
		const result = await discoverSubdomains('example.com', { fetch: binding });
		expect(binding).toHaveBeenCalledTimes(2);
		expect(String(binding.mock.calls[1][0])).toContain('cursor=opaque%2B%2F%3D');
		expect(asked).toEqual([]);
		expect(result.sourceIndexExhausted).toBe(true);
		expect(result).toMatchObject({ totalSubdomains: 3, concreteSubdomains: 1, wildcardBases: 1, uniqueIssuers: ['R11'] });
		expect(result.subdomains.find((s) => s.subdomain === 'api.example.com')).toMatchObject({
			firstSeen: seen, lastSeen: issued, issuer: 'R11', wildcardBase: true, notAfter: row.notAfter,
		});
		expect(result.subdomains.find((s) => s.isWildcard)?.wildcardBase).toBeUndefined();
	});

	it('keeps a repeated owned cursor and a throttled CertSpotter continuation as a floor and tries crt.sh last', async () => {
		const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
		const binding = enumerateBinding(['idx.example.com'], ownedCoverage(400, { truncated: true }), { cursor: 'repeated' });
		const requests: string[] = [];
		globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
			const url = new URL(input instanceof Request ? input.url : String(input));
			requests.push(url.hostname);
			if (url.hostname === 'crt.sh') return Response.json([entry('extra.example.com', 1)]);
			if (url.searchParams.has('after')) return new Response(null, { status: 429 });
			return Response.json([issuance(1, ['recent.example.com'])]);
		});
		const result = await discoverSubdomains('example.com', { fetch: binding });
		expect(binding).toHaveBeenCalledTimes(2);
		expect(requests).toEqual(['api.certspotter.com', 'api.certspotter.com', 'crt.sh']);
		expect(result.subdomains.map((s) => s.subdomain).sort()).toEqual(['extra.example.com', 'idx.example.com', 'recent.example.com']);
		expect(result.countBasis).toBe('floor');
		expect(result.sourceIndexExhausted).toBe(false);
	});

	describe('index-only names carry /enumerate entries[] timing (L3)', () => {
		it('sorts a fresh index name ahead of older crt.sh names and flags it as a shadow subdomain', async () => {
			const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
			const fresh = daysAgo(2);
			const binding = enumerateBinding(['zz-new-host.example.com'], ownedCoverage(30), {
				entries: [indexEntry('zz-new-host.example.com', fresh)],
			});
			directBackends({ crtsh: () => Response.json([entry('old-host.example.com', 0)], { status: 200 }) });

			const result = await discoverSubdomains('example.com', { fetch: binding as unknown as typeof fetch });

			expect(result.subdomains.map((s) => s.subdomain)).toEqual(['zz-new-host.example.com', 'old-host.example.com']);
			expect(result.subdomains[0]).toMatchObject({ firstSeen: fresh, lastSeen: fresh, issuer: 'R11', isExpired: false });
			expect(result.issues.some((i) => i.type === 'shadow_subdomain' && i.detail.includes('zz-new-host.example.com'))).toBe(true);
		});

		it('treats an index entry whose latest certificate has expired as expired', async () => {
			const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
			const binding = enumerateBinding(['gone.example.com'], ownedCoverage(30), {
				entries: [indexEntry('gone.example.com', daysAgo(25), { notAfter: daysAgo(3) })],
			});
			directBackends({ crtsh: () => Response.json({}, { status: 503 }), certspotter: () => Response.json({}, { status: 503 }) });

			const result = await discoverSubdomains('example.com', { fetch: binding as unknown as typeof fetch });

			expect(result.subdomains[0]).toMatchObject({ subdomain: 'gone.example.com', isExpired: true });
			expect(result.expiredCerts).toBe(1);
		});

		it('keeps the NEWEST names when the 500-name display cap bites', async () => {
			const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
			const names = Array.from({ length: 600 }, (_, i) => `h${String(i).padStart(3, '0')}.example.com`);
			// h000 is the freshest, h599 the oldest; the listing order is deliberately reversed.
			const entries = names.map((n, i) => indexEntry(n, daysAgo(1 + i * 0.01)));
			const binding = enumerateBinding([...names].reverse(), ownedCoverage(30), { entries });
			directBackends({ crtsh: () => Response.json({}, { status: 503 }), certspotter: () => Response.json({}, { status: 503 }) });

			const result = await discoverSubdomains('example.com', { fetch: binding as unknown as typeof fetch });

			expect(result.totalSubdomains).toBe(600);
			expect(result.subdomains).toHaveLength(500);
			expect(result.subdomains[0]?.subdomain).toBe('h000.example.com');
			expect(result.subdomains.map((s) => s.subdomain)).not.toContain('h599.example.com');
		});

		it('ignores malformed entries[] rows instead of trusting them', async () => {
			const { discoverSubdomains } = await import('../src/tools/discover-subdomains');
			const binding = enumerateBinding(['api.example.com'], ownedCoverage(30), {
				entries: [null, 7, { name: 5 }, { name: 'api.example.com', firstSeen: 'not-a-date', notAfter: {}, issuer: 42 }],
			});
			directBackends({ crtsh: () => Response.json({}, { status: 503 }), certspotter: () => Response.json({}, { status: 503 }) });

			const result = await discoverSubdomains('example.com', { fetch: binding as unknown as typeof fetch });

			expect(result.subdomains[0]).toMatchObject({ subdomain: 'api.example.com', firstSeen: '', lastSeen: '', issuer: '' });
		});
	});

	it('renders forward-from in the human-readable text, never as an inventory claim', async () => {
		const { discoverSubdomains, formatSubdomainDiscovery } = await import('../src/tools/discover-subdomains');
		const coverage = ownedCoverage(30);
		const binding = enumerateBinding(['api.example.com'], coverage);
		directBackends({ crtsh: () => Response.json([], { status: 200 }) });

		const result = await discoverSubdomains('example.com', { fetch: binding as unknown as typeof fetch });
		const text = formatSubdomainDiscovery(result, 'full');

		expect(text).toContain(`names observed since ${coverage.indexStartedAt}`);
		expect(result).not.toHaveProperty('enumerationComplete');
	});
});

describe('CT upstream response diagnostics (#1147)', () => {
	it('retains an explicit 504 timeout code without upstream prose', async () => {
		const { fetchCertspotterEntries } = await import('../src/tools/discover-subdomains');
		const { buildCtCoverage, formatCoverageLine } = await import('../src/lib/ct-coverage');
		const response = await fetchCertspotterEntries('example.test', new AbortController().signal, {
			fetchFn: async () => Response.json({ code: 'timeout', message: 'private upstream text' }, { status: 504 }),
		});
		expect(response).toMatchObject({ outcome: 'http_error', httpStatus: 504, apiErrorCode: 'timeout' });
		const coverage = buildCtCoverage([{ source: 'certspotter', ...response, contributed: false }]);
		expect(coverage.perSource[0]).toMatchObject({ httpStatus: 504, apiErrorCode: 'timeout' });
		expect(formatCoverageLine(coverage)).toContain('HTTP 504 code=timeout');
		expect(JSON.stringify(coverage)).not.toContain('private upstream text');
	});

	it('keeps unknown error codes private and distinguishes a successful HTTP body cap', async () => {
		const { fetchCertspotterEntries } = await import('../src/tools/discover-subdomains');
		const denied = await fetchCertspotterEntries('example.test', new AbortController().signal, {
			fetchFn: async () => Response.json({ code: 'private-value' }, { status: 403 }),
		});
		expect(denied).toMatchObject({ outcome: 'access_denied', httpStatus: 403 });
		expect(denied.apiErrorCode).toBeUndefined();
		const capped = await fetchCertspotterEntries('example.test', new AbortController().signal, {
			fetchFn: async () => new Response('[]', { headers: { 'content-length': String(6 * 1024 * 1024) } }),
		});
		expect(capped).toMatchObject({ httpStatus: 200, failurePhase: 'response_size_cap' });
	});
});

describe('CT body failure diagnostics', () => {
	it('does not call a stream error or caller abort a response-size cap', async () => {
		const { fetchCertspotterEntries } = await import('../src/tools/discover-subdomains');
		for (const aborted of [false, true]) {
			const caller = new AbortController();
			const result = await fetchCertspotterEntries('example.test', caller.signal, {
				fetchFn: async () =>
					new Response(
						new ReadableStream({
							start(controller) {
								if (aborted) caller.abort();
								controller.error(new Error('private stream error'));
							},
						}),
					),
			});
			expect(result.outcome).toBe(aborted ? 'timeout' : 'error');
			expect(result.httpStatus).toBe(200);
			expect(result.failurePhase).toBe(aborted ? 'response_timeout' : 'response_transport');
		}
	});

	it('preserves terminal parse and cap diagnostics alongside earlier samples', async () => {
		const { fetchCertspotterEntries } = await import('../src/tools/discover-subdomains');
		for (const cap of [false, true]) {
			let calls = 0;
			const result = await fetchCertspotterEntries('example.test', new AbortController().signal, {
				fetchFn: async () =>
					++calls === 1
						? Response.json([{ id: '1', dns_names: ['a.example.test'] }], {
								headers: { link: '<https://api.certspotter.com/>; rel="next"' },
							})
						: new Response('malformed', { headers: cap ? { 'content-length': String(6 * 1024 * 1024) } : {} }),
			});
			expect(result).toMatchObject({
				outcome: 'ok',
				enumerationComplete: false,
				httpStatus: 200,
				failurePhase: cap ? 'response_size_cap' : 'response_parse',
			});
			expect(result.entries).toHaveLength(1);
		}
	});
});
