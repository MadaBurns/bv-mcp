// SPDX-License-Identifier: BUSL-1.1

import { describe, it, expect, afterEach, vi } from 'vitest';
import { setupFetchMock, createDohResponse, nsResponse } from './helpers/dns-mock';
import { dnskeyRecord, dsRecord } from './helpers/dnssec-fixtures';
import { RecordType } from '../src/lib/dns-types';

const { restore } = setupFetchMock();

afterEach(() => restore());

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/** Build a DoH response containing DS records for a zone. */
function dsResponse(zone: string, records: string[]) {
	return createDohResponse(
		[{ name: zone, type: RecordType.DS }],
		records.map((data) => ({ name: zone, type: RecordType.DS, TTL: 300, data })),
	);
}

/** Build a DoH response containing DNSKEY records for a zone. */
function dnskeyResponse(zone: string, records: string[]) {
	return createDohResponse(
		[{ name: zone, type: RecordType.DNSKEY }],
		records.map((data) => ({ name: zone, type: RecordType.DNSKEY, TTL: 300, data })),
	);
}

/** Build an empty DoH response for a given type. */
function emptyDsResponse(zone: string) {
	return createDohResponse([{ name: zone, type: RecordType.DS }], []);
}

function emptyDnskeyResponse(zone: string) {
	return createDohResponse([{ name: zone, type: RecordType.DNSKEY }], []);
}

/** Build an A-record response with AD flag. */
function adResponse(domain: string, ad: boolean) {
	return createDohResponse(
		[{ name: domain, type: RecordType.A }],
		[{ name: domain, type: RecordType.A, TTL: 300, data: '93.184.216.34' }],
		{ ad },
	);
}

/**
 * Create a fetch mock that routes by URL query params (name + type).
 * `routeMap` keys are "name:type" (e.g. "com:DS", "example.com:DNSKEY", "example.com:A").
 * A `'REJECT'` value makes every fetch for that route reject (simulating a
 * timeout / transport failure — queryDnsRecords then throws DnsQueryError).
 */
function mockDnsFetch(routeMap: Record<string, Response | 'REJECT'>) {
	globalThis.fetch = vi.fn().mockImplementation((url: string | URL | Request) => {
		const u = new URL(typeof url === 'string' ? url : url instanceof Request ? url.url : url.toString());
		const name = u.searchParams.get('name') ?? '';
		const type = u.searchParams.get('type') ?? '';
		const key = `${name}:${type}`;
		const resp = routeMap[key];
		if (resp === 'REJECT') return Promise.reject(new Error('network timeout'));
		if (resp) return Promise.resolve(resp);
		// Default: empty response
		return Promise.resolve(createDohResponse([{ name, type: 1 }], []));
	});
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('checkDnssecChain', () => {
	async function run(domain = 'example.com') {
		const { checkDnssecChain } = await import('../src/tools/check-dnssec-chain');
		return checkDnssecChain(domain);
	}

	it('fully signed chain reports chainComplete=true', async () => {
		mockDnsFetch({
			// Root zone — DNSKEY only (no DS for root)
			'.:DNSKEY': dnskeyResponse('.', [dnskeyRecord('8')]),
			// com zone
			'com:DS': dsResponse('com', [await dsRecord('com', dnskeyRecord('8'), 2)]),
			'com:DNSKEY': dnskeyResponse('com', [dnskeyRecord('8')]),
			// example.com zone
			'example.com:DS': dsResponse('example.com', [await dsRecord('example.com', dnskeyRecord('8'), 2)]),
			'example.com:DNSKEY': dnskeyResponse('example.com', [dnskeyRecord('8')]),
			// AD flag query
			'example.com:A': adResponse('example.com', true),
		});

		const result = await run();
		expect(result.category).toBe('dnssec_chain');

		// Should have at least an info finding with chain summary
		const infoFinding = result.findings.find((f) => f.severity === 'info' && f.metadata?.chainComplete === true);
		expect(infoFinding).toBeDefined();
		expect(infoFinding!.metadata!.adFlag).toBe(true);
		// A fully-verified chain is complete and stays cacheable.
		expect(result.partial).toBeFalsy();
	});

	it('Cloudflare mnemonic-format algorithm fields complete the chain', async () => {
		// Cloudflare DoH (prod's primary resolver) returns DNSSEC algorithm fields as
		// IANA MNEMONICS (e.g. "ECDSAP256SHA256"), not numbers. DNSKEY data puts the
		// algorithm at index 2 and DS data at index 1. A numeric-only parser drops
		// every record → the walk falsely reports "stopped at com — not signed".
		mockDnsFetch({
			// Root zone — DNSKEY only, mnemonic algorithm (no DS for root)
			'.:DNSKEY': dnskeyResponse('.', [dnskeyRecord('RSASHA256')]),
			// com zone — DS + DNSKEY both mnemonic ECDSAP256SHA256 (alg 13)
			'com:DS': dsResponse('com', [await dsRecord('com', dnskeyRecord('ECDSAP256SHA256'), 2)]),
			'com:DNSKEY': dnskeyResponse('com', [dnskeyRecord('ECDSAP256SHA256')]),
			// example.com zone — DS + DNSKEY mnemonic ECDSAP256SHA256
			'example.com:DS': dsResponse('example.com', [await dsRecord('example.com', dnskeyRecord('ECDSAP256SHA256', 256))]),
			'example.com:DNSKEY': dnskeyResponse('example.com', [dnskeyRecord('ECDSAP256SHA256', 256)]),
			'example.com:A': adResponse('example.com', true),
		});

		const result = await run();
		expect(result.category).toBe('dnssec_chain');

		// Chain must COMPLETE — not falsely report "stopped at com / not signed".
		const summary = result.findings.find((f) => f.severity === 'info' && f.metadata?.chainComplete !== undefined);
		expect(summary).toBeDefined();
		expect(summary!.metadata!.chainComplete).toBe(true);
		expect(summary!.detail).not.toMatch(/stopped at com/i);
		expect(summary!.detail).not.toMatch(/not signed|unsigned/i);

		// Target zone linkage must be 'linked' (DS ↔ DNSKEY algorithm match on mnemonics).
		const zones = summary!.metadata!.zones as Array<{ zone: string; linkage: string }>;
		const target = zones.find((z) => z.zone === 'example.com');
		expect(target).toBeDefined();
		expect(target!.linkage).toBe('linked');
	});

	it.each([
		['names a key the zone does not publish', async () => dsRecord('example.com', dnskeyRecord('8', 257, 'retired-key'))],
		['carries the wrong digest for the key tag', async () => (await dsRecord('example.com', dnskeyRecord('8'))).replace(/\w+$/, '00'.repeat(32))],
	])('reports a broken link when the parent DS %s, at the same algorithm', async (_label, staleDs) => {
		mockDnsFetch({
			'.:DNSKEY': dnskeyResponse('.', [dnskeyRecord('8')]),
			'com:DS': dsResponse('com', [await dsRecord('com', dnskeyRecord('8'))]),
			'com:DNSKEY': dnskeyResponse('com', [dnskeyRecord('8')]),
			'example.com:DS': dsResponse('example.com', [await staleDs()]),
			'example.com:DNSKEY': dnskeyResponse('example.com', [dnskeyRecord('8')]),
			'example.com:A': adResponse('example.com', false),
		});

		const result = await run();

		expect(result.findings.find((f) => f.severity === 'high')?.title).toBe('Broken DNSSEC chain at example.com');
		expect(result.score).toBe(45);
		expect(result.findings.find((f) => f.title === 'DNSSEC chain summary')?.metadata?.chainComplete).toBe(false);
	});

	it('links the chain when one of several DS records matches a key (rollover)', async () => {
		const key = dnskeyRecord('8');
		mockDnsFetch({
			'.:DNSKEY': dnskeyResponse('.', [key]),
			'com:DS': dsResponse('com', [await dsRecord('com', key, 4)]),
			'com:DNSKEY': dnskeyResponse('com', [key]),
			'example.com:DS': dsResponse('example.com', [
				await dsRecord('example.com', dnskeyRecord('8', 257, 'retired-key')),
				await dsRecord('example.com', key),
			]),
			'example.com:DNSKEY': dnskeyResponse('example.com', [key]),
			'example.com:A': adResponse('example.com', true),
		});

		const result = await run();

		expect(result.findings.find((f) => f.title === 'DNSSEC chain summary')?.metadata?.chainComplete).toBe(true);
	});

	it('unsigned domain reports no DS', async () => {
		mockDnsFetch({
			'.:DNSKEY': dnskeyResponse('.', [dnskeyRecord('8')]),
			'com:DS': dsResponse('com', [await dsRecord('com', dnskeyRecord('8'), 2)]),
			'com:DNSKEY': dnskeyResponse('com', [dnskeyRecord('8')]),
			// example.com has no DS and no DNSKEY → unsigned
			'example.com:DS': emptyDsResponse('example.com'),
			'example.com:DNSKEY': emptyDnskeyResponse('example.com'),
			'example.com:A': adResponse('example.com', false),
		});

		const result = await run();
		expect(result.category).toBe('dnssec_chain');

		// Chain stops at unsigned zone — detail should mention "no DS" or "unsigned"
		const infoFinding = result.findings.find((f) => f.severity === 'info');
		expect(infoFinding).toBeDefined();
		expect(infoFinding!.detail).toMatch(/no DS|unsigned|not signed/i);
	});

	it('unsigned domain scores 60 with a real high finding (#810) — not an accidental 100 pass', async () => {
		mockDnsFetch({
			'.:DNSKEY': dnskeyResponse('.', [dnskeyRecord('8')]),
			'com:DS': dsResponse('com', [await dsRecord('com', dnskeyRecord('8'), 2)]),
			'com:DNSKEY': dnskeyResponse('com', [dnskeyRecord('8')]),
			// example.com has no DS and no DNSKEY → unsigned
			'example.com:DS': emptyDsResponse('example.com'),
			'example.com:DNSKEY': emptyDnskeyResponse('example.com'),
			'example.com:A': adResponse('example.com', false),
		});

		const result = await run();

		// Mirrors check_dnssec's "DNSSEC not enabled" finding
		// (packages/dns-checks/src/checks/check-dnssec.ts:143-151): a `high`-labelled
		// finding whose penalty is decoupled to -40 via `penaltyOverride`, so the
		// category lands at 60 rather than an accidental 100 (#810) or a zeroed 0.
		const highFinding = result.findings.find((f) => f.severity === 'high');
		expect(highFinding).toBeDefined();
		expect(highFinding!.metadata?.penaltyOverride).toBe(40);

		// Must NOT be flagged as a missing control — that would force the returned
		// score to 0 (buildCheckResult: `score: hasMissingControl ? 0 : score`)
		// instead of the intended 60, per the CLAUDE.md scoring trap for this exact
		// finding class ("missingControl = we MEASURED and the control is absent").
		expect(highFinding!.metadata?.missingControl).toBeUndefined();

		// Aligned with scan_domain's dnssec category for the same unsigned-domain
		// shape (packages/dns-checks/src/__tests__/checks/check-dnssec.test.ts:29-32):
		// score 60, and — since 60 >= 50 and no finding sets missingControl — `passed`
		// is true under this repo's documented `passed = score>=50 && !hasMissingControl`
		// formula ("did not penalize", NOT "control exists"; see CLAUDE.md's `passed`-as-
		// verdict trap). Forcing `passed: false` here would require missingControl,
		// which would also zero the score to 0 — contradicting the 60 this fix targets.
		expect(result.score).toBe(60);
		expect(result.passed).toBe(true);
	});

	it('unsigned ANCESTOR zone (walk stops before target) scores 60, not an accidental 100 pass', async () => {
		// www.example.com where example.com is unsigned (com signed): the walk breaks
		// at example.com before ever reaching the target, so the #820 guard
		// (`reachedTarget && !targetSigned`) never fired and the tool returned
		// score 100 / passed true while check_dnssec scored the same domain 60.
		// The chain of trust is broken at the unsigned ancestor — even a DNSKEY
		// published below it would be an unreachable island of trust.
		mockDnsFetch({
			'.:DNSKEY': dnskeyResponse('.', [dnskeyRecord('8')]),
			'com:DS': dsResponse('com', [await dsRecord('com', dnskeyRecord('8'), 2)]),
			'com:DNSKEY': dnskeyResponse('com', [dnskeyRecord('8')]),
			// example.com (ANCESTOR of the target) has no DS and no DNSKEY → unsigned
			'example.com:DS': emptyDsResponse('example.com'),
			'example.com:DNSKEY': emptyDnskeyResponse('example.com'),
			// ...and is a zone of its own, which is what makes its empties mean "unsigned".
			'example.com:NS': nsResponse('example.com', ['ns1.example.net.']),
			'www.example.com:A': adResponse('www.example.com', false),
		});

		const result = await run('www.example.com');

		// Same finding shape as the reached-target case (#820): high severity with a
		// decoupled -40 penalty, and NO missingControl (which would zero the score).
		const highFinding = result.findings.find((f) => f.severity === 'high');
		expect(highFinding).toBeDefined();
		expect(highFinding!.metadata?.penaltyOverride).toBe(40);
		expect(highFinding!.metadata?.missingControl).toBeUndefined();

		// The finding is keyed to the zone where the chain terminated unsigned.
		expect(highFinding!.metadata?.zone).toBe('example.com');
		expect(highFinding!.detail).toContain('example.com');

		// Aligned with check_dnssec's 60 for the same shape; passed=true under the
		// documented `passed = score>=50 && !hasMissingControl` formula.
		expect(result.score).toBe(60);
		expect(result.passed).toBe(true);

		// Summary must not claim a complete chain.
		const summary = result.findings.find((f) => f.severity === 'info' && f.metadata?.chainComplete !== undefined);
		expect(summary).toBeDefined();
		expect(summary!.metadata!.chainComplete).toBe(false);
	});

	it('island-of-trust target (DNSKEY published, DS absent at parent) is not chainComplete and scores 60 (#834)', async () => {
		// example.com publishes a DNSKEY but its parent (com) holds no DS for it: the
		// chain of trust from the root anchor terminates at com, the target's DNSKEY
		// is unreachable, and validating resolvers treat the zone as insecure. Before
		// the fix: `targetSigned` accepted the DNSKEY alone, linkage 'no_ds' set
		// neither chainBroken nor the walk break, and the tool reported
		// chainComplete: true / score 100 with no high finding.
		mockDnsFetch({
			'.:DNSKEY': dnskeyResponse('.', [dnskeyRecord('8')]),
			'com:DS': dsResponse('com', [await dsRecord('com', dnskeyRecord('8'), 2)]),
			'com:DNSKEY': dnskeyResponse('com', [dnskeyRecord('8')]),
			// example.com: DS empty at the parent, DNSKEY populated → island of trust
			'example.com:DS': emptyDsResponse('example.com'),
			'example.com:DNSKEY': dnskeyResponse('example.com', [dnskeyRecord('8')]),
			'example.com:A': adResponse('example.com', false),
		});

		const result = await run();

		// The summary must NOT claim a complete chain — there is no DS linking the
		// parent to the target's DNSKEY.
		const summary = result.findings.find((f) => f.severity === 'info' && f.metadata?.chainComplete !== undefined);
		expect(summary).toBeDefined();
		expect(summary!.metadata!.chainComplete).toBe(false);

		// Same finding convention as #810/#820: high severity, decoupled -40 penalty
		// (category → 60), and NO missingControl — a published-but-unanchored DNSKEY
		// is MEASURED DNSSEC material, not an absent control; missingControl would
		// zero the score via buildCheckResult's `score: hasMissingControl ? 0 : score`.
		const highFinding = result.findings.find((f) => f.severity === 'high');
		expect(highFinding).toBeDefined();
		expect(highFinding!.metadata?.penaltyOverride).toBe(40);
		expect(highFinding!.metadata?.missingControl).toBeUndefined();
		expect(highFinding!.metadata?.zone).toBe('example.com');

		// The wording states the mechanism: DNSKEY published, DS absent at the parent,
		// validating resolvers treat the zone as insecure.
		expect(`${highFinding!.title} ${highFinding!.detail}`).toMatch(/island of trust/i);
		expect(highFinding!.detail).toMatch(/DNSKEY/);
		expect(highFinding!.detail).toMatch(/DS/);
		expect(highFinding!.detail).toMatch(/insecure/i);

		// Score 60 / passed true, per the documented `passed = score>=50 && !hasMissingControl`
		// formula ("did not penalize", NOT "control exists").
		expect(result.score).toBe(60);
		expect(result.passed).toBe(true);
	});

	it('does not report an island of trust when the DS lookup itself failed (#834 review)', async () => {
		// A timed-out / SERVFAIL DS query is caught and left as an empty record set,
		// which makes determineLinkage() return 'no_ds' — structurally identical to a
		// measured-absent DS. Emitting the scored island finding from that shape would
		// record a delegation NOBODY MEASURED as a confident deficiency (the #638 law:
		// `inconclusive` + `errorKind`, never a scored absence).
		mockDnsFetch({
			'.:DNSKEY': dnskeyResponse('.', [dnskeyRecord('8')]),
			'com:DS': dsResponse('com', [await dsRecord('com', dnskeyRecord('8'), 2)]),
			'com:DNSKEY': dnskeyResponse('com', [dnskeyRecord('8')]),
			// The DS probe never completed; the DNSKEY probe did.
			'example.com:DS': 'REJECT',
			'example.com:DNSKEY': dnskeyResponse('example.com', [dnskeyRecord('8')]),
			'example.com:A': adResponse('example.com', false),
		});

		const result = await run();

		// No scored island finding from an unmeasured delegation.
		const highFinding = result.findings.find((f) => f.severity === 'high');
		expect(highFinding).toBeUndefined();
		expect(result.score).not.toBe(60);

		// Nor may the unmeasured DS be laundered into a clean complete chain.
		const summary = result.findings.find((f) => f.severity === 'info' && f.metadata?.chainComplete !== undefined);
		expect(summary!.metadata!.chainComplete).toBe(false);

		// Honest unmeasured marker + kept out of the dispatch cache, matching the
		// transient root-DNSKEY precedent in this tool.
		const inconclusive = result.findings.find((f) => f.metadata?.inconclusive === true);
		expect(inconclusive).toBeDefined();
		expect(inconclusive!.metadata?.errorKind).toBe('dns_error');
		expect(inconclusive!.metadata?.missingControl).toBeUndefined();
		expect(result.partial).toBe(true);
	});

	it('abstains instead of reporting an unsigned chain when no DS or DNSKEY lookup completed (#900)', async () => {
		// Every probe in the walk rejects. The old code read each thrown lookup as an
		// empty answer, so the walk "stopped at com — zone has no DS and no DNSKEY
		// (not signed)" and emitted a HIGH "DNSSEC chain terminates unsigned" at score
		// 60: a confident diagnosis of the zone's configuration derived from a resolver
		// that never answered. Nothing about the chain was observed, so the only honest
		// output is an abstention (#900).
		mockDnsFetch({
			'.:DNSKEY': 'REJECT',
			'com:DS': 'REJECT',
			'com:DNSKEY': 'REJECT',
			'example.com:DS': 'REJECT',
			'example.com:DNSKEY': 'REJECT',
			'example.com:A': 'REJECT',
		});

		const result = await run();

		expect(result).toMatchObject({ score: 0, passed: false, checkStatus: 'error', partial: true });
		expect(result.findings.map((f) => f.title)).toContain('DNSSEC chain check error');
		expect(result.findings[0]!.metadata?.errorKind).toBe('dns_error');
		// No verdict in either direction may survive the abstention.
		expect(result.findings.some((f) => /terminates unsigned/i.test(f.title))).toBe(false);
		expect(result.findings.some((f) => /chain summary/i.test(f.title))).toBe(false);
	});

	it('bounds the walk when the resolver is dead instead of probing every label (#900 follow-up)', async () => {
		// Making the early `break` rcode-honest removed the only exit a dead resolver used to
		// hit, so the walk ran its full length against a resolver that never answered: two
		// SEQUENTIAL full-timeout probes per zone, retries included, times a caller-controlled
		// label depth. Zone count is not the bound — the budget is.
		const domain = 'a.b.c.d.example.com';
		const probedZones = new Set<string>();
		globalThis.fetch = vi.fn().mockImplementation((url: string | URL | Request) => {
			const u = new URL(typeof url === 'string' ? url : url instanceof Request ? url.url : url.toString());
			const name = u.searchParams.get('name') ?? '';
			const type = u.searchParams.get('type') ?? '';
			if (type === 'DS' || type === 'DNSKEY') probedZones.add(name);
			return Promise.reject(new Error('network timeout'));
		});

		const result = await run(domain);

		// Verdict-NEUTRAL, not verdict-changing: the zone the cost bound stops on is `lastZone`
		// with both probes failed, so this is the same abstention a full walk produced — sooner.
		expect(result).toMatchObject({ score: 0, passed: false, checkStatus: 'error', partial: true });
		// Root (DNSKEY only) + two consecutive both-failed zones, and no deeper label is asked.
		expect([...probedZones].sort()).toEqual(['.', 'com', 'example.com']);
	});

	it('bounds the walk when only the DNSKEY probe hangs at every level (#900 follow-up)', async () => {
		// The consecutive-both-failed bound above is dodgeable, and the caller controls the dodge:
		// submit a deep name whose every level answers DS fast and blackholes DNSKEY. Each zone
		// then hits the `else` that resets the counter, so the walk runs its full label depth at
		// one full-timeout probe per zone — the same self-inflicted cost the first bound exists to
		// stop. It is also a regression: the failure-blind `break` this stack replaced exited this
		// exact pattern immediately, because a hung DNSKEY leaves the same empty array a measured
		// absence does.
		const domain = 'a.b.c.d.e.f.example.com';
		const probedZones = new Set<string>();
		globalThis.fetch = vi.fn().mockImplementation((url: string | URL | Request) => {
			const u = new URL(typeof url === 'string' ? url : url instanceof Request ? url.url : url.toString());
			const name = u.searchParams.get('name') ?? '';
			const type = u.searchParams.get('type') ?? '';
			if (type === 'DS' || type === 'DNSKEY') probedZones.add(name);
			if (type === 'DNSKEY') return Promise.reject(new Error('network timeout'));
			if (type === 'DS') return dsRecord(name, dnskeyRecord('8')).then((ds) => dsResponse(name, [ds]));
			return Promise.resolve(createDohResponse([{ name, type: 1 }], []));
		});

		const result = await run(domain);

		// The walk stops paying for zones it cannot observe: the root plus three levels, where the
		// third hung lookup is the budget. Walking this name to its target would ask nine zones.
		expect(probedZones.size).toBeLessThanOrEqual(4);
		// And it stops honestly. Reaching the target is no longer possible, so no settled verdict is
		// available: not the -40 "terminates unsigned" diagnosis of a zone nobody measured, and not
		// score 100 / `passed: true` for a chain in which not one delegation below the root was
		// observed. Abstain (#900).
		expect(result).toMatchObject({ score: 0, passed: false, checkStatus: 'error', partial: true });
		expect(result.findings.some((f) => /terminates unsigned/i.test(f.title))).toBe(false);
	});

	it('does not report a broken chain when the DNSKEY probe never answered', async () => {
		// `determineLinkage()` returns 'no_dnskey' for a thrown DNSKEY lookup exactly
		// as it does for a measured empty one, so an unanswered probe used to produce
		// the HIGH "DS record exists but no DNSKEY found" verdict (#638 law: an
		// unmeasured absence is inconclusive, never a scored deficiency).
		mockDnsFetch({
			'.:DNSKEY': dnskeyResponse('.', [dnskeyRecord('8')]),
			'com:DS': dsResponse('com', [await dsRecord('com', dnskeyRecord('8'), 2)]),
			'com:DNSKEY': 'REJECT',
			'example.com:DS': dsResponse('example.com', [await dsRecord('example.com', dnskeyRecord('8'), 2)]),
			'example.com:DNSKEY': dnskeyResponse('example.com', [dnskeyRecord('8')]),
			'example.com:A': adResponse('example.com', true),
		});

		const result = await run();

		expect(result.findings.find((f) => f.severity === 'high')).toBeUndefined();
		const inconclusive = result.findings.find((f) => f.metadata?.inconclusive === true);
		expect(inconclusive).toBeDefined();
		expect(inconclusive!.metadata?.zone).toBe('com');
		expect(inconclusive!.metadata?.errorKind).toBe('dns_error');
		const summary = result.findings.find((f) => f.severity === 'info' && f.metadata?.chainComplete !== undefined);
		expect(summary!.metadata!.chainComplete).toBe(false);
		expect(summary!.detail).not.toMatch(/chain broken/i);
		expect(result.partial).toBe(true);
	});

	it('keeps walking past a zone whose probes never answered instead of blaming it', async () => {
		// The early `break` means "this zone is unsigned, so stop" — a conclusion that
		// needs a MEASURED absence. With both of com's lookups thrown, the old code
		// stopped there and attributed the unsigned termination to `.com`, printing
		// "the chain-of-trust walk found neither a DS at its parent zone nor a DNSKEY
		// published by com". The measured NODATA at `example.com` is the zone that is
		// actually unsigned, and it is the only one this run may name.
		mockDnsFetch({
			'.:DNSKEY': dnskeyResponse('.', [dnskeyRecord('8')]),
			'com:DS': 'REJECT',
			'com:DNSKEY': 'REJECT',
			'example.com:DS': emptyDsResponse('example.com'),
			'example.com:DNSKEY': emptyDnskeyResponse('example.com'),
			'example.com:A': adResponse('example.com', false),
		});

		const result = await run();

		const unsigned = result.findings.find((f) => /terminates unsigned/i.test(f.title));
		expect(unsigned).toBeDefined();
		expect(unsigned!.metadata?.zone).toBe('example.com');
		expect(unsigned!.detail).not.toMatch(/DNSKEY published by com/i);
		// com's failed lookups are still disclosed, unpenalised.
		const inconclusive = result.findings.find((f) => f.metadata?.inconclusive === true);
		expect(inconclusive!.metadata?.zone).toBe('com');
		expect(result.partial).toBe(true);
	});

	it('broken linkage (DS exists but no DNSKEY) produces high severity', async () => {
		mockDnsFetch({
			'.:DNSKEY': dnskeyResponse('.', [dnskeyRecord('8')]),
			'com:DS': dsResponse('com', [await dsRecord('com', dnskeyRecord('8'), 2)]),
			'com:DNSKEY': dnskeyResponse('com', [dnskeyRecord('8')]),
			// example.com has DS but NO DNSKEY → broken
			'example.com:DS': dsResponse('example.com', [await dsRecord('example.com', dnskeyRecord('8'), 2)]),
			'example.com:DNSKEY': emptyDnskeyResponse('example.com'),
			'example.com:A': adResponse('example.com', false),
		});

		const result = await run();
		expect(result.category).toBe('dnssec_chain');

		const highFinding = result.findings.find((f) => f.severity === 'high');
		expect(highFinding).toBeDefined();
		expect(highFinding!.detail).toMatch(/broken|no DNSKEY|mismatch/i);
	});

	it('empty root DNSKEY (trust-anchor retrieval failure) does NOT report a broken chain', async () => {
		// The root is a global trust anchor and is ALWAYS signed. An empty DNSKEY
		// result for "." can only mean the query failed/was-served-empty (e.g. the
		// prod edge-cache emptiness) — never that the chain is broken. The rest of
		// the chain (com, example.com) is fully signed here.
		mockDnsFetch({
			'.:DNSKEY': emptyDnskeyResponse('.'),
			'com:DS': dsResponse('com', [await dsRecord('com', dnskeyRecord('8'), 2)]),
			'com:DNSKEY': dnskeyResponse('com', [dnskeyRecord('8')]),
			'example.com:DS': dsResponse('example.com', [await dsRecord('example.com', dnskeyRecord('8'), 2)]),
			'example.com:DNSKEY': dnskeyResponse('example.com', [dnskeyRecord('8')]),
			'example.com:A': adResponse('example.com', true),
		});

		const result = await run();

		// No false HIGH "broken chain at ." finding.
		const brokenHigh = result.findings.find((f) => f.severity === 'high' && /broken/i.test(f.title));
		expect(brokenHigh).toBeUndefined();

		// Root unverifiability is surfaced as a non-high note — NOT the (root-inaccurate)
		// "DS record exists but no DNSKEY found" message.
		const rootNote = result.findings.find(
			(f) => /root/i.test(f.title) && /unverif|could not|trust anchor/i.test(`${f.title} ${f.detail ?? ''}`),
		);
		expect(rootNote).toBeDefined();
		expect(rootNote!.severity).not.toBe('high');
		expect(rootNote!.detail).not.toMatch(/DS record exists but no DNSKEY/i);

		// An unverified-root result is incomplete (transient retrieval failure) and
		// must NOT be cached — marking it partial makes the dispatch cache predicate
		// skip it, so a one-off empty can't persist and be served stale (#199).
		expect(result.partial).toBe(true);
	});

	it('maps algorithm 8 to RSA-SHA256', async () => {
		mockDnsFetch({
			'.:DNSKEY': dnskeyResponse('.', [dnskeyRecord('8')]),
			'com:DS': dsResponse('com', [await dsRecord('com', dnskeyRecord('8'), 2)]),
			'com:DNSKEY': dnskeyResponse('com', [dnskeyRecord('8')]),
			'example.com:DS': dsResponse('example.com', [await dsRecord('example.com', dnskeyRecord('8'), 2)]),
			'example.com:DNSKEY': dnskeyResponse('example.com', [dnskeyRecord('8')]),
			'example.com:A': adResponse('example.com', true),
		});

		const result = await run();

		// At least one zone should have RSA-SHA256 in its metadata
		const chainFinding = result.findings.find((f) => f.severity === 'info' && f.metadata?.zones);
		expect(chainFinding).toBeDefined();
		const zones = chainFinding!.metadata!.zones as Array<{ algorithms?: string[] }>;
		const allAlgs = zones.flatMap((z) => z.algorithms ?? []);
		expect(allAlgs).toContain('RSA-SHA256');
	});

	it('weak algorithm (algo 5 → RSA-SHA1) produces medium severity', async () => {
		mockDnsFetch({
			'.:DNSKEY': dnskeyResponse('.', [dnskeyRecord('5')]),
			'com:DS': dsResponse('com', [await dsRecord('com', dnskeyRecord('5'), 1)]),
			'com:DNSKEY': dnskeyResponse('com', [dnskeyRecord('5')]),
			'example.com:DS': dsResponse('example.com', [await dsRecord('example.com', dnskeyRecord('5'), 1)]),
			'example.com:DNSKEY': dnskeyResponse('example.com', [dnskeyRecord('5')]),
			'example.com:A': adResponse('example.com', true),
		});

		const result = await run();
		expect(result.category).toBe('dnssec_chain');

		const mediumFinding = result.findings.find((f) => f.severity === 'medium');
		expect(mediumFinding).toBeDefined();
		expect(mediumFinding!.detail).toMatch(/weak|RSA-SHA1|deprecated/i);
	});

	it('deep subdomain walks root→com→example.com→sub.example.com', async () => {
		mockDnsFetch({
			'.:DNSKEY': dnskeyResponse('.', [dnskeyRecord('8')]),
			'com:DS': dsResponse('com', [await dsRecord('com', dnskeyRecord('8'), 2)]),
			'com:DNSKEY': dnskeyResponse('com', [dnskeyRecord('8')]),
			'example.com:DS': dsResponse('example.com', [await dsRecord('example.com', dnskeyRecord('8'), 2)]),
			'example.com:DNSKEY': dnskeyResponse('example.com', [dnskeyRecord('8')]),
			'sub.example.com:DS': dsResponse('sub.example.com', [await dsRecord('sub.example.com', dnskeyRecord('8'), 2)]),
			'sub.example.com:DNSKEY': dnskeyResponse('sub.example.com', [dnskeyRecord('8')]),
			'sub.example.com:A': adResponse('sub.example.com', true),
		});

		const result = await run('sub.example.com');
		expect(result.category).toBe('dnssec_chain');

		const chainFinding = result.findings.find((f) => f.severity === 'info' && f.metadata?.zones);
		expect(chainFinding).toBeDefined();
		const zones = chainFinding!.metadata!.zones as Array<{ zone: string }>;
		const zoneNames = zones.map((z) => z.zone);
		expect(zoneNames).toContain('.');
		expect(zoneNames).toContain('com');
		expect(zoneNames).toContain('example.com');
		expect(zoneNames).toContain('sub.example.com');
	});

	it('a genuinely broken chain scores BELOW an island of trust, not above it (#851)', async () => {
		// Ordering defect: the two termination findings were given `penaltyOverride: 40`
		// (→ 60) to align with check_dnssec's unsigned posture, but the older
		// `Broken DNSSEC chain` finding kept the default `high` −25 → 75. That ranked a
		// chain validating resolvers SERVFAIL on ABOVE an unanchored-but-working zone.
		// Intended ordering: bogus < island = unsigned < validating.
		mockDnsFetch({
			'.:DNSKEY': dnskeyResponse('.', [dnskeyRecord('8')]),
			'com:DS': dsResponse('com', [await dsRecord('com', dnskeyRecord('8'), 2)]),
			'com:DNSKEY': dnskeyResponse('com', [dnskeyRecord('8')]),
			// Parent publishes a DS, child publishes NO DNSKEY → genuinely bogus.
			'example.com:DS': dsResponse('example.com', [await dsRecord('example.com', dnskeyRecord('8'), 2)]),
			'example.com:DNSKEY': emptyDnskeyResponse('example.com'),
			'example.com:A': adResponse('example.com', false),
		});

		const result = await run();
		const broken = result.findings.find((f) => f.title.startsWith('Broken DNSSEC chain'));
		expect(broken).toBeDefined();
		expect(broken!.severity).toBe('high');
		// Decoupled penalty, same convention as the termination findings.
		expect(broken!.metadata?.penaltyOverride).toBe(55);
		// Must NOT set missingControl — that zeroes the category, and this tool
		// deliberately keeps its scoring decoupled from check_dnssec's (see #851).
		expect(broken!.metadata?.missingControl).toBeUndefined();
		// 100 − 55 = 45, strictly below the island/unsigned 60 asserted above.
		expect(result.score).toBe(45);
		expect(result.score).toBeLessThan(60);
		// A chain resolvers SERVFAIL on is not a pass.
		expect(result.passed).toBe(false);
	});

	it('a broken chain scanned at a subdomain still scores 45 — penalties do not stack (#851 review)', async () => {
		// Regression: the broken-chain and unsigned-termination findings were emitted
		// independently, so this shape fired BOTH (-55 and -40 = 95) for a score of 5 —
		// far below the 45 floor the ordering fix exists to establish, and below the
		// island 60 it is meant to sit just under. Nothing caps this category.
		mockDnsFetch({
			'.:DNSKEY': dnskeyResponse('.', [dnskeyRecord('8')]),
			'com:DS': dsResponse('com', [await dsRecord('com', dnskeyRecord('8'), 2)]),
			'com:DNSKEY': dnskeyResponse('com', [dnskeyRecord('8')]),
			// example.com: DS at the parent, no DNSKEY → broken. The walk does NOT stop
			// (that needs BOTH record sets empty), so it continues to the subdomain...
			'example.com:DS': dsResponse('example.com', [await dsRecord('example.com', dnskeyRecord('8'), 2)]),
			'example.com:DNSKEY': emptyDnskeyResponse('example.com'),
			// ...where both are empty, making `targetSigned` false as well.
			'www.example.com:DS': emptyDsResponse('www.example.com'),
			'www.example.com:DNSKEY': emptyDnskeyResponse('www.example.com'),
			'www.example.com:A': adResponse('www.example.com', false),
		});

		const result = await run('www.example.com');
		expect(result.findings.some((f) => f.title.startsWith('Broken DNSSEC chain'))).toBe(true);
		// Exactly one break/termination verdict — they are mutually exclusive.
		expect(result.findings.some((f) => f.title === 'DNSSEC chain terminates unsigned')).toBe(false);
		expect(result.score).toBe(45);
	});

	it('two broken zones score 45, not 0 — only the shallowest break is penalised (#851 review)', async () => {
		// Two -55 penalties summed to 110 → score 0, which collapses the very ordering
		// the fix establishes (bogus must sit at 45, above nothing-measured).
		mockDnsFetch({
			'.:DNSKEY': dnskeyResponse('.', [dnskeyRecord('8')]),
			// com: DS present, no DNSKEY → broken (shallowest)
			'com:DS': dsResponse('com', [await dsRecord('com', dnskeyRecord('8'), 2)]),
			'com:DNSKEY': emptyDnskeyResponse('com'),
			// example.com: DS present, no DNSKEY → broken as well
			'example.com:DS': dsResponse('example.com', [await dsRecord('example.com', dnskeyRecord('8'), 2)]),
			'example.com:DNSKEY': emptyDnskeyResponse('example.com'),
			'example.com:A': adResponse('example.com', false),
		});

		const result = await run();
		const broken = result.findings.filter((f) => f.title.startsWith('Broken DNSSEC chain'));
		expect(broken).toHaveLength(1);
		expect(broken[0]!.title).toBe('Broken DNSSEC chain at com');
		// The deeper break is reported, just not separately penalised.
		expect(broken[0]!.metadata?.additionalBrokenZones).toEqual(['example.com']);
		expect(result.score).toBe(45);
	});

	it('a measured AD=false on a complete chain is disclosed but NOT scored (#851 review)', async () => {
		// ⚠️ This asserts a DELIBERATE non-penalty. Cloudflare DoH returns AD:false for
		// correctly-signed zones depending on the answering POP and its cache (measured:
		// verisign.com false on 2 of 3 consecutive queries while Google returned true
		// throughout). Scoring it penalises healthy zones at random. The flag is
		// reported so it is not silently discarded, and scored at 0 because that is
		// what the signal supports.
		mockDnsFetch({
			'.:DNSKEY': dnskeyResponse('.', [dnskeyRecord('8')]),
			'com:DS': dsResponse('com', [await dsRecord('com', dnskeyRecord('8'), 2)]),
			'com:DNSKEY': dnskeyResponse('com', [dnskeyRecord('8')]),
			'example.com:DS': dsResponse('example.com', [await dsRecord('example.com', dnskeyRecord('8'), 2)]),
			'example.com:DNSKEY': dnskeyResponse('example.com', [dnskeyRecord('8')]),
			'example.com:A': adResponse('example.com', false),
		});

		const result = await run();
		const disclosure = result.findings.find((f) => f.title.startsWith('DNSSEC chain links, but the resolver'));
		expect(disclosure).toBeDefined();
		expect(disclosure!.severity).toBe('info');
		expect(disclosure!.metadata?.penaltyOverride).toBeUndefined();
		expect(disclosure!.metadata?.missingControl).toBeUndefined();
		// Explicitly NOT a bogus accusation.
		expect(disclosure!.detail).toMatch(/not as evidence the zone is bogus/i);
		// Structure really is complete, and an info finding carries no penalty.
		expect(result.score).toBe(100);
	});

	it('does not read the AD placeholder as a measurement when the probe failed (#638 law)', async () => {
		// `adFlag` initialises to `false` inside a bare `catch {}`, so an unmeasured
		// probe was indistinguishable from a measured AD=false — and the summary printed
		// `AD flag: false` in the very run the check could not assess it.
		mockDnsFetch({
			'.:DNSKEY': dnskeyResponse('.', [dnskeyRecord('8')]),
			'com:DS': dsResponse('com', [await dsRecord('com', dnskeyRecord('8'), 2)]),
			'com:DNSKEY': dnskeyResponse('com', [dnskeyRecord('8')]),
			'example.com:DS': dsResponse('example.com', [await dsRecord('example.com', dnskeyRecord('8'), 2)]),
			'example.com:DNSKEY': dnskeyResponse('example.com', [dnskeyRecord('8')]),
			'example.com:A': 'REJECT',
		});

		const result = await run();
		// No verdict — scored or disclosed — off a probe that never completed.
		expect(result.findings.some((f) => f.title.startsWith('DNSSEC chain links, but the resolver'))).toBe(false);
		expect(result.findings.some((f) => f.metadata?.missingControl === true)).toBe(false);
		const summary = result.findings.find((f) => f.metadata?.chainComplete !== undefined);
		expect(summary).toBeDefined();
		// Reported as unmeasured, not as an observed `false`.
		expect(summary!.metadata!.adFlag).toBeNull();
		expect(summary!.detail).toMatch(/AD flag: not measured/);
		expect(summary!.detail).not.toMatch(/AD flag: false/);
		// The run measured less than it appears to have, so it must not be cached.
		expect(result.partial).toBe(true);
	});
});
