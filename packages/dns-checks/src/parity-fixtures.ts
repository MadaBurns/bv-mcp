// SPDX-License-Identifier: BUSL-1.1
// bv-oversize-ok: single-file cross-repo parity corpus by design — bv-web consumes it
// as one module; splitting it would fragment the shared contract surface.
/**
 * Shared cross-repo scoring parity corpus.
 *
 * Both bv-mcp and bv-web run each fixture through their FULL `checkDMARC` (with a
 * mocked resolver returning `records`) and must produce `expectedScore` +
 * `expectedMissingControl`. This makes scoring drift between the two scanners a
 * test failure rather than a silent product divergence.
 *
 * Records are keyed on the queried name (e.g. `_dmarc.example.com`) so the corpus
 * exercises each repo's fact-extraction (tag parsing, DMARCbis tree-walk) — the
 * UNSHARED layer where drift actually lives — not just the shared classifier.
 *
 * Design: bv-web docs/superpowers/specs/2026-05-31-cross-repo-scoring-parity-gate-design.md
 *
 * Copyright (c) 2023-2026 BLACKVEIL Security Licensed under BUSL-1.1.
 */

export interface DmarcParityFixture {
	check: 'dmarc';
	/** Human label for the case. */
	name: string;
	/** Primary lookup name, e.g. "_dmarc.example.com". */
	query: string;
	/** Lookup name -> TXT records the mock resolver returns (includes parents for tree-walk). */
	records: Record<string, string[]>;
	expectedScore: number;
	expectedMissingControl: boolean;
	/**
	 * True when the fixture requires RFC 9989 §4.10 tree-walk inheritance. The
	 * tree-walking full checks (bv-mcp `checkDMARC` + bv-web dns-worker-v2) BOTH
	 * assert it; only the SYNC extension path (records-in, no DNS) cannot tree-walk
	 * and skips it.
	 */
	treeWalkOnly?: boolean;
	/** Wrapper-only async finding bv-web can't compute (e.g. third-party RUA-auth), documented. */
	asyncDelta?: { finding: string; points: number };
}

/** Must equal the package version (asserted by both repos' version-lock). */
export const PARITY_CORPUS_VERSION = '2.22.0';

/**
 * MX parity fixture. No-MX scoring is SPF-context (NIST SP 800-177r1 §4.4.2):
 * `-all`+no-MX = correct non-sender (100); SPF-without-`-all`+no-MX = soft (85);
 * no-MX+no-SPF = spoofable (0, missingControl). `hostA` provides A records for MX
 * hosts so the dangling-MX check passes.
 */
export interface MxParityFixture {
	check: 'mx';
	name: string;
	domain: string;
	mx: string[];
	txt: string[];
	/** MX-host → A records (so the hostname resolves; avoids a dangling-MX finding). */
	hostA: Record<string, string[]>;
	expectedScore: number;
	expectedMissingControl: boolean;
}

/**
 * CAA parity fixture (RFC 8659). Absence of CAA = any CA may issue → a defense-in-depth
 * gap (medium → 85, NOT zeroed even behind a managed CDN). Tags graded: missing issue
 * → medium, missing issuewild/iodef → low.
 */
export interface CaaParityFixture {
	check: 'caa';
	name: string;
	domain: string;
	/** CAA records returned for `domain`. */
	caa: string[];
	expectedScore: number;
	expectedMissingControl: boolean;
}

/**
 * DNSSEC parity fixture. Keyed on the AD flag + DNSKEY/DS/NSEC3PARAM records.
 * NIST SP 800-81r3 / RFC 9364 (BCP 237): unsigned public zone is near-failing
 * (critical → ~60, NOT zeroed); broken-chain / validation-failing are BOGUS
 * (missingControl → 0); RSA is valid-but-soft-dinged; NSEC3 penalized only on
 * RFC-9276-violating params.
 */
export interface DnssecParityFixture {
	check: 'dnssec';
	name: string;
	domain: string;
	/** DNSSEC AD flag (authenticated data) from the raw query. */
	ad: boolean;
	dnskey: string[];
	ds: string[];
	nsec3param: string[];
	expectedScore: number;
	expectedMissingControl: boolean;
}

/**
 * SVCB-HTTPS parity fixture (RFC 9460). Coarse-advisory scoring: a present record
 * scores ~90-100 (info/low), absence is NOT a deficiency (~95, no missingControl)
 * — HTTPS/SVCB RRs are a performance/privacy optimization, not a required control.
 */
export interface SvcbParityFixture {
	check: 'svcb_https';
	name: string;
	domain: string;
	/** HTTPS (type 65) records returned for `domain`. */
	https: string[];
	expectedScore: number;
	expectedMissingControl: boolean;
}

/**
 * DANE-HTTPS parity fixture. Keyed on the TLSA records at `_443._tcp.<domain>`
 * plus the DNSSEC AD flag (DANE without DNSSEC is ineffective → RFC 7672).
 * Both repos run their full checkDANEHTTPS over these + must match.
 */
export interface DaneHttpsParityFixture {
	check: 'dane_https';
	name: string;
	domain: string;
	/** TLSA records returned at `_443._tcp.<domain>`. */
	tlsa: string[];
	/** DNSSEC AD flag from the raw query (DANE-TA/EE without DNSSEC is downgraded). */
	ad: boolean;
	expectedScore: number;
	expectedMissingControl: boolean;
}

/**
 * DANE-email (SMTP) parity fixture. Keyed on the domain's MX records plus, per MX
 * host, the TLSA records at `_25._tcp.<host>` and the DNSSEC AD flag of that host's
 * zone (RFC 7672 §3.1.3 requires DNSSEC on the MX host, not the sending domain).
 * A domain with no usable MX → SMTP DANE not applicable (info, score 100).
 */
export interface DaneEmailParityFixture {
	check: 'dane';
	name: string;
	domain: string;
	/** MX records at `domain` ("priority exchange"). */
	mx: string[];
	/** TLSA records keyed by MX host (queried at `_25._tcp.<host>`). */
	tlsaByHost: Record<string, string[]>;
	/** DNSSEC AD flag per MX host (raw A query). Absent host ⇒ false. */
	adByHost: Record<string, boolean>;
	expectedScore: number;
	expectedMissingControl: boolean;
}

/** TLS-RPT parity fixture (RFC 8460). Keyed on the TXT records at `_smtp._tls.<domain>`. */
export interface TlsRptParityFixture {
	check: 'tlsrpt';
	name: string;
	domain: string;
	/** TXT records returned at `_smtp._tls.<domain>`. */
	txt: string[];
	expectedScore: number;
	expectedMissingControl: boolean;
}

/**
 * SPF parity fixture (RFC 7208). Keyed on TXT records per name so include-chains can
 * be expanded for the recursive DNS-lookup budget (>10 → PermError class).
 */
export interface SpfParityFixture {
	check: 'spf';
	name: string;
	domain: string;
	/** Lookup name → TXT records (domain + any included names for lookup counting). */
	txtByName: Record<string, string[]>;
	expectedScore: number;
	expectedMissingControl: boolean;
}

/** DKIM parity fixture (RFC 6376/8301). Keyed on the TXT record at `<selector>._domainkey.<domain>`. */
export interface DkimParityFixture {
	check: 'dkim';
	name: string;
	domain: string;
	selector: string;
	/** TXT records returned at `<selector>._domainkey.<domain>`. */
	txt: string[];
	expectedScore: number;
	expectedMissingControl: boolean;
}

/**
 * BIMI parity fixture. Keyed on the TXT records at `default._bimi.<domain>` plus the
 * DMARC record at `_dmarc.<domain>` (BIMI requires an enforcing DMARC policy). No
 * logo fetch (fetchFn omitted) — the corpus locks the DNS-derived bands only.
 */
export interface BimiParityFixture {
	check: 'bimi';
	name: string;
	domain: string;
	/** TXT records at `default._bimi.<domain>`. */
	bimi: string[];
	/** TXT records at `_dmarc.<domain>` (DMARC prerequisite). */
	dmarc: string[];
	expectedScore: number;
	expectedMissingControl: boolean;
}

/**
 * MTA-STS parity fixture (RFC 8461). Keyed on the `_mta-sts.<domain>` TXT record, the
 * `_smtp._tls.<domain>` TLS-RPT TXT, the domain MX records, and the fetched policy file
 * body (mode grading requires the HTTPS policy — supplied via a fixture `policy` string).
 */
export interface MtaStsParityFixture {
	check: 'mta_sts';
	name: string;
	domain: string;
	/** TXT records at `_mta-sts.<domain>`. */
	sts: string[];
	/** TXT records at `_smtp._tls.<domain>` (TLS-RPT). */
	tlsrpt: string[];
	/** MX records at `domain` (drives the no-inbound-mail fork). */
	mx: string[];
	/** Policy file body served at `https://mta-sts.<domain>/.well-known/mta-sts.txt`, or null = unfetchable. */
	policy: string | null;
	expectedScore: number;
	expectedMissingControl: boolean;
}

/**
 * One DoH answer record, in the shape `RawDNSResponse.Answer` carries it.
 * `type` is the numeric RR type (1=A, 2=NS, 6=SOA, 28=AAAA).
 */
export interface ParityDohAnswer {
	type: number;
	data: string;
}

/** A single DoH response: RFC 1035 §4.1.1 RCODE plus the answer set. */
export interface ParityDohResponse {
	status: number;
	answers?: ParityDohAnswer[];
}

/**
 * NS parity fixture — lame delegation ("Sitting Ducks") and its claimability gate.
 *
 * WHY THIS CHECK EARNS A CORPUS ENTRY. The partial-lame finding is `critical`, and a
 * `critical` finding only moves the OVERALL score when it also carries
 * `confidence: 'verified'` — which this package stamps only when it has PROVEN the dead
 * nameserver is claimable (its registrable base domain answers NXDOMAIN). That makes the
 * severity and the confidence two independently-driftable dials on a customer-visible
 * grade, and a drift on either is silent: the finding still renders, still reads
 * `critical`, and simply stops costing points. The pair of partial fixtures below
 * (claimable vs not-shown-claimable) is the alarm for exactly that.
 *
 * NOT a population estimate. Green parity over these synthetic fixtures says the two
 * scanners agree on the same inputs; it says NOTHING about how many real domains are
 * affected or by how much.
 */
export interface NsParityFixture {
	check: 'ns';
	name: string;
	domain: string;
	/** NS RRset published for `domain` (returned by the string-projection resolver). */
	ns: string[];
	/**
	 * DoH responses keyed `name` → record type. Anything unlisted answers NOERROR with no
	 * answers — the honest default for "this name exists but has no such record", which is
	 * precisely the case that must NOT read as claimable.
	 */
	doh: Record<string, Partial<Record<'A' | 'AAAA' | 'NS' | 'SOA', ParityDohResponse>>>;
	expectedScore: number;
	expectedMissingControl: boolean;
	/**
	 * Confidence stamped on the lame-delegation finding, or `null` when the fixture emits
	 * no lame-delegation finding at all. `verified` is an ATTESTATION of claimability, not
	 * of lameness — a fixture that shows only lameness must never expect it.
	 */
	expectedLameConfidence: 'deterministic' | 'verified' | null;
}

export const DMARC_PARITY_FIXTURES: DmarcParityFixture[] = [
	{
		check: 'dmarc',
		name: 'no record (missingControl)',
		query: '_dmarc.example.com',
		records: { '_dmarc.example.com': [] },
		expectedScore: 0,
		expectedMissingControl: true,
	},
	{
		check: 'dmarc',
		// Model 1.19.0: p=none is a missing ENFORCEMENT control (BitSight equivalence with
		// the no-record fixture above) — was 75/false under 1.15.0. The zeroing is declared
		// via `metadata.missingControl`, not prose, so it survives a copy reword.
		name: 'p=none + rua',
		query: '_dmarc.example.com',
		records: { '_dmarc.example.com': ['v=DMARC1; p=none; rua=mailto:d@example.com'] },
		expectedScore: 0,
		expectedMissingControl: true,
	},
	{
		check: 'dmarc',
		// Model 1.26.0: quarantine is PARTIAL enforcement — the finding moves low (−5) →
		// medium (−15) and declares `metadata.partialEnforcement`, so the category now sits
		// BELOW reject (was 85, score-identical to the p=reject+rua shape). Arithmetic:
		// 100 − 15 (quarantine) − 5 (relaxed adkim) = 80; aspf=r is advisory info (#842) and
		// so is an absent ruf= since model 2.3.0 (was −5, 75). NOT a missing control:
		// quarantine must never collapse into the p=none / no-record bucket above.
		name: 'p=quarantine + rua',
		query: '_dmarc.example.com',
		records: { '_dmarc.example.com': ['v=DMARC1; p=quarantine; rua=mailto:d@example.com'] },
		expectedScore: 80,
		expectedMissingControl: false,
	},
	{
		check: 'dmarc',
		// Model 1.26.0: a staged pct= is partial enforcement whatever p= says. Category
		// arithmetic is UNCHANGED by 1.26.0 (the pct finding was already medium):
		// 100 − 5 (no sp=) − 15 (pct<100) − 5 (relaxed adkim) = 75 (70 before model 2.3.0,
		// when an absent ruf= still cost 5). What the
		// fixture pins is the `partialEnforcement` declaration riding on the pct finding — the
		// engine's 94 ceiling arms on it, so p=reject;pct=50 can never print NIST display A+ (the 9-band grade can).
		name: 'p=reject; pct=50; rua',
		query: '_dmarc.example.com',
		records: { '_dmarc.example.com': ['v=DMARC1; p=reject; pct=50; rua=mailto:d@example.com'] },
		expectedScore: 75,
		expectedMissingControl: false,
	},
	{
		check: 'dmarc',
		// Model 1.26.0: both partial-enforcement shapes on one record — quarantine (−15,
		// medium since 1.26.0) AND pct<100 (−15). 100 − 15 − 15 − 5 (adkim) = 65 (was 70
		// under 1.25.0, and 60 until model 2.3.0 stopped charging for an absent ruf=). Two
		// declarations on one category still arm the ceiling once.
		name: 'p=quarantine; pct=50; rua',
		query: '_dmarc.example.com',
		records: { '_dmarc.example.com': ['v=DMARC1; p=quarantine; pct=50; rua=mailto:d@example.com'] },
		expectedScore: 65,
		expectedMissingControl: false,
	},
	{
		check: 'dmarc',
		// Model 2.3.0: an absent ruf= is advisory info, so a strict enforcing record with
		// aggregate reporting has nothing left to deduct (was 95).
		name: 'p=reject strict alignment + rua',
		query: '_dmarc.example.com',
		records: {
			'_dmarc.example.com': [
				'v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; rua=mailto:d@example.com',
			],
		},
		expectedScore: 100,
		expectedMissingControl: false,
	},
	{
		check: 'dmarc',
		name: 't=y test mode (1.3.0 superset)',
		query: '_dmarc.example.com',
		records: { '_dmarc.example.com': ['v=DMARC1; p=reject; t=y; rua=mailto:d@example.com'] },
		expectedScore: 75,
		expectedMissingControl: false,
	},
	{
		check: 'dmarc',
		name: 'np=none spoofable (1.3.0 superset)',
		query: '_dmarc.example.com',
		records: { '_dmarc.example.com': ['v=DMARC1; p=reject; np=none; rua=mailto:d@example.com'] },
		expectedScore: 75,
		expectedMissingControl: false,
	},
	{
		check: 'dmarc',
		name: 'spaced version tag beside an unrelated version',
		query: '_dmarc.example.com',
		records: { '_dmarc.example.com': ['v=DMARC10; p=none', 'V = DMARC1; p=quarantine'] },
		expectedScore: 65,
		expectedMissingControl: false,
	},
	{
		check: 'dmarc',
		name: 'incorrectly cased version value',
		query: '_dmarc.example.com',
		records: { '_dmarc.example.com': ['v=dmarc1; p=reject'] },
		expectedScore: 0,
		expectedMissingControl: true,
	},
	{
		// RFC 9989: multiple DMARC records = no valid policy → unprotected (0,
		// missingControl), same as no record. Closes the prior bv-web divergence
		// (dns-worker-v2 used to parse-first → 35; now both score 0 via the classifier).
		check: 'dmarc',
		name: 'multiple records (no valid policy)',
		query: '_dmarc.example.com',
		records: { '_dmarc.example.com': ['v=DMARC1; p=none', 'v=DMARC1; p=reject'] },
		expectedScore: 0,
		expectedMissingControl: true,
	},
	{
		// RFC 9989 §4.10 inheritance: the subdomain has no record, so the tree walk
		// applies the org domain's sp (=quarantine). No rua here — this fixture
		// isolates tree-walk inheritance from the (separately tested) RUA-auth path.
		//
		// Model 1.26.0: the EFFECTIVE policy is quarantine, so the inherited scan takes the
		// same medium (−15, was low −5) and the same `partialEnforcement` declaration as a
		// direct p=quarantine — a subdomain handed sp=quarantine is enforcing-but-not-reject
		// exactly like its parent would be. 100 − 15 (quarantine) − 15 (no rua) − 5 (relaxed
		// adkim) = 65 (was 75).
		check: 'dmarc',
		name: 'subdomain inherits parent sp=quarantine (tree-walk)',
		query: '_dmarc.blog.example.com',
		records: {
			'_dmarc.blog.example.com': [],
			'_dmarc.example.com': ['v=DMARC1; p=reject; sp=quarantine'],
		},
		expectedScore: 65,
		expectedMissingControl: false,
		treeWalkOnly: true,
	},
];

const SHA256_HASH = '0000000000000000000000000000000000000000000000000000000000000001';

export const DANE_HTTPS_PARITY_FIXTURES: DaneHttpsParityFixture[] = [
	{
		check: 'dane_https',
		name: 'no TLSA record',
		domain: 'example.com',
		tlsa: [],
		ad: true,
		expectedScore: 95,
		expectedMissingControl: false,
	},
	{
		check: 'dane_https',
		name: 'well-formed but unverified DANE-EE (3 1 1) + DNSSEC',
		domain: 'example.com',
		tlsa: [`3 1 1 ${SHA256_HASH}`],
		ad: true,
		expectedScore: 95,
		expectedMissingControl: false,
	},
	{
		check: 'dane_https',
		name: 'well-formed but unverified DANE-EE (3 1 1) without DNSSEC',
		domain: 'example.com',
		tlsa: [`3 1 1 ${SHA256_HASH}`],
		ad: false,
		expectedScore: 70,
		expectedMissingControl: false,
	},
	{
		check: 'dane_https',
		name: 'malformed TLSA (3 fields)',
		domain: 'example.com',
		tlsa: ['3 1 1'],
		ad: true,
		expectedScore: 85,
		expectedMissingControl: false,
	},
	{
		check: 'dane_https',
		name: 'unverified PKIX-EE (1 1 1) without DNSSEC',
		domain: 'example.com',
		tlsa: [`1 1 1 ${SHA256_HASH}`],
		ad: false,
		expectedScore: 95,
		expectedMissingControl: false,
	},
];

export const DANE_EMAIL_PARITY_FIXTURES: DaneEmailParityFixture[] = [
	{
		// DANE-email-1: no MX → domain does not accept inbound mail → not applicable.
		check: 'dane',
		name: 'no MX (SMTP DANE not applicable)',
		domain: 'example.com',
		mx: [],
		tlsaByHost: {},
		adByHost: {},
		expectedScore: 100,
		expectedMissingControl: false,
	},
	{
		// RFC 7505 null MX is also "no inbound mail" → not applicable, not a gap.
		check: 'dane',
		name: 'null MX (RFC 7505) — not applicable',
		domain: 'example.com',
		mx: ['0 .'],
		tlsaByHost: {},
		adByHost: {},
		expectedScore: 100,
		expectedMissingControl: false,
	},
	{
		// Mail-accepting domain with no TLSA → real (but non-zeroing) gap → medium.
		check: 'dane',
		name: 'MX present, no TLSA (real gap)',
		domain: 'example.com',
		mx: ['10 mail.example.com'],
		tlsaByHost: {},
		adByHost: { 'mail.example.com': true },
		expectedScore: 85,
		expectedMissingControl: false,
	},
	{
		check: 'dane',
		name: 'well-formed but unverified DANE-EE (3 1 1) + DNSSEC on MX',
		domain: 'example.com',
		mx: ['10 mail.example.com'],
		tlsaByHost: { 'mail.example.com': [`3 1 1 ${SHA256_HASH}`] },
		adByHost: { 'mail.example.com': true },
		expectedScore: 95,
		expectedMissingControl: false,
	},
	{
		// DANE-EE without DNSSEC is spoofable (−25) and the certificate match is unverified (−5).
		check: 'dane',
		name: 'DANE-EE without DNSSEC on MX',
		domain: 'example.com',
		mx: ['10 mail.example.com'],
		tlsaByHost: { 'mail.example.com': [`3 1 1 ${SHA256_HASH}`] },
		adByHost: { 'mail.example.com': false },
		expectedScore: 70,
		expectedMissingControl: false,
	},
	{
		// Malformed TLSA (3 fields) → medium (−15) → 85; absence note suppressed.
		check: 'dane',
		name: 'malformed TLSA on MX',
		domain: 'example.com',
		mx: ['10 mail.example.com'],
		tlsaByHost: { 'mail.example.com': ['3 1 1'] },
		adByHost: { 'mail.example.com': true },
		expectedScore: 85,
		expectedMissingControl: false,
	},
];

export const TLS_RPT_PARITY_FIXTURES: TlsRptParityFixture[] = [
	{ check: 'tlsrpt', name: 'no record (hardening absence)', domain: 'example.com', txt: [], expectedScore: 95, expectedMissingControl: false },
	{ check: 'tlsrpt', name: 'valid rua mailto', domain: 'example.com', txt: ['v=TLSRPTv1; rua=mailto:t@example.com'], expectedScore: 100, expectedMissingControl: false },
	{ check: 'tlsrpt', name: 'missing rua tag', domain: 'example.com', txt: ['v=TLSRPTv1;'], expectedScore: 85, expectedMissingControl: false },
	{ check: 'tlsrpt', name: 'invalid rua scheme', domain: 'example.com', txt: ['v=TLSRPTv1; rua=ftp://x/r'], expectedScore: 85, expectedMissingControl: false },
	{ check: 'tlsrpt', name: 'multiple records (≠1 = absent)', domain: 'example.com', txt: ['v=TLSRPTv1; rua=mailto:a@example.com', 'v=TLSRPTv1; rua=mailto:b@example.com'], expectedScore: 95, expectedMissingControl: false },
];

// Build a >10-lookup SPF include chain for the RFC 7208 §4.6.4 budget fixture.
const SPF_OVERLIMIT_TXT: Record<string, string[]> = (() => {
	const txtByName: Record<string, string[]> = {};
	let record = 'v=spf1';
	for (let i = 1; i <= 11; i++) {
		record += ` include:i${i}.example.com`;
		txtByName[`i${i}.example.com`] = ['v=spf1 ip4:10.0.0.0/8 -all'];
	}
	record += ' -all';
	txtByName['example.com'] = [record];
	return txtByName;
})();

export const SPF_PARITY_FIXTURES: SpfParityFixture[] = [
	{ check: 'spf', name: 'no SPF record (spoofable)', domain: 'example.com', txtByName: {}, expectedScore: 0, expectedMissingControl: true },
	{ check: 'spf', name: 'hard fail -all', domain: 'example.com', txtByName: { 'example.com': ['v=spf1 -all'] }, expectedScore: 100, expectedMissingControl: false },
	{ check: 'spf', name: 'soft fail ~all', domain: 'example.com', txtByName: { 'example.com': ['v=spf1 ~all'] }, expectedScore: 95, expectedMissingControl: false },
	{ check: 'spf', name: 'soft fail during DMARC monitoring', domain: 'example.com', txtByName: { 'example.com': ['v=spf1 ~all'], '_dmarc.example.com': ['v=DMARC1; p=none'] }, expectedScore: 100, expectedMissingControl: false },
	{ check: 'spf', name: 'soft fail during DMARC enforcement', domain: 'example.com', txtByName: { 'example.com': ['v=spf1 ~all'], '_dmarc.example.com': ['v=DMARC1; p=reject'] }, expectedScore: 95, expectedMissingControl: false },
	{
		check: 'spf',
		name: 'soft fail with multiple DMARC policies',
		domain: 'example.com',
		txtByName: { 'example.com': ['v=spf1 ~all'], '_dmarc.example.com': ['V = DMARC1; p=none', 'v=DMARC1; p=reject'] },
		expectedScore: 95,
		expectedMissingControl: false,
	},
	{ check: 'spf', name: 'permissive +all', domain: 'example.com', txtByName: { 'example.com': ['v=spf1 +all'] }, expectedScore: 60, expectedMissingControl: false },
	{
		check: 'spf',
		name: 'open include',
		domain: 'example.com',
		txtByName: { 'example.com': ['v=spf1 include:spf.example.com -all'], 'spf.example.com': ['v=spf1 +all'] },
		expectedScore: 60,
		expectedMissingControl: false,
	},
	{
		check: 'spf',
		name: 'open redirect',
		domain: 'example.com',
		txtByName: { 'example.com': ['v=spf1 redirect=spf.example.com'], 'spf.example.com': ['v=spf1 +all'] },
		expectedScore: 60,
		expectedMissingControl: false,
	},
	{
		check: 'spf',
		name: 'every IPv4 address',
		domain: 'example.com',
		txtByName: { 'example.com': ['v=spf1 ip4:0.0.0.0/0 -all'] },
		expectedScore: 60,
		expectedMissingControl: false,
	},
	{
		check: 'spf',
		name: 'every IPv4 address behind an include',
		domain: 'example.com',
		txtByName: { 'example.com': ['v=spf1 include:spf.example.com -all'], 'spf.example.com': ['v=spf1 ip4:0.0.0.0/0 -all'] },
		expectedScore: 60,
		expectedMissingControl: false,
	},
	{
		check: 'spf',
		name: 'malformed target',
		domain: 'example.com',
		txtByName: { 'example.com': ['v=spf1 include:spf.example.com -all'], 'spf.example.com': ['v=spf1 ip4:nonsense +all'] },
		expectedScore: 100,
		expectedMissingControl: false,
	},
	{
		check: 'spf',
		name: 'neutral redirect',
		domain: 'example.com',
		txtByName: { 'example.com': ['v=spf1 redirect=spf.example.com'], 'spf.example.com': ['v=spf1 ?all'] },
		expectedScore: 100,
		expectedMissingControl: false,
	},
	{ check: 'spf', name: 'ptr mechanism (deprecated)', domain: 'example.com', txtByName: { 'example.com': ['v=spf1 ptr -all'] }, expectedScore: 85, expectedMissingControl: false },
	{ check: 'spf', name: '>10 DNS lookups (RFC 7208 §4.6.4)', domain: 'example.com', txtByName: SPF_OVERLIMIT_TXT, expectedScore: 75, expectedMissingControl: false },
];

// Real RSA public keys (SPKI base64 = DKIM p= value). Generated via
// `openssl genrsa N | openssl rsa -pubout -outform DER | base64`. PUBLIC keys only —
// needed so the bit-length classifier (RFC 8301: <1024 weak) sees a parseable key.
const DKIM_RSA_2048_P =
	'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArmqcx2roHY0AGFBJ6QQldlX0e5/BQVCL9nQKNgJqPgjhSlRVuBJmGCI4vEAe5qLkgKRbZ5WxS0F9LRI+tgDlKZvmmv/Bh7BhqN9ZpKFdsQIg4odgUa0tCFg/V9cPlzDDFFgox77fDFcKf2os+ORqBunHmhJPE6HODXD+lFF6RtTmQSyQXVZepREju5fmUd/xEkMhVYQVIKSK9YMM0D5cIkKzylpjMp9WKozrdkg9OnSE6TrtJB88hSAtKesFnU2kMzdd8+QhyP9dtSy9DQRUeUjFkPiyNdCXQf1SOxIzZZQ67SbPpEz4+RTllDgBgs2gsw9r9w6xyF665o+2K2YeZwIDAQAB';
const DKIM_RSA_1024_P =
	'MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCdshfa2y3h7g/BJPSw9NHhxi6teky3b+WGfl+NdW/MaV7WYWaDcvNiUQxCtD5JJnY2o023hoAZbaZdXlA/DVCS+0SnULqObqPHUd9oSd+1cNu3RVi7HiygsxC+yA/htkz46fNRSqDHFUB3M5CF4IFnA3ZuT/5SX6OkUngjGUs4lQIDAQAB';

export const DKIM_PARITY_FIXTURES: DkimParityFixture[] = [
	{ check: 'dkim', name: 'no record at selector (heuristic, not zeroed)', domain: 'example.com', selector: 'sel', txt: [], expectedScore: 50, expectedMissingControl: false },
	{ check: 'dkim', name: 'valid RSA-2048', domain: 'example.com', selector: 'sel', txt: [`v=DKIM1; k=rsa; p=${DKIM_RSA_2048_P}`], expectedScore: 100, expectedMissingControl: false },
	{ check: 'dkim', name: 'RSA-1024 below recommended minimum', domain: 'example.com', selector: 'sel', txt: [`v=DKIM1; k=rsa; p=${DKIM_RSA_1024_P}`], expectedScore: 85, expectedMissingControl: false },
	{ check: 'dkim', name: 'h=sha1 (RFC 8301 deprecated)', domain: 'example.com', selector: 'sel', txt: [`v=DKIM1; h=sha1; k=rsa; p=${DKIM_RSA_2048_P}`], expectedScore: 75, expectedMissingControl: false },
	{ check: 'dkim', name: 'revoked (empty p=)', domain: 'example.com', selector: 'sel', txt: ['v=DKIM1; k=rsa; p='], expectedScore: 75, expectedMissingControl: false },
];

export const BIMI_PARITY_FIXTURES: BimiParityFixture[] = [
	{ check: 'bimi', name: 'no BIMI, DMARC enforcing (advisory absence)', domain: 'example.com', bimi: [], dmarc: ['v=DMARC1; p=reject'], expectedScore: 95, expectedMissingControl: false },
	{ check: 'bimi', name: 'BIMI + DMARC enforcing (no logo fetch)', domain: 'example.com', bimi: ['v=BIMI1; l=https://x/logo.svg;'], dmarc: ['v=DMARC1; p=reject'], expectedScore: 95, expectedMissingControl: false },
	{ check: 'bimi', name: 'BIMI but DMARC p=none (ineffective)', domain: 'example.com', bimi: ['v=BIMI1; l=https://x/logo.svg;'], dmarc: ['v=DMARC1; p=none'], expectedScore: 0, expectedMissingControl: true },
	{
		check: 'bimi',
		name: 'BIMI with multiple DMARC policies',
		domain: 'example.com',
		bimi: ['v=BIMI1; l=https://logo.example.com/logo.svg; a='],
		dmarc: ['v=DMARC1; p=reject', 'V = DMARC1; p=none'],
		expectedScore: 0,
		expectedMissingControl: true,
	},
	{
		check: 'bimi',
		name: 'BIMI with whitespace around the DMARC policy equals sign',
		domain: 'example.com',
		bimi: ['v=BIMI1; l=https://logo.example.com/logo.svg; a='],
		dmarc: ['v = DMARC1; p = reject'],
		expectedScore: 95,
		expectedMissingControl: false,
	},
	{ check: 'bimi', name: 'no BIMI, no DMARC', domain: 'example.com', bimi: [], dmarc: [], expectedScore: 95, expectedMissingControl: false },
];

export const MTA_STS_PARITY_FIXTURES: MtaStsParityFixture[] = [
	{ check: 'mta_sts', name: 'enforce mode + MX', domain: 'example.com', sts: ['v=STSv1; id=1'], tlsrpt: ['v=TLSRPTv1; rua=mailto:t@example.com'], mx: ['10 mail.example.com'], policy: 'version: STSv1\nmode: enforce\nmx: mail.example.com\nmax_age: 604800', expectedScore: 100, expectedMissingControl: false },
	{ check: 'mta_sts', name: 'testing mode + MX', domain: 'example.com', sts: ['v=STSv1; id=1'], tlsrpt: [], mx: ['10 mail.example.com'], policy: 'version: STSv1\nmode: testing\nmx: mail.example.com\nmax_age: 604800', expectedScore: 90, expectedMissingControl: false },
	{ check: 'mta_sts', name: 'none mode + MX (disabled)', domain: 'example.com', sts: ['v=STSv1; id=1'], tlsrpt: [], mx: ['10 mail.example.com'], policy: 'version: STSv1\nmode: none\nmx: mail.example.com\nmax_age: 604800', expectedScore: 80, expectedMissingControl: false },
	// Scoring model 1.6.0: absence is a GRADED medium (−15 → 85), no longer a category-zeroing
	// missing control. See MTA_STS_ABSENCE_IS_GRADED_NOT_ZEROING in checks/mta-sts-analysis.ts.
	{ check: 'mta_sts', name: 'no records, MX present (real gap, graded not zeroed)', domain: 'example.com', sts: [], tlsrpt: [], mx: ['10 mail.example.com'], policy: null, expectedScore: 85, expectedMissingControl: false },
	{ check: 'mta_sts', name: 'no records, no MX (parked, not applicable)', domain: 'example.com', sts: [], tlsrpt: [], mx: [], policy: null, expectedScore: 95, expectedMissingControl: false },
];

export const SVCB_HTTPS_PARITY_FIXTURES: SvcbParityFixture[] = [
	{
		check: 'svcb_https',
		name: 'no HTTPS record (advisory absence)',
		domain: 'example.com',
		https: [],
		expectedScore: 95,
		expectedMissingControl: false,
	},
	{
		check: 'svcb_https',
		name: 'ServiceMode + ALPN h2,h3',
		domain: 'example.com',
		https: ['1 . alpn="h2,h3"'],
		expectedScore: 100,
		expectedMissingControl: false,
	},
	{
		check: 'svcb_https',
		name: 'ServiceMode + ALPN + ECH',
		domain: 'example.com',
		https: ['1 . alpn="h2,h3" ech="AEX+DQ"'],
		expectedScore: 100,
		expectedMissingControl: false,
	},
	{
		check: 'svcb_https',
		name: 'AliasMode',
		domain: 'example.com',
		https: ['0 cdn.example.com.'],
		expectedScore: 100,
		expectedMissingControl: false,
	},
	{
		check: 'svcb_https',
		name: 'ServiceMode no ALPN',
		domain: 'example.com',
		https: ['1 . port=443'],
		expectedScore: 90,
		expectedMissingControl: false,
	},
];

// Placeholder DNSKEY/DS records (algorithm field is what matters: alg 13 = ECDSA P-256,
// alg 8 = RSA/SHA-256). DS format "keytag algorithm digesttype hash".
export const DNSSEC_PARITY_FIXTURES: DnssecParityFixture[] = [
	{
		check: 'dnssec',
		name: 'no DNSSEC (unsigned public — near-failing, not zeroed)',
		domain: 'example.com',
		ad: false,
		dnskey: [],
		ds: [],
		nsec3param: [],
		expectedScore: 60,
		expectedMissingControl: false,
	},
	{
		check: 'dnssec',
		name: 'AD flag without DNSKEY/DS remains unsigned',
		domain: 'example.com',
		ad: true,
		dnskey: [],
		ds: [],
		nsec3param: [],
		expectedScore: 60,
		expectedMissingControl: false,
	},
	{
		check: 'dnssec',
		name: 'valid + DNSSEC (ECDSA P-256)',
		domain: 'example.com',
		ad: true,
		dnskey: ['257 3 13 AwEAAabc'],
		ds: ['12345 13 2 abc123'],
		nsec3param: [],
		expectedScore: 100,
		expectedMissingControl: false,
	},
	{
		check: 'dnssec',
		name: 'valid RSA/SHA-256 (acceptable, soft-dinged)',
		domain: 'example.com',
		ad: true,
		dnskey: ['257 3 8 AwEAAabc'],
		ds: ['12345 8 2 abc123'],
		nsec3param: [],
		expectedScore: 95,
		expectedMissingControl: false,
	},
	{
		check: 'dnssec',
		name: 'island of trust (DNSKEY, no parent DS — INSECURE)',
		domain: 'example.com',
		ad: false,
		dnskey: ['257 3 13 AwEAAabc'],
		ds: [],
		nsec3param: [],
		expectedScore: 60,
		expectedMissingControl: false,
	},
	{
		check: 'dnssec',
		name: 'broken chain (DS, no DNSKEY, AD on — BOGUS)',
		domain: 'example.com',
		ad: true,
		dnskey: [],
		ds: ['12345 13 2 abc123'],
		nsec3param: [],
		expectedScore: 0,
		expectedMissingControl: true,
	},
	{
		check: 'dnssec',
		name: 'validation failing (DNSKEY+DS, AD off — BOGUS, DNSSEC-1)',
		domain: 'example.com',
		ad: false,
		dnskey: ['257 3 13 AwEAAabc'],
		ds: ['12345 13 2 abc123'],
		nsec3param: [],
		expectedScore: 0,
		expectedMissingControl: true,
	},
	{
		check: 'dnssec',
		name: 'NSEC3 RFC 9276 violations (150 iterations + non-empty salt)',
		domain: 'example.com',
		ad: true,
		dnskey: ['257 3 13 AwEAAabc'],
		ds: ['12345 13 2 abc123'],
		nsec3param: ['1 0 150 ab'],
		expectedScore: 70,
		expectedMissingControl: false,
	},
	{
		// Registry-managed (ccTLD seed-list path, no NS query): valid chain, but the
		// registry signed it → medium deduction → 85 (coherently above unsigned-60,
		// NOT the historic punitive 50 which would rank below no-DNSSEC).
		check: 'dnssec',
		name: 'registry-managed valid DNSSEC (.co.tz)',
		domain: 'example.co.tz',
		ad: true,
		dnskey: ['257 3 13 AwEAAabc'],
		ds: ['12345 13 2 abc123'],
		nsec3param: [],
		expectedScore: 85,
		expectedMissingControl: false,
	},
];

export const CAA_PARITY_FIXTURES: CaaParityFixture[] = [
	{
		check: 'caa',
		name: 'no CAA (defense-in-depth gap, not zeroed)',
		domain: 'example.com',
		caa: [],
		expectedScore: 85,
		expectedMissingControl: false,
	},
	{
		check: 'caa',
		name: 'issue only (missing issuewild + iodef)',
		domain: 'example.com',
		caa: ['0 issue "letsencrypt.org"'],
		expectedScore: 90,
		expectedMissingControl: false,
	},
	{
		check: 'caa',
		name: 'all tags (issue + issuewild + iodef)',
		domain: 'example.com',
		caa: ['0 issue "letsencrypt.org"', '0 issuewild "letsencrypt.org"', '0 iodef "mailto:sec@example.com"'],
		expectedScore: 100,
		expectedMissingControl: false,
	},
	{
		check: 'caa',
		name: 'missing issuewild',
		domain: 'example.com',
		caa: ['0 issue "letsencrypt.org"', '0 iodef "mailto:sec@example.com"'],
		expectedScore: 95,
		expectedMissingControl: false,
	},
];

export const MX_PARITY_FIXTURES: MxParityFixture[] = [
	{
		check: 'mx',
		name: 'no MX + SPF -all (correct non-sender)',
		domain: 'example.com',
		mx: [],
		txt: ['v=spf1 -all'],
		hostA: {},
		expectedScore: 100,
		expectedMissingControl: false,
	},
	{
		check: 'mx',
		name: 'no MX + SPF ~all (soft, should harden)',
		domain: 'example.com',
		mx: [],
		txt: ['v=spf1 ~all'],
		hostA: {},
		expectedScore: 85,
		expectedMissingControl: false,
	},
	{
		check: 'mx',
		name: 'no MX + no SPF (spoofable — real gap)',
		domain: 'example.com',
		mx: [],
		txt: [],
		hostA: {},
		expectedScore: 0,
		expectedMissingControl: true,
	},
	{
		check: 'mx',
		name: 'null MX (RFC 7505)',
		domain: 'example.com',
		mx: ['0 .'],
		txt: [],
		hostA: {},
		expectedScore: 100,
		expectedMissingControl: false,
	},
	{
		check: 'mx',
		name: 'two MX (redundant)',
		domain: 'example.com',
		mx: ['10 mail1.example.com', '20 mail2.example.com'],
		txt: [],
		hostA: { 'mail1.example.com': ['10.0.0.1'], 'mail2.example.com': ['10.0.0.2'] },
		expectedScore: 100,
		expectedMissingControl: false,
	},
	{
		check: 'mx',
		name: 'single MX (no redundancy)',
		domain: 'example.com',
		mx: ['10 mail1.example.com'],
		txt: [],
		hostA: { 'mail1.example.com': ['10.0.0.1'] },
		expectedScore: 95,
		expectedMissingControl: false,
	},
];

/** RCODEs used by the NS corpus. NXDOMAIN is a measurement; SERVFAIL is a measurement FAILURE. */
const RCODE_NOERROR = 0;
const RCODE_SERVFAIL = 2;
const RCODE_NXDOMAIN = 3;

/**
 * A well-formed SOA so the fixtures isolate delegation health from SOA hygiene findings.
 *
 * Timer values are conventional but chosen so the digit run does not read as a phone number
 * to the repo-safety scanner — several equally conventional SOA timer sets do, and keeping
 * the fixture out of that shape is preferable to widening the scanner's allowlist. If you
 * edit these numbers, re-run `gitleaks protect --staged` before committing.
 */
const HEALTHY_SOA: ParityDohResponse = {
	status: RCODE_NOERROR,
	answers: [{ type: 6, data: 'ns1.alpha.example. hostmaster.alpha.example. 1 7200 1800 604800 600' }],
};

const ADDRESSED: ParityDohResponse = { status: RCODE_NOERROR, answers: [{ type: 1, data: '192.0.2.1' }] };
const REGISTERED_ZONE: ParityDohResponse = { status: RCODE_NOERROR, answers: [{ type: 2, data: 'ns1.registrar.example.' }] };
const NXDOMAIN: ParityDohResponse = { status: RCODE_NXDOMAIN, answers: [] };
const SERVFAIL: ParityDohResponse = { status: RCODE_SERVFAIL, answers: [] };
/** NOERROR with no answers — the name exists but publishes no record of this type. */
const NODATA: ParityDohResponse = { status: RCODE_NOERROR, answers: [] };

export const NS_PARITY_FIXTURES: NsParityFixture[] = [
	{
		check: 'ns',
		name: 'two reachable nameservers, distinct providers (healthy)',
		domain: 'example.com',
		ns: ['ns1.alpha.example', 'ns2.beta.example'],
		doh: {
			'example.com': { SOA: HEALTHY_SOA },
			'ns1.alpha.example': { A: ADDRESSED },
			'ns2.beta.example': { A: ADDRESSED },
		},
		expectedScore: 100,
		expectedMissingControl: false,
		expectedLameConfidence: null,
	},
	{
		// The escalation's whole point. −40 (critical) → 60, AND the finding is stamped
		// `verified`, which is what lets the engine's −15 overall penalty fire downstream.
		check: 'ns',
		name: 'partial lame delegation, dead NS base domain UNREGISTERED (claimable → verified)',
		domain: 'example.com',
		ns: ['ns1.alpha.example', 'ns2.abandoned.example'],
		doh: {
			'example.com': { SOA: HEALTHY_SOA },
			'ns1.alpha.example': { A: ADDRESSED },
			'ns2.abandoned.example': { A: NXDOMAIN, AAAA: NXDOMAIN },
			// The claimability probe: nobody owns the base domain, so anyone can register it
			// and serve the victim zone. This is the ONLY branch that earns `verified`.
			'abandoned.example': { NS: NXDOMAIN },
		},
		expectedScore: 60,
		expectedMissingControl: false,
		expectedLameConfidence: 'verified',
	},
	{
		// Same lameness, same `critical`, same category score — and deliberately NOT
		// `verified`. The dead host answers NOERROR/NODATA (it exists, it just has no address)
		// and the base domain is owned, so nothing proves the name is unregistered. Stamping
		// this `verified` would publish a hijack claim from evidence that does not exist. The
		// pair is the drift alarm: if these two fixtures ever agree on confidence, the
		// claimability gate has been removed.
		check: 'ns',
		name: 'partial lame delegation, dead NS base domain REGISTERED (not shown claimable → deterministic)',
		domain: 'example.com',
		ns: ['ns1.alpha.example', 'ns2.provider.example'],
		doh: {
			'example.com': { SOA: HEALTHY_SOA },
			'ns1.alpha.example': { A: ADDRESSED },
			'ns2.provider.example': { A: NODATA, AAAA: NODATA },
			'provider.example': { NS: REGISTERED_ZONE },
		},
		expectedScore: 60,
		expectedMissingControl: false,
		expectedLameConfidence: 'deterministic',
	},
	{
		// SQ-279: a SERVFAIL on the host's A and AAAA is the resolver failing — it measured
		// NOTHING about the nameserver, so it is neither lame nor claimable. Before the fix this
		// was read as `no_address` and filed as the same critical lame delegation as above.
		check: 'ns',
		name: 'nameserver host A/AAAA SERVFAIL (unmeasured, not lame)',
		domain: 'example.com',
		ns: ['ns1.alpha.example', 'ns2.provider.example'],
		doh: {
			'example.com': { SOA: HEALTHY_SOA },
			'ns1.alpha.example': { A: ADDRESSED },
			'ns2.provider.example': { A: SERVFAIL, AAAA: SERVFAIL },
			'provider.example': { NS: REGISTERED_ZONE },
		},
		expectedScore: 100,
		expectedMissingControl: false,
		expectedLameConfidence: null,
	},
];
