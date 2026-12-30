// SPDX-License-Identifier: BUSL-1.1

/**
 * @blackveil/dns-checks
 *
 * DNS and email security check implementations.
 * BUSL-1.1 Licensed — Copyright (c) 2023-2026 BLACKVEIL Security
 *
 * @module @blackveil/dns-checks
 */

// Types
export type {
	DNSQueryFunction,
	DNSQueryOptions,
	RawDNSQueryFunction,
	RawDNSResponse,
	FetchFunction,
	CheckResult,
	CheckVerdict,
	CheckCategory,
	Finding,
	Severity,
	FindingConfidence,
	CategoryTier,
	ScanScore,
	ZoneDelegationStatus,
	ZoneContext,
} from './types';
export { SEVERITY_PENALTIES, CATEGORY_TIERS, CATEGORY_DISPLAY_WEIGHTS, NON_SCORING_CATEGORIES } from './types';

// The nullable-`ScanScore` narrowing guard. Exported from the PACKAGE ROOT as well
// as from `./scoring`: the breaking change (`overall`/`grade` became nullable) is
// visible to anyone importing `ScanScore` from here, so its remedy must be
// reachable from the same entrypoint — otherwise a consumer meets the break at one
// specifier and has to discover the fix at another.
export { isGraded } from './scoring/engine';

// Check utilities
export {
	createFinding,
	buildCheckResult,
	computeCategoryScore,
	deriveCheckVerdict,
	inferFindingConfidence,
	sanitizeDnsData,
	withVerdict,
} from './check-utils';

// DNS response-code classification — the single answer to "was this empty answer set a
// measurement, or did the resolver never conclude?" (see ./dns-rcode).
export { DNS_RCODE, isConclusiveRcode, isInconclusiveRcode, describeRcode, buildRcodeAbstentionResult } from './dns-rcode';

// Robot policy
export {
	SCANNER_USER_AGENT,
	RobotsDisallowedError,
	withRobotsGate,
	describeRobotsScope,
	robotsAbstentionMetadata,
	createRobotsGroupCache,
	getRobotsGroupCacheStats,
	ROBOTS_CACHE_MAX_BYTES,
	ROBOTS_MAX_BODY_BYTES,
} from './robots-gate';
export type {
	RobotsDisallowScope,
	RobotsResolution,
	RobotsResolutionRecord,
	RobotsGroupCache,
	RobotsGroupCacheStats,
	CreateRobotsGroupCacheOptions,
} from './robots-gate';

// DKIM selector probe list. Exported so downstream consumers can assert provider
// coverage without re-declaring the list (a second copy would drift and, because
// a probe miss hard-floors the dkim category at 50, drift is scored as a real
// finding on a domain whose email auth is fine).
export { COMMON_DKIM_SELECTORS } from './checks/dkim-selectors';
// Shape of `CheckResult.metadata.dkimKeys` (additive, score-neutral key type/size inventory).
export type { DkimKeyInventoryEntry, DkimKeyNotAssessedReason } from './checks/dkim-analysis';

// Check implementations
export {
	checkSPF,
	checkDMARC,
	checkDKIM,
	checkDNSSEC,
	checkSSL,
	checkMTASTS,
	checkMX,
	checkCAA,
	checkBIMI,
	checkNS,
	checkTLSRPT,
	checkDANE,
	checkDANEHTTPS,
	checkSVCBHTTPS,
	checkSubdomainTakeover,
	checkSubdomailing,
	checkHTTPSecurity,
	checkWebContent,
	checkHstsPreload,
	checkHttpRedirect,
	checkSecurityTxt,
	parseSecurityTxt,
	HTTP_SECURITY_MAX_REDIRECT_HOPS,
	// Analysis utilities
	isDmarcRecord,
	parseDmarcTags,
	parseDnskeyAlgorithm,
	parseDsRecord,
	parseDnssecAlgorithmToken,
	parseNsec3Param,
	auditNsec3Params,
	parseTlsaRecord,
	verifyTlsaAssociations,
	DANE_PIN_NOT_ASSESSED_REASONS,
	DANE_PIN_TRANSIENT_REASONS,
	isTransientDanePinReason,
	parseCaaRecord,
	analyzeSecurityHeaders,
	assessPreloadEligibility,
	// Shared helpers for the non-scoring web checks (one capped GET per host, HTML refs)
	fetchPageCapped,
	extractHtmlRefs,
	// csp_quality (non-scoring)
	checkCspQuality,
	CSP_QUALITY_MAX_FINDINGS,
	parseCsp,
	evaluateCsp,
} from './checks';
export type {
	CheckCspQualityOptions,
	CspIssue,
	CspRule,
	CspDelivery,
	EvaluateCspOptions,
	CappedPage,
	PageFetchOptions,
	HtmlRef,
	HtmlRefs,
	CaaRecord,
	TlsaRecord,
	ServedCertificate,
	ServedCertificateChainEntry,
	CertificateProbeOutcome,
	TlsaVerificationContext,
	TlsaVerification,
	CheckDaneHttpsOptions,
	CheckWebContentOptions,
	CheckHstsPreloadOptions,
	CheckHttpRedirectOptions,
	CheckSecurityTxtOptions,
	ParsedSecurityTxt,
	PreloadEligibility,
	PreloadMembership,
	PreloadStatus,
} from './checks';

// RFC 8657 CAA parameter parsing (`accounturi` / `validationmethods`). Sourced
// directly from the analysis module rather than the `./checks` barrel, which
// re-exports only the record-level `parseCaaRecord`.
export { parseCaaParameters, MAX_CAA_ISSUERS, MAX_CAA_TOKEN_LENGTH, TRUNCATION_MARKER } from './checks/caa-analysis';
export type { CaaParameters } from './checks/caa-analysis';

// SPF record helpers. Not in the `./checks` barrel, where every `check*` export is a whole check.
export { checkBroadIpRanges, findOpenSpf, findOpenSpfPath, findSpfSyntaxErrors, observeSpfRecord, type OpenSpf } from './checks/spf-analysis';
export type { SpfTargetObservation } from './checks/spf-analysis';

// The names every default takeover sweep covers, so a caller can tell which of them were read.
export { KNOWN_SUBDOMAINS } from './checks/subdomain-takeover-analysis';

// cert_posture (NON-SCORING): host-injected certificate vs expiry / key strength / CAA-allowed CAs.
export { checkCertPosture, effectiveCaaIssuers, identifyIssuingCa, CA_PROFILES } from './checks';
export type { CheckCertPostureOptions, EffectiveCaa, CaProfile } from './checks';

// RFC 7505 null-MX classification, shared with Worker-side consumers (map_supply_chain)
// so a null MX is never re-parsed — and mis-rendered as a provider — outside check_mx.
// `isLoopbackMxRecord` rides alongside for the same reason (#944): a `0 localhost.`
// exchange names no provider either, but it is a DEFECT rather than a no-mail
// declaration, so the two classifications stay separate. See the decision record on
// `isNullMxRecord` before merging them.
export { isMailAddress } from './checks/mail-address';
export { isNullMxRecord, isLoopbackMxRecord, MAX_MX_HOSTS_PROBED, capMxHosts, getMxHostsCutFinding } from './checks/mx-analysis';

// Scoring classifiers
export { classifyDmarc, appendDmarcCleanInfo } from './scoring/classifiers/dmarc';
export type { DmarcFacts } from './scoring/classifiers/dmarc';

// Cross-repo scoring parity corpus (shared contract; both repos assert their full
// check matches these). See bv-web docs/superpowers/specs/2026-05-31-cross-repo-scoring-parity-gate-design.md
export {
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
} from './parity-fixtures';
export type {
	DmarcParityFixture,
	DaneHttpsParityFixture,
	DaneEmailParityFixture,
	SvcbParityFixture,
	DnssecParityFixture,
	CaaParityFixture,
	MxParityFixture,
	TlsRptParityFixture,
	SpfParityFixture,
	DkimParityFixture,
	BimiParityFixture,
	MtaStsParityFixture,
} from './parity-fixtures';

// Zod schemas
export {
	CheckCategorySchema,
	SeveritySchema,
	FindingConfidenceSchema,
	CategoryTierSchema,
	FindingSchema,
	CheckResultSchema,
	ScanScoreSchema,
} from './schemas/scoring';

// Certificate intelligence — ADDITIVE, NON-SCORING metadata (issuer / expiry /
// key strength from Certificate Transparency). Emits no `Finding` and never
// influences `computeProfileAwareScanScore`: consumers attach the result to
// `CheckResult.metadata`. Also available at the `./cert` subpath.
export type {
	CertMetadata,
	ExpiryBand,
	ExpiryAssessment,
	KeyStrengthBand,
	DerKeyParser,
	CertEnrichmentResult,
	CertEnrichmentOptions,
} from './cert';
export {
	normalizeCertDate,
	mergeCertSources,
	assessExpiry,
	assessKeyStrength,
	normalizeKeyType,
	ecCurveToBits,
	CERTSPOTTER_ISSUANCES_URL,
	buildCertMetadataUrl,
	parseCertMetadataFromCt,
	parseCertDerFromCt,
	enrichCertificateIntelligence,
} from './cert';

// NZ Secure Government Email (SGE) — PER-DOMAIN compliance evaluator. Answers
// "is THIS domain compliant with NZ SGE?" across the seven named controls, each
// reported three-state (satisfied / not-satisfied / NOT-MEASURED) with the
// structured signals the verdict came from. Reads no score, no `passed`, and no
// finding prose. Score-neutral: nothing here is consumed by the scoring path.
export { evaluateSgeCompliance, SGE_CONTROL_IDS, SGE_ADVISORY_IDS } from './sge';
export type {
	SgeAdvisory,
	SgeAdvisoryId,
	SgeAdvisorySeverity,
	SgeControlId,
	SgeControlStatus,
	SgeNotMeasuredReason,
	SgeEvidence,
	SgeControlEvaluation,
	SgeVerdict,
	SgeMailTransport,
	SgeEvaluation,
	SgeSmtpTlsObservation,
	SgeSubdomainObservation,
	SgeSubdomainCoverage,
	SgeEvaluateOptions,
} from './sge';
