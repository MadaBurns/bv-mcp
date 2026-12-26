// SPDX-License-Identifier: BUSL-1.1

/**
 * Scoring engine for @blackveil/dns-checks
 *
 * Exports the three-tier scoring model, engine, runtime config, and domain context profiles.
 */

export {
	// Re-exports from model (types and helpers)
	CATEGORY_DISPLAY_WEIGHTS,
	CATEGORY_TIERS,
	SEVERITY_PENALTIES,
	inferFindingConfidence,
	scoreIndicatesMissingControl,
	declaredMissingControl,
	findingsIndicateMissingControl,
	findingsIndicatePartialEnforcement,
	spfAllQualifier,
	spfAllowsAnySender,
	mtaStsPolicyMode,
	dmarcPolicyTag,
	dmarcSubdomainPolicy,
	dmarcNonExistentSubdomainPolicy,
	dmarcPctTagPresent,
	dmarcRecordInheritedFromParent,
	redactSubjectData,
	SUBJECT_TERMS_METADATA_KEY,
	computeCategoryScore,
	buildCheckResult,
	deriveCheckVerdict,
	withVerdict,
	createFinding,
} from './model';
export type { CheckCategory, CategoryTier, Finding, FindingConfidence, CheckResult, CheckStatus, CheckVerdict, ScanScore, Severity } from './model';
export type { SpfAllQualifier, MtaStsPolicyMode, DmarcPolicyValue } from './model';

export {
	IMPORTANCE_WEIGHTS,
	CORE_WEIGHTS,
	PROTECTIVE_WEIGHTS,
	scoreToGrade,
	isGraded,
	nistScoreToGrade,
	NIST_GRADE_THRESHOLDS,
	computeScanScore,
	computeProfileAwareScanScore,
} from './engine';
export type { ProfileAwareScanScore, NistGrade, ScanScoreOptions } from './engine';

export { DEFAULT_SCORING_CONFIG, toImportanceRecord, parseScoringConfig } from './config';
export type { ScoringConfig } from './config';

export {
	PROFILE_WEIGHTS,
	PROFILE_CRITICAL_CATEGORIES,
	PROFILE_EMAIL_BONUS_ELIGIBLE,
	detectDomainContext,
	getProfileWeights,
} from './profiles';
export type { DomainProfile, DomainContext, ImportanceProfile } from './profiles';

export {
	SCORING_CONTRACT,
	SCORING_CONTRACT_SCHEMA_VERSION,
	PROFILE_SEMANTICS,
	canonicalScoringContractJson,
} from './contract';
export type { ProfileComparisonClass, ScoringProfileSemantics } from './contract';

export {
	sanitizeFindingMetadata,
	sanitizeStructuredString,
	sanitizeMetadataValue,
	sanitizeMetadataString,
	MAX_META_STRING,
	MAX_META_DEPTH,
} from './metadata-sanitize';

export { computeGenericScore } from './generic';
export type { GenericScoringContext, GenericScanScore, FindingSeverityCounts, EmailBonusKeyMap, TierBreakdown } from './generic';

export type { DomainResolutionState, DomainResolutionSignal } from './resolution';
export {
	DOMAIN_RESOLVES_METADATA_KEY,
	normalizeResolutionSignal,
	deriveResolutionState,
	resolveScanResolutionState,
	isMeasurableDomain,
	buildUnresolvableNote,
} from './resolution';
export { EVIDENCE_SUFFICIENCY_THRESHOLD, computeScanEvidence, isCheckMeasured, isEvidenceSufficient, buildEvidenceNote } from './evidence';
export type { ScanEvidence } from './evidence';

export { applySilentDomainDkimApplicability, mxDeclaresNoInboundMail, notApplicableMetadata } from './mail-applicability';

export { classifyDmarc, appendDmarcCleanInfo } from './classifiers/dmarc';
export type { DmarcFacts } from './classifiers/dmarc';
