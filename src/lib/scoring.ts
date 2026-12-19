// SPDX-License-Identifier: BUSL-1.1

/**
 * DNS Security Scoring Library
 *
 * Public scoring surface re-exporting from @blackveil/dns-checks/scoring (single source of truth).
 */

export {
	CATEGORY_DISPLAY_WEIGHTS,
	CATEGORY_TIERS,
	SEVERITY_PENALTIES,
	buildCheckResult,
	deriveCheckVerdict,
	withVerdict,
	computeCategoryScore,
	createFinding,
	inferFindingConfidence,
	computeScanScore,
	computeProfileAwareScanScore,
	scoreToGrade,
	isGraded,
	nistScoreToGrade,
	NIST_GRADE_THRESHOLDS,
	IMPORTANCE_WEIGHTS,
	CORE_WEIGHTS,
	PROTECTIVE_WEIGHTS,
	scoreIndicatesMissingControl,
	detectDomainContext,
	getProfileWeights,
	PROFILE_WEIGHTS,
	PROFILE_CRITICAL_CATEGORIES,
	PROFILE_EMAIL_BONUS_ELIGIBLE,
	DEFAULT_SCORING_CONFIG,
	toImportanceRecord,
	parseScoringConfig,
	EVIDENCE_SUFFICIENCY_THRESHOLD,
	computeScanEvidence,
	isEvidenceSufficient,
	buildEvidenceNote,
} from '@blackveil/dns-checks/scoring';

export type {
	CategoryTier,
	CheckCategory,
	CheckResult,
	CheckStatus,
	CheckVerdict,
	Finding,
	FindingConfidence,
	ScanScore,
	ScanEvidence,
	Severity,
	DomainContext,
	DomainProfile,
	ScoringConfig,
	ProfileAwareScanScore,
	NistGrade,
} from '@blackveil/dns-checks/scoring';

export { adaptiveWeightsToContext, generateScoringNote, computeAdaptiveWeight, blendWeights } from './adaptive-weights';

export type { AdaptiveWeightsResponse, ScanTelemetry, WeightBound } from './adaptive-weights';
