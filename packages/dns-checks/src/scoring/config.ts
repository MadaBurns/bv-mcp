// SPDX-License-Identifier: BUSL-1.1

/**
 * Runtime scoring configuration.
 *
 * All scoring weights, thresholds, and tuning constants are configurable
 * via the `SCORING_CONFIG` environment variable (JSON string). The source-available
 * codebase ships with reasonable defaults; production deployments can override
 * any subset of values.
 *
 * Parse once at request entry and thread through the call chain — never
 * re-parse per tool call.
 */

import type { CheckCategory } from '../types';
import { CATEGORY_TIERS } from '../types';
import type { DomainProfile } from './profiles';
import { PROFILE_WEIGHTS } from './profiles';
import { EVIDENCE_SUFFICIENCY_THRESHOLD } from './evidence';

/** All tunable scoring parameters. */
export interface ScoringConfig {
	/**
	 * Flat per-category weights.
	 *
	 * @deprecated Not read by the profile-aware scan path: that scorer weights every category
	 * from {@link ScoringConfig.profileWeights} (via `getProfileWeights`). It is NOT inert
	 * everywhere, though: {@link parseScoringConfig} migrates a legacy `weights` override into
	 * `coreWeights`/`protectiveWeights`, and the context-less `computeScanScore(results)` path
	 * reads those, so a `weights` override does move that score. The scan path never
	 * reaches that branch (see below). Retained because `ScoringConfig` is a published npm
	 * surface. Set `profileWeights` instead.
	 */
	weights: Record<CheckCategory, number>;

	/** Per-profile importance weights. */
	profileWeights: Record<DomainProfile, Record<CheckCategory, number>>;

	/** Tier budget split — percentage of the total score allocated to each tier. Must sum to 100. */
	tierSplit: { core: number; protective: number; hardening: number };

	/**
	 * Importance weights for core-tier categories (SPF, DMARC, DKIM, DNSSEC, SSL).
	 *
	 * @deprecated NOT read by any bv-mcp scan path. `buildGenericContext` (engine.ts) consults
	 * this ONLY in its `context === undefined` branch, and every scan supplies a real
	 * `DomainContext` — so a `SCORING_CONFIG` that sets `coreWeights` silently changes nothing.
	 * Set the matching per-profile entries in {@link ScoringConfig.profileWeights} instead;
	 * `parseScoringConfig` warns when a config sets only unread keys. Retained for the
	 * published-surface contract and for direct `computeScanScore(results)` callers that pass
	 * no context.
	 */
	coreWeights: Record<string, number>;

	/**
	 * Importance weights for protective-tier categories.
	 *
	 * @deprecated NOT read by any bv-mcp scan path — same `context === undefined` caveat as
	 * {@link ScoringConfig.coreWeights}. Use {@link ScoringConfig.profileWeights}.
	 */
	protectiveWeights: Record<string, number>;

	/**
	 * Per-provider DKIM confidence factors (0–1).
	 *
	 * @deprecated NOT read at runtime, anywhere. Parsed, clamped and returned by
	 * {@link parseScoringConfig}, then never consulted — DKIM provider confidence reaches the
	 * scorer as `finding.metadata.providerConfidence`, emitted by the DKIM check itself, not
	 * from config. Retained because `ScoringConfig` is a published npm surface.
	 */
	providerDkimConfidence: Record<string, number>;

	/** Scoring thresholds and constants. */
	thresholds: {
		/** @deprecated Use emailBonusFull, emailBonusMid, emailBonusPartial */
		emailBonusImportance: number;
		emailBonusFull: number;
		emailBonusMid: number;
		emailBonusPartial: number;
		spfStrongThreshold: number;
		criticalOverallPenalty: number;
		criticalGapCeiling: number;
		/**
		 * Overall-score ceiling applied when a critical category is PARTIALLY enforced
		 * (`metadata.partialEnforcement: true` on a measured finding — DMARC `p=quarantine`
		 * or `pct<100`) and not already a critical gap. Default 94: the highest score that
		 * still reads NIST display `A`, so a mail domain short of full `p=reject` can never
		 * print NIST display `A+` (the 9-band policy grade can still be `A+` at 92+). Scoring model 1.26.0. Like `criticalGapCeiling`, merged numerically
		 * and unclamped; the engine falls back to the default if a hand-built config omits it.
		 */
		partialEnforcementCeiling: number;
		/**
		 * Minimum fraction of attempted checks that must COMPLETE for a scan to be
		 * graded at all (0–1). Not a scoring cut-point: it never changes what a grade
		 * means, only whether one is emitted. Clamped to [0, 1] on parse.
		 */
		evidenceSufficiency: number;
	};

	/** Grade boundaries (minimum score for each grade). */
	grades: {
		aPlus: number;
		a: number;
		bPlus: number;
		b: number;
		cPlus: number;
		c: number;
		dPlus: number;
		d: number;
	};

	/**
	 * Baseline failure rates for adaptive weight computation. Live reader: `src/lib/adaptive-weights.ts`
	 * (not read by the static score path). Keep.
	 */
	baselineFailureRates: Record<string, number>;
}

/**
 * Flatten an `{ importance: number }` weight table to plain numbers.
 *
 * The inverse of {@link toImportanceRecord}. Module-private on purpose: it exists to let the
 * config DERIVE its profile weights from the single weight source rather than restate them,
 * and adding it to the published surface would invite exactly the parallel-table pattern this
 * removes.
 */
function toFlatWeightRecord<K extends string>(weights: Record<K, { importance: number }>): Record<K, number> {
	const result = {} as Record<K, number>;
	for (const key of Object.keys(weights) as K[]) {
		result[key] = weights[key].importance;
	}
	return result;
}

/**
 * Derive the config's default `profileWeights` from {@link PROFILE_WEIGHTS} — the SINGLE
 * source of profile weight values.
 *
 * These 324 numbers used to be restated here as literals and hand-synced with
 * `scoring/profiles.ts`, guarded only by a value-comparison test. A duplicated weight table is
 * a live score-divergence hazard: `getProfileWeights(profile, config)` reads the CONFIG copy
 * while `getProfileWeights(profile)` and `detectDomainContext` read the PROFILES copy, so a
 * one-sided edit makes a domain's score depend on which call site reached it. Deriving makes
 * that class of drift unrepresentable. Values are identical to the former literals; the
 * `scoring-profile-weights-ssot` audit fails if literals reappear here.
 */
function deriveDefaultProfileWeights(): Record<DomainProfile, Record<CheckCategory, number>> {
	const result = {} as Record<DomainProfile, Record<CheckCategory, number>>;
	for (const profile of Object.keys(PROFILE_WEIGHTS) as DomainProfile[]) {
		result[profile] = toFlatWeightRecord(PROFILE_WEIGHTS[profile]);
	}
	return result;
}

/** Built-in defaults — used when `SCORING_CONFIG` env var is absent or partial. */
export const DEFAULT_SCORING_CONFIG: ScoringConfig = {
	weights: {
		spf: 10,
		dmarc: 16,
		dkim: 10,
		dnssec: 10,
		ssl: 8,
		mta_sts: 2,
		ns: 0,
		caa: 0,
		subdomain_takeover: 3,
		mx: 2,
		bimi: 0,
		tlsrpt: 1,
		lookalikes: 0,
		shadow_domains: 0,
		txt_hygiene: 0,
		http_security: 3,
		dane: 1,
		ptr: 1,
		mx_reputation: 0,
		srv: 0,
		zone_hygiene: 0,
		dane_https: 2,
		svcb_https: 1,
		subdomailing: 3,
		brand_discovery: 0,
		authoritative_dns_infra: 0,
		dnskey_strength: 1,
		// Non-scoring categories (NON_SCORING_CATEGORIES in ../types).
		web_content: 0,
		csp_quality: 0,
		hsts_preload: 0,
		http_redirect: 0,
		security_txt: 0,
		cert_posture: 0,
	},
	profileWeights: deriveDefaultProfileWeights(),
	// Model 2.0.0: the binary hardening tier is retired (no category maps to it) and its 10
	// points moved to protective. The `hardening` key stays: it is part of the published
	// ScoringConfig surface and a custom tierMap may still use it.
	tierSplit: { core: 75, protective: 25, hardening: 0 },
	coreWeights: { dmarc: 16, dkim: 10, spf: 10, dnssec: 10, ssl: 8, authoritative_dns_infra: 0 },
	protectiveWeights: {
		subdomain_takeover: 4, http_security: 3, mta_sts: 3, subdomailing: 3, mx: 2,
		caa: 2, ns: 2, lookalikes: 2, shadow_domains: 2,
	},
	providerDkimConfidence: {
		amazonses: 0.8, sendgrid: 0.8, mailgun: 0.8, postmark: 0.8,
		google: 0.9, microsoft365: 0.9, proofpoint: 0.6, mimecast: 0.6,
		cloudflare: 0.9, // Cloudflare Email Routing
	},
	thresholds: {
		emailBonusImportance: 8,
		// Model 2.0.0 zeroes the email bonus and the verified-critical overall penalty. The keys
		// and the engine paths stay: an explicit SCORING_CONFIG override still applies. The
		// missing-control ceiling (criticalGapCeiling) carries the "worst case" signal alone.
		emailBonusFull: 0,
		emailBonusMid: 0,
		emailBonusPartial: 0,
		spfStrongThreshold: 57,
		criticalOverallPenalty: 0,
		criticalGapCeiling: 64,
		partialEnforcementCeiling: 94,
		evidenceSufficiency: EVIDENCE_SUFFICIENCY_THRESHOLD,
	},
	grades: {
		aPlus: 92,
		a: 87,
		bPlus: 82,
		b: 76,
		cPlus: 70,
		c: 63,
		dPlus: 56,
		d: 50,
	},
	baselineFailureRates: {
		dmarc: 0.40,
		spf: 0.25,
		dkim: 0.35,
		ssl: 0.08,
		mta_sts: 0.85,
		dnssec: 0.80,
		mx: 0.05,
		caa: 0.70,
		ns: 0.03,
		bimi: 0.95,
		tlsrpt: 0.90,
		subdomain_takeover: 0.10,
		lookalikes: 0.00,
		shadow_domains: 0.00,
		txt_hygiene: 0.00,
		http_security: 0.35,
		dane: 0.90,
		ptr: 0.90,
		mx_reputation: 0.00,
		srv: 0.00,
		zone_hygiene: 0.00,
		dane_https: 0.95,
		svcb_https: 0.85,
		subdomailing: 0.15,
		brand_discovery: 0.00,
		authoritative_dns_infra: 0.00,
		dnskey_strength: 0.80,
	},
};

/**
 * Convert flat weight numbers to the `{ importance: number }` shape
 * used by the scoring engine and profile system.
 */
export function toImportanceRecord<K extends string>(
	weights: Record<K, number>,
): Record<K, { importance: number }> {
	const result = {} as Record<K, { importance: number }>;
	for (const key of Object.keys(weights) as K[]) {
		result[key] = { importance: weights[key] };
	}
	return result;
}

/** Cap on the JSON.parse error text surfaced by {@link parseScoringConfig}'s warn hook. */
const MAX_PARSE_ERROR_MESSAGE_LENGTH = 200;

/**
 * Bound a caught `JSON.parse` error down to a short, log-safe message.
 *
 * V8's `SyntaxError#message` for a short invalid input ECHOES that input verbatim
 * (e.g. `Unexpected token 'o', "not json" is not valid JSON`) — so quoted spans are
 * stripped, not just length-capped, or a short malformed SCORING_CONFIG would leak
 * straight into the log this function feeds.
 */
function boundParseErrorMessage(err: unknown): string {
	const message = err instanceof Error ? err.message : String(err);
	const noQuotedContent = message.replace(/"[^"]*"/g, '"…"').replace(/'[^']*'/g, "'…'");
	const stripped = noQuotedContent.replace(/[\x00-\x08\x0a-\x1f\x7f]/g, ' ');
	return stripped.length > MAX_PARSE_ERROR_MESSAGE_LENGTH ? `${stripped.slice(0, MAX_PARSE_ERROR_MESSAGE_LENGTH)}…` : stripped;
}

/** Safely merge a partial weight record into defaults. */
function mergeWeights(
	defaults: Record<string, number>,
	overrides: Record<string, unknown> | undefined,
	onIgnoredKey?: (key: string) => void,
): Record<string, number> {
	if (!overrides || typeof overrides !== 'object') return { ...defaults };
	const result = { ...defaults };
	for (const [key, value] of Object.entries(overrides)) {
		if (key in defaults && typeof value === 'number' && Number.isFinite(value)) {
			result[key] = Math.max(0, value);
		} else if (!(key in defaults)) {
			// Unknown key: the "parses cleanly, changes nothing" failure mode named on
			// NO_OP_SCORING_CONFIG_KEYS. Surface it — advisory only, never a rejection.
			onIgnoredKey?.(key);
		}
	}
	return result;
}

/**
 * `SCORING_CONFIG` keys that NO profile-aware scan reads.
 *
 * Every bv-mcp scan builds a real `DomainContext` before scoring, and
 * `buildGenericContext` (engine.ts) then takes its weights from
 * `context.weights` — i.e. from `profileWeights` via `getProfileWeights`. Its
 * `config.coreWeights` / `config.protectiveWeights` branch is the
 * `context === undefined` fallback, which no scan path reaches.
 * `weights` only feeds the legacy migration INTO those same two unread keys, and
 * `providerDkimConfidence` is parsed, clamped, returned and then never consulted
 * (DKIM provider confidence arrives as `finding.metadata.providerConfidence`).
 *
 * So an operator override built from any of these is inert — which is not a
 * theoretical concern: production ran a live `SCORING_CONFIG` setting only
 * `coreWeights` and it had been changing nothing, undetectably, because the
 * parse succeeded and the returned config really did carry the new numbers.
 * A config that parses cleanly and then does nothing is the worst possible
 * failure mode, so name it out loud.
 */
const NO_OP_SCORING_CONFIG_KEYS = ['coreWeights', 'protectiveWeights', 'weights', 'providerDkimConfidence'] as const;

/** The key an operator reaching for any {@link NO_OP_SCORING_CONFIG_KEYS} entry almost certainly wanted. */
const EFFECTIVE_WEIGHT_KEY = 'profileWeights';

/** Optional hooks for {@link parseScoringConfig}. */
export interface ParseScoringConfigOptions {
	/**
	 * Sink for the inert-key warning. Defaults to `console.warn`.
	 *
	 * Injectable so a host can route it into its own structured logger (and so tests can
	 * assert on it), NOT so it can be disabled — passing a no-op restores exactly the
	 * silence this warning exists to end.
	 */
	onWarn?: (message: string) => void;
}

/**
 * Warn when a parsed config sets keys that no profile-aware scan will ever read.
 *
 * ADVISORY ONLY — never throws and never changes what the config resolves to. Config
 * handling in this codebase is fail-open by doctrine: a bad `SCORING_CONFIG` must degrade
 * to defaults, never take the scanner down. The point is to make an inert override
 * *visible*, not to reject it.
 */
function warnOnInertConfigKeys(parsed: Record<string, unknown>, onWarn: ((message: string) => void) | undefined): void {
	const inert = NO_OP_SCORING_CONFIG_KEYS.filter((key) => parsed[key] !== undefined && typeof parsed[key] === 'object');
	if (inert.length === 0) return;

	const emit = onWarn ?? (typeof console !== 'undefined' ? console.warn.bind(console) : undefined);
	if (!emit) return;

	const keyList = inert.join(', ');
	const plural = inert.length > 1 ? 's' : '';
	emit(
		`[dns-checks] SCORING_CONFIG sets ${keyList} — key${plural} that no profile-aware scan reads, ` +
			`so this override changes no profile-aware score. Set \`${EFFECTIVE_WEIGHT_KEY}.<profile>.<category>\` instead ` +
			`(all 6 profiles: mail_enabled, enterprise_mail, non_mail, web_only, minimal, authoritative_dns_infra). ` +
			`The parsed config still carries the value${plural} verbatim; only direct context-less ` +
			`computeScanScore(results) callers consume coreWeights/protectiveWeights.`,
	);
}

/**
 * Parse a `SCORING_CONFIG` env var string into a fully-populated `ScoringConfig`.
 *
 * Gracefully handles undefined, empty, invalid JSON, partial overrides,
 * and invalid value types. Always returns a complete config by merging
 * overrides into defaults.
 *
 * Provides legacy migration:
 * - `weights` without `coreWeights` → partitions into core/protective via CATEGORY_TIERS
 * - `thresholds.emailBonusImportance` without `emailBonusFull` → derives three-tier bonus fields
 * - `tierSplit` not summing to 100 → falls back to default tierSplit
 * - `grades.e` → silently ignored (E grade removed in scoring v2)
 *
 * Emits an advisory warning (see {@link warnOnInertConfigKeys}) when the config sets keys
 * the scan path never reads. The warning does not change the returned config.
 */
export function parseScoringConfig(raw: string | undefined, options?: ParseScoringConfigOptions): ScoringConfig {
	if (!raw || raw.trim().length === 0) return DEFAULT_SCORING_CONFIG;

	let parsed: Record<string, unknown>;
	try {
		parsed = JSON.parse(raw) as Record<string, unknown>;
	} catch (err) {
		// Same silent-inert failure class as warnOnInertConfigKeys below, one step
		// earlier: a malformed SCORING_CONFIG env var must still be VISIBLE, not just
		// safely defaulted. Bounded — never echoes `raw` itself, only the parser's own
		// error message, which is the smallest useful diagnostic.
		const emit = options?.onWarn ?? (typeof console !== 'undefined' ? console.warn.bind(console) : undefined);
		emit?.(`[dns-checks] SCORING_CONFIG could not be parsed as JSON (falling back to defaults): ${boundParseErrorMessage(err)}`);
		return DEFAULT_SCORING_CONFIG;
	}

	if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
		return DEFAULT_SCORING_CONFIG;
	}

	// Advisory only — must run before any early return path below can hide it, and must not
	// influence the parse result in any way.
	warnOnInertConfigKeys(parsed, options?.onWarn);

	// Collect silently-ignored key paths across the merges that have no other warning
	// covering them: profileWeights — the key operators are TOLD to use — plus
	// baselineFailureRates, tierSplit and grades rejections. weights/coreWeights/
	// protectiveWeights are wholesale-inert and already warned about above, and
	// providerDkimConfidence legitimately accepts arbitrary provider keys. One warning
	// at the end lists everything; the resolved config is never changed by it.
	const ignoredKeyPaths: string[] = [];
	const warnings: string[] = [];

	// Merge weights
	const rawWeightsObj = parsed.weights as Record<string, unknown> | undefined;
	const weights = mergeWeights(DEFAULT_SCORING_CONFIG.weights, rawWeightsObj) as Record<CheckCategory, number>;

	// Merge profile weights
	const profileWeights = { ...DEFAULT_SCORING_CONFIG.profileWeights } as Record<DomainProfile, Record<CheckCategory, number>>;
	const rawProfileWeights = parsed.profileWeights as Record<string, Record<string, unknown>> | undefined;
	if (rawProfileWeights && typeof rawProfileWeights === 'object') {
		// Iterate the OVERRIDE's keys, not the defaults': iterating defaults made a typo'd
		// profile name ("mail-enabled") vanish without a trace — the exact silent-inert
		// failure mode the coreWeights production incident taught this file to name.
		for (const profile of Object.keys(rawProfileWeights)) {
			if (!(profile in DEFAULT_SCORING_CONFIG.profileWeights)) {
				ignoredKeyPaths.push(`profileWeights.${profile}`);
				continue;
			}
			const p = profile as DomainProfile;
			profileWeights[p] = mergeWeights(DEFAULT_SCORING_CONFIG.profileWeights[p], rawProfileWeights[profile], (key) =>
				ignoredKeyPaths.push(`profileWeights.${profile}.${key}`),
			) as Record<CheckCategory, number>;
		}
	}

	// --- Tier split ---
	let tierSplit = { ...DEFAULT_SCORING_CONFIG.tierSplit };
	const rawTierSplit = parsed.tierSplit as Record<string, unknown> | undefined;
	if (rawTierSplit && typeof rawTierSplit === 'object') {
		const c = rawTierSplit.core;
		const p = rawTierSplit.protective;
		const h = rawTierSplit.hardening;
		const numeric = typeof c === 'number' && typeof p === 'number' && typeof h === 'number' && Number.isFinite(c + p + h);
		// Tolerance, not policy: a one-decimal split (66.6/23.3/10.1) sums to
		// 99.99999999999999 in IEEE 754, and the former strict === silently discarded it.
		if (numeric && Math.abs(c + p + h - 100) < 1e-9) {
			tierSplit = { core: c, protective: p, hardening: h };
			// Advisory: no category maps to the retired hardening tier, so its share is unreachable.
			if (h > 0 && !Object.values(CATEGORY_TIERS).includes('hardening')) {
				warnings.push(
					`tierSplit.hardening=${h} but no category maps to the hardening tier (retired in model 2.0.0); that share is unreachable`,
				);
			}
		} else {
			// Sum != 100 or non-numeric → fall back to default (validation rejection), but say so.
			ignoredKeyPaths.push(`tierSplit (must be three finite numbers summing to 100; got ${JSON.stringify(rawTierSplit)})`);
		}
	}

	// --- Core/Protective weights with legacy migration ---
	let coreWeights: Record<string, number>;
	let protectiveWeights: Record<string, number>;

	if (parsed.coreWeights && typeof parsed.coreWeights === 'object') {
		coreWeights = mergeWeights(DEFAULT_SCORING_CONFIG.coreWeights, parsed.coreWeights as Record<string, unknown>);
	} else if (rawWeightsObj && typeof rawWeightsObj === 'object') {
		// Legacy migration: partition weights into core/protective via CATEGORY_TIERS
		const migrated = { ...DEFAULT_SCORING_CONFIG.coreWeights };
		for (const [key, value] of Object.entries(rawWeightsObj)) {
			if (typeof value === 'number' && Number.isFinite(value) && key in CATEGORY_TIERS) {
				const tier = CATEGORY_TIERS[key as CheckCategory];
				if (tier === 'core') {
					migrated[key] = Math.max(0, value);
				}
			}
		}
		coreWeights = migrated;
	} else {
		coreWeights = { ...DEFAULT_SCORING_CONFIG.coreWeights };
	}

	if (parsed.protectiveWeights && typeof parsed.protectiveWeights === 'object') {
		protectiveWeights = mergeWeights(DEFAULT_SCORING_CONFIG.protectiveWeights, parsed.protectiveWeights as Record<string, unknown>);
	} else if (rawWeightsObj && typeof rawWeightsObj === 'object') {
		// Legacy migration: partition weights into core/protective via CATEGORY_TIERS
		const migrated = { ...DEFAULT_SCORING_CONFIG.protectiveWeights };
		for (const [key, value] of Object.entries(rawWeightsObj)) {
			if (typeof value === 'number' && Number.isFinite(value) && key in CATEGORY_TIERS) {
				const tier = CATEGORY_TIERS[key as CheckCategory];
				if (tier === 'protective') {
					migrated[key] = Math.max(0, value);
				}
			}
		}
		protectiveWeights = migrated;
	} else {
		protectiveWeights = { ...DEFAULT_SCORING_CONFIG.protectiveWeights };
	}

	// --- Provider DKIM confidence ---
	const providerDkimConfidence = { ...DEFAULT_SCORING_CONFIG.providerDkimConfidence };
	const rawProviderDkim = parsed.providerDkimConfidence as Record<string, unknown> | undefined;
	if (rawProviderDkim && typeof rawProviderDkim === 'object') {
		for (const [key, value] of Object.entries(rawProviderDkim)) {
			if (typeof value === 'number' && Number.isFinite(value)) {
				providerDkimConfidence[key] = Math.max(0, Math.min(1, value));
			}
		}
	}

	// Merge thresholds
	const rawThresholds = parsed.thresholds as Record<string, unknown> | undefined;
	const thresholds = { ...DEFAULT_SCORING_CONFIG.thresholds };
	if (rawThresholds && typeof rawThresholds === 'object') {
		for (const key of Object.keys(thresholds) as Array<keyof typeof thresholds>) {
			if (key in rawThresholds && typeof rawThresholds[key] === 'number' && Number.isFinite(rawThresholds[key])) {
				thresholds[key] = rawThresholds[key] as number;
			}
		}

		// Legacy migration: emailBonusImportance → three-tier bonus fields
		if (
			'emailBonusImportance' in rawThresholds &&
			typeof rawThresholds.emailBonusImportance === 'number' &&
			!('emailBonusFull' in rawThresholds)
		) {
			const v = rawThresholds.emailBonusImportance;
			thresholds.emailBonusFull = v;
			thresholds.emailBonusMid = Math.ceil(v * 0.6);
			thresholds.emailBonusPartial = Math.ceil(v * 0.4);
		}
	}

	// A fraction, not a percentage. Clamp so a `60`-for-60% typo in SCORING_CONFIG
	// cannot ungrade every scan in the fleet.
	thresholds.evidenceSufficiency = Math.max(0, Math.min(1, thresholds.evidenceSufficiency));

	// Merge grades — silently ignore legacy 'e' grade
	const rawGrades = parsed.grades as Record<string, unknown> | undefined;
	const grades = { ...DEFAULT_SCORING_CONFIG.grades };
	if (rawGrades && typeof rawGrades === 'object') {
		for (const key of Object.keys(grades) as Array<keyof typeof grades>) {
			if (key in rawGrades && typeof rawGrades[key] === 'number' && Number.isFinite(rawGrades[key])) {
				grades[key] = rawGrades[key] as number;
			}
		}
		// scoreToGrade is first-match-wins descending, so misordered thresholds either
		// shadow every band below the misplaced one or make a band unreachable — the
		// config can never mean what its author intended. Same validate-or-default
		// treatment as tierSplit above. Checked on the MERGED result (a partial override
		// like {d: 93} only violates order against the defaults it merged into). >= via
		// `<` negation, so equal adjacent cutoffs — odd but well-defined — stay accepted.
		const order = [grades.aPlus, grades.a, grades.bPlus, grades.b, grades.cPlus, grades.c, grades.dPlus, grades.d];
		if (order.some((v, i) => i > 0 && order[i - 1] < v)) {
			ignoredKeyPaths.push(`grades (thresholds must descend aPlus >= a >= ... >= d; got ${JSON.stringify(rawGrades)})`);
			Object.assign(grades, DEFAULT_SCORING_CONFIG.grades);
		}
	}

	// Merge baseline failure rates
	const baselineFailureRates = mergeWeights(
		DEFAULT_SCORING_CONFIG.baselineFailureRates,
		parsed.baselineFailureRates as Record<string, unknown> | undefined,
		(key) => ignoredKeyPaths.push(`baselineFailureRates.${key}`),
	);

	if (warnings.length > 0) {
		const emitWarning = options?.onWarn ?? (typeof console !== 'undefined' ? console.warn.bind(console) : undefined);
		for (const w of warnings) emitWarning?.(`[dns-checks] SCORING_CONFIG ${w}`);
	}

	if (ignoredKeyPaths.length > 0) {
		const emit = options?.onWarn ?? (typeof console !== 'undefined' ? console.warn.bind(console) : undefined);
		emit?.(
			`[dns-checks] SCORING_CONFIG contains unrecognized or invalid key path${ignoredKeyPaths.length > 1 ? 's' : ''} ` +
				`(ignored, defaults kept): ${ignoredKeyPaths.join(', ')}. Valid profiles: mail_enabled, enterprise_mail, ` +
				`non_mail, web_only, minimal, authoritative_dns_infra; category keys must match CheckCategory exactly.`,
		);
	}

	return {
		weights,
		profileWeights,
		tierSplit,
		coreWeights,
		protectiveWeights,
		providerDkimConfidence,
		thresholds,
		grades,
		baselineFailureRates,
	};
}
