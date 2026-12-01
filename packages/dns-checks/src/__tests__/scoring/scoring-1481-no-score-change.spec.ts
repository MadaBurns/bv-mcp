// SPDX-License-Identifier: BUSL-1.1

import { describe, expect, it } from 'vitest';
import { canonicalScoringContractJson, SCORING_CONTRACT } from '../../scoring/contract';
import { DEFAULT_SCORING_CONFIG, parseScoringConfig } from '../../scoring/config';
import { detectDomainContext, PROFILE_WEIGHTS } from '../../scoring/profiles';

// Schema v2 hash (#1481 items 8 and 17); a change here is a scoring-contract change.
const CONTRACT_SHA256 = ['6166b38ac2ddfc78005c9ab5db073139', '0b7540419b2bf1ee9617f45437a7628e'].join('');

describe('#1481 follow-up: changes that move no score', () => {
	it('canonical scoring-contract hash is unchanged', async () => {
		const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonicalScoringContractJson()));
		const hex = Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
		expect(hex).toBe(CONTRACT_SHA256);
	});

	it('a tierSplit or CATEGORY_TIERS change changes the canonical hash', async () => {
		const sha = async (c: unknown) => {
			const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonicalScoringContractJson(c)));
			return Array.from(new Uint8Array(d), (b) => b.toString(16).padStart(2, '0')).join('');
		};
		const base = await sha(SCORING_CONTRACT);
		expect(SCORING_CONTRACT.schemaVersion).toBe(2);
		expect(await sha(structuredClone(SCORING_CONTRACT))).toBe(base);
		const split = structuredClone(SCORING_CONTRACT) as { tierSplit: { core: number } };
		split.tierSplit.core -= 1;
		expect(await sha(split)).not.toBe(base);
		const tiers = structuredClone(SCORING_CONTRACT) as { categoryTiers: Record<string, string> };
		tiers.categoryTiers.dmarc = tiers.categoryTiers.dmarc === 'core' ? 'protective' : 'core';
		expect(await sha(tiers)).not.toBe(base);
	});

	it('mutating the exported contract cannot move a live weight', () => {
		const before = PROFILE_WEIGHTS.mail_enabled.dmarc.importance;
		const w = SCORING_CONTRACT.profiles.mail_enabled.weights as unknown as Record<string, { importance: number }>;
		try {
			w.dmarc.importance = 999;
		} catch {
			// frozen: a throw in strict mode is the intended outcome
		}
		expect(PROFILE_WEIGHTS.mail_enabled.dmarc.importance).toBe(before);
		expect(SCORING_CONTRACT.profiles.mail_enabled.weights).not.toBe(PROFILE_WEIGHTS.mail_enabled);
		expect(Object.isFrozen(w.dmarc)).toBe(true);
	});

	it('tierSplit.hardening > 0 warns (advisory; config still parsed)', () => {
		const warnings: string[] = [];
		const cfg = parseScoringConfig(JSON.stringify({ tierSplit: { core: 70, protective: 20, hardening: 10 } }), {
			onWarn: (m) => warnings.push(m),
		});
		expect(cfg.tierSplit.hardening).toBe(10);
		expect(warnings.some((m) => m.includes('tierSplit.hardening') && m.includes('hardening tier'))).toBe(true);
	});

	it('default tierSplit emits no hardening warning', () => {
		const warnings: string[] = [];
		parseScoringConfig(JSON.stringify({ tierSplit: { core: 75, protective: 25, hardening: 0 } }), { onWarn: (m) => warnings.push(m) });
		expect(warnings).toEqual([]);
	});

	it('detectDomainContext honours an optional config for .weights', () => {
		const profileWeights = structuredClone(DEFAULT_SCORING_CONFIG.profileWeights);
		const cfg = { ...DEFAULT_SCORING_CONFIG, profileWeights };
		const base = detectDomainContext([]);
		profileWeights[base.profile].dmarc = 77;
		expect(detectDomainContext([], cfg).weights.dmarc.importance).toBe(77);
		expect(detectDomainContext([]).weights).toBe(PROFILE_WEIGHTS[base.profile]);
	});
});
