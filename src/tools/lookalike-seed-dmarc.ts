// SPDX-License-Identifier: BUSL-1.1

/**
 * The scanned domain's own DMARC policy, and the advice the lookalike rollups
 * give about it.
 *
 * DMARC on the scanned domain covers only mail that uses that domain's name. It
 * does nothing about mail sent from a lookalike, which passes its own checks, so
 * the advice says so and never offers it as a defence against one. A policy that
 * was not established leads to no claim either way.
 */

import { isDmarcRecord } from '@blackveil/dns-checks';
import { queryTxtRecordsWithRcode } from '../lib/dns';
import { mapConcurrent } from '../lib/map-concurrent';
import { getRegistrableDomain } from '../lib/public-suffix';
import { parseDmarcTags } from './check-dmarc';
import { deadlineSignal, LOOKALIKE_DNS_PROBE_CONCURRENCY, PHASE2_DNS_OPTS } from './lookalike-dns';

const POLICIES = ['reject', 'quarantine', 'none'] as const;

/** One slot stays free for the seed's registration lookup, which runs beside this read. */
const LEVEL_READ_CONCURRENCY = LOOKALIKE_DNS_PROBE_CONCURRENCY - 1;

/**
 * The policy that applies to the scanned domain. `absent` means every level that
 * could supply one was read and is empty. `unread` covers everything else that is
 * not a settled policy: a failed or cut lookup, conflicting records, an invalid
 * policy, or a record at a level whose inheritance is not worked out here.
 */
export type SeedDmarcPolicy = (typeof POLICIES)[number] | 'absent' | 'unread';

/** True when `p=` or `sp=` appears twice. The tag map keeps only the last one, so neither can be trusted. */
function repeatsPolicyTag(record: string): boolean {
	const names = record.split(';').map((part) => part.split('=')[0].trim().toLowerCase());
	return ['p', 'sp'].some((tag) => names.filter((name) => name === tag).length > 1);
}

/** Read one level. Never throws: a lookup that fails or is cut is `unread`. */
async function readPolicyAt(host: string, inherited: boolean, signal: AbortSignal | undefined): Promise<SeedDmarcPolicy> {
	try {
		const outcome = await queryTxtRecordsWithRcode(`_dmarc.${host}`, { ...PHASE2_DNS_OPTS, signal });
		if (outcome.inconclusive) return 'unread';
		const records = outcome.records.filter(isDmarcRecord);
		if (records.length === 0) return 'absent';
		if (records.length > 1 || repeatsPolicyTag(records[0])) return 'unread';
		const tags = parseDmarcTags(records[0]);
		const value = (inherited ? tags.get('sp') : undefined) ?? tags.get('p');
		return POLICIES.find((policy) => policy === value) ?? 'unread';
	} catch {
		return 'unread';
	}
}

/** Every name above `domain`, nearest first, down to the top-level domain. */
function levelsAbove(domain: string): string[] {
	const labels = domain.split('.');
	return labels.slice(1).map((_, i) => labels.slice(i + 1).join('.'));
}

/**
 * The policy a domain with no record of its own inherits. Only inheritance from
 * the registrable domain, past empty levels, is worked out. A record anywhere
 * else (a level between, or a registry such as `.gov`) is `unread`.
 */
async function readInheritedPolicy(domain: string, signal: AbortSignal | undefined): Promise<SeedDmarcPolicy> {
	const apex = getRegistrableDomain(domain);
	const levels = levelsAbove(domain);
	const policies = await mapConcurrent(levels, LEVEL_READ_CONCURRENCY, (level) => readPolicyAt(level, true, signal));
	const nearest = policies.findIndex((policy) => policy !== 'absent');
	if (nearest === -1) return 'absent';
	return levels[nearest] === apex ? policies[nearest] : 'unread';
}

/**
 * Read the policy that applies to the scanned domain: its own record, else the
 * inherited one. Never throws. `deadlineMs` (epoch ms) bounds the whole read;
 * when it has passed the answer is `unread`, and nothing is sent after it.
 */
export async function querySeedDmarcPolicy(domain: string, deadlineMs?: number): Promise<SeedDmarcPolicy> {
	if (deadlineMs !== undefined && deadlineMs <= Date.now()) return 'unread';
	const deadline = deadlineSignal(deadlineMs);
	try {
		const own = await readPolicyAt(domain, false, deadline?.signal);
		return own === 'absent' ? await readInheritedPolicy(domain, deadline?.signal) : own;
	} finally {
		deadline?.clear();
	}
}

function describeSeedPolicy(domain: string, policy: SeedDmarcPolicy): string {
	const effect = `tells receivers to reject mail that forges ${domain} itself`;
	switch (policy) {
		case 'reject':
			return `${domain} already has a DMARC policy of p=reject.`;
		case 'quarantine':
		case 'none':
			return `Separately, ${domain} has a DMARC policy of p=${policy}; moving to p=reject ${effect}.`;
		case 'absent':
			return `Separately, ${domain} has no DMARC policy; publishing one and moving to p=reject ${effect}.`;
		case 'unread':
			return `The DMARC policy of ${domain} was not established in this run.`;
	}
}

/**
 * The rollups' closing sentences on DMARC.
 *
 * WORDING CONSTRAINT: this lands on a finding that can be `high`, so it avoids
 * the `missing` / `required` / `not found` / `no <...> record` shapes that
 * `scoreIndicatesMissingControl()` matches.
 */
export function buildSeedDmarcAdvice(domain: string, policy: SeedDmarcPolicy): string {
	return `DMARC on ${domain} covers only mail that uses ${domain} itself; it does not stop mail sent from a lookalike domain. ${describeSeedPolicy(domain, policy)}`;
}
