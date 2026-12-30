// SPDX-License-Identifier: BUSL-1.1

/**
 * An include or redirect whose lookup did not complete leaves the record partly checked. The
 * domain's own record was read, so its score stands; `partial` says the result is not complete
 * and keeps a passing fault out of the cache.
 */

import { describe, it, expect } from 'vitest';
import { checkSPF } from '../../checks/check-spf';
import type { DNSQueryFunction } from '../../types';

const HOME = 'example.com';
const SENDER = 's1.example';

type Answer = string[] | 'THROWS' | 'SERVFAIL';

function dns(zone: Record<string, Answer>): DNSQueryFunction {
	const all: Record<string, Answer> = { [`_dmarc.${HOME}`]: ['v=DMARC1; p=reject'], ...zone };
	const read = (name: string, type: string): Answer => (type === 'TXT' ? (all[name] ?? []) : []);
	const query: DNSQueryFunction = async (name, type) => {
		const answer = read(name, type);
		if (answer === 'THROWS') throw new Error('timeout');
		return answer === 'SERVFAIL' ? [] : answer;
	};
	query.withRcode = async (name, type) => {
		const answer = read(name, type);
		if (answer === 'THROWS') throw new Error('timeout');
		return answer === 'SERVFAIL' ? { records: [], rcode: 2 } : { records: answer, rcode: 0 };
	};
	return query;
}

const check = (record: string, sender: Answer) => checkSPF(HOME, dns({ [HOME]: [record], [SENDER]: sender }));

describe('checkSPF with an include that could not be read', () => {
	it.each<[string, string, Answer, number]>([
		['an include, lookup throws', `v=spf1 include:${SENDER} -all`, 'THROWS', 100],
		['an include, SERVFAIL', `v=spf1 include:${SENDER} -all`, 'SERVFAIL', 100],
		['a redirect, SERVFAIL', `v=spf1 redirect=${SENDER}`, 'SERVFAIL', 100],
		['beside another finding', `v=spf1 include:${SENDER} ~all`, 'THROWS', 95],
		['beside a fault of its own', `v=spf1 include:${SENDER} +all`, 'THROWS', 60],
	])('is partial, names the target and keeps the score: %s', async (_label, record, sender, score) => {
		const result = await check(record, sender);
		expect(result.partial).toBe(true);
		expect(result.metadata?.unreadableTargets).toEqual([SENDER]);
		expect(result.score).toBe(score);
		expect(result.checkStatus).toBeUndefined();
		expect(result.verdict).not.toBe('not_assessed');
	});

	it.each<[string, Answer]>([
		['one that was read', ['v=spf1 ip4:192.0.2.1 -all']],
		['one that publishes no record', []],
	])('is complete with %s', async (_label, sender) => {
		const result = await check(`v=spf1 include:${SENDER} -all`, sender);
		expect(result.partial).toBeUndefined();
		expect(result.metadata).not.toHaveProperty('unreadableTargets');
		expect(result.score).toBe(100);
	});
});
