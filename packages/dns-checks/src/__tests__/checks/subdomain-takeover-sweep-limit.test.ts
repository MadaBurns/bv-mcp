// SPDX-License-Identifier: BUSL-1.1

import { describe, it, expect } from 'vitest';
import { checkSubdomainTakeover } from '../../checks/check-subdomain-takeover';
import type { DNSQueryFunction } from '../../types';

const DOMAIN = 'widgets.example';
const NAMES = Array.from({ length: 90 }, (_, i) => `h${i}.${DOMAIN}`);

const notes = <T extends { metadata?: Record<string, unknown> }>(findings: T[]) => findings.filter((f) => f.metadata?.reason === 'names_not_checked');

describe('subdomain takeover sweep', () => {
	it('limits the lookups in flight and checks every name', async () => {
		let active = 0;
		let peak = 0;
		const queryDNS: DNSQueryFunction = async () => {
			peak = Math.max(peak, ++active);
			await new Promise((resolve) => setTimeout(resolve, 1));
			active--;
			return [];
		};
		const result = await checkSubdomainTakeover(DOMAIN, queryDNS, { subdomains: NAMES });
		expect(peak).toBeLessThanOrEqual(6);
		expect(result.partial).toBeUndefined();
		expect(notes(result.findings)).toHaveLength(0);
		expect(result.findings[0].title).toContain('among 90 names');
	});

	it('marks a sweep with unchecked names partial, with one note, without changing the score', async () => {
		const failing = new Set(NAMES.slice(0, 7));
		const queryDNS: DNSQueryFunction = async (name) => {
			if (failing.has(name)) throw new Error('timeout');
			return [];
		};
		const result = await checkSubdomainTakeover(DOMAIN, queryDNS, { subdomains: NAMES });
		expect(result.partial).toBe(true);
		expect(result.score).toBe(100);
		expect(result.checkStatus).toBeUndefined();
		const [note, ...others] = notes(result.findings);
		expect(others).toHaveLength(0);
		expect(note.title).toBe('7 of 90 names were not checked');
		expect(note.metadata?.uncheckedNames).toEqual([...failing]);
		expect(result.findings.some((f) => f.title.includes('among 83 of 90 names'))).toBe(true);
	});

	it('marks the sweep partial when it also found a dangling name', async () => {
		const queryDNS: DNSQueryFunction = async (name, type) => {
			if (name === NAMES[1]) throw new Error('timeout');
			return name === NAMES[0] && type === 'CNAME' ? ['gone.herokuapp.com.'] : [];
		};
		const result = await checkSubdomainTakeover(DOMAIN, queryDNS, { subdomains: NAMES });
		expect(result.findings.some((f) => f.severity === 'high')).toBe(true);
		expect(result.partial).toBe(true);
		expect(notes(result.findings)).toHaveLength(1);
	});
});
