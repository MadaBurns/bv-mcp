// SPDX-License-Identifier: BUSL-1.1

import { describe, expect, it } from 'vitest';
import { checkBIMI, checkDMARC, checkSPF, isDmarcRecord } from '../../index';
import { discoverDmarcOrganizationalDomain } from '../../checks/dmarc-utils';
import type { DNSQueryFunction } from '../../types';

function dns(records: Record<string, string[]>): DNSQueryFunction {
	return async (name, type) => (type === 'TXT' ? (records[name] ?? []) : []);
}

describe('DMARC policy record selection (RFC 9989 §§4.7–4.10)', () => {
	it.each(['v=DMARC1', 'V=DMARC1; p=reject', 'v = DMARC1 ; p=quarantine', 'V\t= \tDMARC1\t; p=none'])(
		'accepts the current version in %j',
		(record) => expect(isDmarcRecord(record)).toBe(true),
	);

	it.each([
		'v=dmarc1; p=reject',
		'v=Dmarc1; p=reject',
		'v=DMARC10; p=reject',
		'v=DMARC1x; p=reject',
		'v=DMARC1 p=reject',
		'v=DMARC1: p=reject',
		'p=none; v=DMARC1',
		' v=DMARC1; p=reject',
		'v=\nDMARC1; p=reject',
		'v=DMARC1\u00a0; p=reject',
	])('discards a misplaced, malformed or unsupported version in %j', (record) => {
		expect(isDmarcRecord(record)).toBe(false);
	});

	it('selects only the applicable policy and preserves its evidence', async () => {
		const selected = 'V = DMARC1; p=quarantine';
		const query = dns({ '_dmarc.example.test': ['v=DMARC10; p=none', selected, 'v=dmarc1; p=reject'] });
		const result = await checkDMARC('example.test', query);
		expect(result.metadata).toMatchObject({ dmarcRecord: selected, dmarcPolicy: 'quarantine' });
		expect(result.controlPresent).toBe(true);
	});

	it('does not let an unsupported child prevent discovery of a parent policy', async () => {
		const query = dns({
			'_dmarc.mail.example.test': ['v=DMARC10; p=none'],
			'_dmarc.example.test': ['v = DMARC1; p=reject; sp=quarantine'],
		});
		const result = await checkDMARC('mail.example.test', query);
		expect(result.metadata).toMatchObject({ dmarcInheritedFromParent: true, dmarcSubdomainPolicy: 'quarantine' });
		expect(result.controlPresent).toBe(true);
	});

	it('includes valid spaced tags when identifying conflicting policies', async () => {
		const query = dns({ '_dmarc.example.test': ['v=DMARC1; p=reject', 'v = DMARC1; p=none'] });
		const result = await checkDMARC('example.test', query);
		expect(result.controlPresent).toBe(false);
		expect(result.metadata?.dmarcRecord).toBeUndefined();
		expect(result.findings.some((f) => f.title.startsWith('Multiple DMARC records'))).toBe(true);
	});

	it('applies the same version rules to organizational-domain discovery', async () => {
		const query = dns({
			'_dmarc.mail.example.test': ['v=dmarc1; p=reject; psd=n'],
			'_dmarc.example.test': ['V = DMARC1; p=reject; psd=n'],
		});
		expect(await discoverDmarcOrganizationalDomain('mail.example.test', query)).toBe('example.test');
	});

	it.each([
		{ first: 'v=DMARC1; p=reject', second: 'V = DMARC1; p=none' },
		{ first: 'V = DMARC1; p=none', second: 'v=DMARC1; p=reject' },
	])('rejects multiple applicable policies in every consumer when $first comes first', async ({ first, second }) => {
		const query = dns({
			'example.test': ['v=spf1 ~all'],
			'default._bimi.example.test': ['v=BIMI1; l=https://logo.example.test/logo.svg; a='],
			'_dmarc.example.test': [first, 'v=DMARC10; p=none', second],
		});
		const dmarc = await checkDMARC('example.test', query);
		const spf = await checkSPF('example.test', query);
		const bimi = await checkBIMI('example.test', query);
		expect(dmarc.controlPresent).toBe(false);
		expect(spf.score).toBe(95);
		expect(spf.findings.some((f) => f.title === 'SPF soft fail (~all)')).toBe(true);
		expect(bimi).toMatchObject({ score: 0, recordPresent: true, controlPresent: false });
	});

	it.each([
		{ record: 'v=DMARC10; p=reject', enforcing: false },
		{ record: 'v = DMARC1; p = reject', enforcing: true },
		{ record: 'V=DMARC1; P\t= QUARANTINE', enforcing: true },
		{ record: 'v=DMARC1; p=none; x-p=reject', enforcing: false },
		{ record: 'v=DMARC1; p=reject-foo', enforcing: false },
		{ record: 'V = DMARC1; p=reject', enforcing: true },
	])('uses the selected policy for the BIMI prerequisite in $record', async ({ record, enforcing }) => {
		const query = dns({
			'default._bimi.example.test': ['v=BIMI1; l=https://example.test/logo.svg'],
			'_dmarc.example.test': [record],
		});
		const result = await checkBIMI('example.test', query);
		expect(result.controlPresent).toBe(enforcing);
	});
});
