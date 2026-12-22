// SPDX-License-Identifier: BUSL-1.1

/** A zone can publish thousands of MX records; each one costs DNS lookups, so the per-host probes are capped and the cut is disclosed. */
import { describe, expect, it, vi } from 'vitest';
import { checkDANE } from '../../checks/check-dane';
import { checkMX } from '../../checks/check-mx';
import { MAX_MX_HOSTS_PROBED } from '../../checks/mx-analysis';
import type { DNSQueryFunction } from '../../types';

/** `count` MX hosts, published worst priority first; every host resolves and none has TLSA. */
function zone(count: number) {
	const mx = Array.from({ length: count }, (_, i) => `${count - i} mx${count - i}.example.net.`);
	return vi.fn(async (_name: string, type: string) => (type === 'MX' ? mx : type === 'A' ? ['192.0.2.1'] : [])) as unknown as DNSQueryFunction &
		ReturnType<typeof vi.fn>;
}

const probed = (query: ReturnType<typeof vi.fn>, type: string) => query.mock.calls.filter((call) => call[1] === type).map((call) => call[0]);

describe.each([
	['checkMX', checkMX, 'A', 'mx1.example.net'],
	['checkDANE', checkDANE, 'TLSA', '_25._tcp.mx1.example.net'],
] as const)('%s mail host cap', (_label, check, type, firstName) => {
	it('probes at most the cap and says the result is partial', async () => {
		const query = zone(3000);
		const result = await check('example.com', query);
		expect(probed(query, type)).toHaveLength(MAX_MX_HOSTS_PROBED);
		expect(probed(query, type)).toContain(firstName);
		expect(result.partial).toBe(true);
		const note = result.findings.find((f) => f.title === 'Mail hosts only partly checked');
		expect(note?.severity).toBe('info');
		expect(note?.metadata).toMatchObject({ mailHostCount: 3000, mailHostsProbed: MAX_MX_HOSTS_PROBED });
	});

	it('leaves a zone at the cap unchanged', async () => {
		const query = zone(MAX_MX_HOSTS_PROBED);
		const result = await check('example.com', query);
		expect(probed(query, type)).toHaveLength(MAX_MX_HOSTS_PROBED);
		expect(result.partial).toBeUndefined();
		expect(result.findings.some((f) => f.title === 'Mail hosts only partly checked')).toBe(false);
	});
});
