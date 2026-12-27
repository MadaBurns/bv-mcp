// SPDX-License-Identifier: BUSL-1.1
import { expect, it } from 'vitest';
import { renderOperations } from '../src/cli/operations';
import { operationsSchema, type Operations } from '../src/cli/operations-format';

const control = { source: 'psa' as const, checked: 1, failed: 0, unknown: 0, observed: 0, current: false, proof: false, unresolved: 0 };
const draft = { name: 'AIG' as const, answered: 1, total: 2, at: 0 };
const scenario = { currency: 'NZD' as const, hourly: 1, hours: 1, recovery: 0, updated: 0 };
const snapshot: Operations = {
	version: 1,
	workspace: 'example.test',
	at: Date.UTC(2026, 0, 1),
	controls: [control],
	changes: null,
	calendar: null,
	work: null,
	vendors: null,
	drafts: [draft],
	scenario,
	review: null,
};

it('distinguishes an observation at the Unix epoch from a missing observation', () => {
	const report = { ...snapshot, drafts: null, scenario: null };
	expect(renderOperations(report, false)).toContain('1970-01-01 00:00 UTC');
	expect(renderOperations({ ...report, controls: [{ ...control, observed: null }] }, false)).toContain('No observation');
});

const latest = 8_640_000_000_000_000;
it('renders the last valid JavaScript date with minutes intact', () => {
	const report = operationsSchema.parse({ ...snapshot, at: latest });
	expect(renderOperations(report, false)).toContain('+275760-09-13 00:00 UTC');
});

it.each([
	{ at: latest + 1 },
	{ controls: [{ ...control, observed: latest + 1 }] },
	{ drafts: [{ ...draft, at: latest + 1 }] },
	{ scenario: { ...scenario, updated: latest + 1 } },
])('rejects unrenderable timestamps in %j', (fields) => {
	expect(operationsSchema.safeParse({ ...snapshot, ...fields }).success).toBe(false);
});
