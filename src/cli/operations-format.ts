// SPDX-License-Identifier: BUSL-1.1
import { z } from 'zod';
const count = z.number().int().nonnegative();
const timestamp = count.max(8_640_000_000_000_000); // JavaScript Date upper bound in milliseconds
export const scenarioSchema = z.strictObject({
	currency: z.enum(['NZD', 'AUD', 'USD', 'GBP', 'EUR']),
	hourly: count.min(1).max(1000000000),
	hours: count.min(1).max(720),
	recovery: count.max(100000000000),
});
export type Scenario = z.infer<typeof scenarioSchema>;
export const exposure = (s: Scenario) => s.hourly * s.hours + s.recovery;
export const names = { m365: 'Microsoft 365', psa: 'Service desk', remediation: 'Remediation' };
export const operationsSchema = z.strictObject({
	version: z.literal(1),
	workspace: z.string().min(1).max(256),
	at: timestamp,
	incidents: z.strictObject({ active: count, overdue: count, reviews: count, unassigned: count }).nullable().optional(),
	controls: z
		.array(
			z.strictObject({
				source: z.enum(['m365', 'psa', 'remediation']),
				checked: count,
				failed: count,
				unknown: count,
				observed: timestamp.nullable(),
				current: z.boolean(),
				proof: z.boolean(),
				unresolved: count,
			}),
		)
		.max(3)
		.nullable(),
	changes: z.strictObject({ requests: count, rollbacks: count, exceptions: count, tickets: count, expired: count }).nullable(),
	calendar: z
		.strictObject({
			overdue: count,
			unassigned: count,
			suppliers: count,
			insurance: count,
			covered: count.nullable(),
			next: z.iso.date().nullable(),
			signoffs: count,
		})
		.nullable(),
	work: z.strictObject({ open: count, overdue: count }).nullable(),
	vendors: z.strictObject({ total: count, elevated: count, watch: count }).nullable(),
	drafts: z
		.array(z.strictObject({ name: z.enum(['AIG', 'Chubb']), answered: count, total: count, at: timestamp }))
		.max(2)
		.nullable(),
	scenario: scenarioSchema.extend({ updated: timestamp }).nullable(),
	review: z
		.strictObject({
			month: z.string().regex(/^[0-9]{4}-(0[1-9]|1[012])$/),
			recorded: count,
			days: count,
			score: z.number().nullable(),
			scoreChange: z.number().nullable(),
			open: count.nullable(),
			fixes: count.nullable(),
			status: z.enum(['Signed', 'Awaiting sign-off', 'Unarchived', 'Archive unavailable']),
		})
		.nullable(),
});
export type Operations = z.infer<typeof operationsSchema>;
export function operationsBytes(snapshot: Operations) {
	return new TextEncoder().encode('blackveil-operations/v1\n' + JSON.stringify(operationsSchema.parse(snapshot)));
}
export function priorities(s: Operations) {
	const rows: { label: string; value: number; target: string }[] = [];
	function add(label: string, value: number | undefined, target: string) {
		if (value) rows.push({ label, value, target });
	}
	const changes = s.changes,
		calendar = s.calendar;
	add('Overdue incident stages', s.incidents?.overdue, 'alerts/incidents');
	add('Incidents without a responder', s.incidents?.unassigned, 'alerts/incidents');
	add('Change exceptions', changes?.exceptions, '#changes');
	add('Rollback requests', changes?.rollbacks, '#changes');
	add(
		'Failed checks at last observation',
		s.controls?.reduce((n, r) => n + r.failed, 0),
		'#vault',
	);
	add('Overdue remediation', (calendar?.overdue ?? 0) + (s.work?.overdue ?? 0), '#renewals');
	add('Fix requests', changes?.requests, '#changes');
	add('Expired requests', changes?.expired, '#changes');
	add('Tickets awaiting sync', changes?.tickets, '#changes');
	add('Unassigned corrective tasks', calendar?.unassigned, '#renewals');
	add('Reviews awaiting sign-off', calendar?.signoffs, '#monthly-review');
	add('Elevated supplier risks', s.vendors?.elevated, 'risk/vendors');
	add('Renewals missing verified evidence', calendar?.covered != null ? calendar.insurance - calendar.covered : 0, '#renewals');
	return rows;
}
