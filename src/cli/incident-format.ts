// SPDX-License-Identifier: BUSL-1.1
import { rosterAt } from './response-policy';
import { z } from 'zod';
import { baseline, category, responsePolicy, steps, type Policy } from './response-policy';
export const stages = ['acknowledge', 'contain', 'restore', 'verify', 'review', 'closed'] as const;
export const stageSchema = z.enum(stages);
export type Stage = z.infer<typeof stageSchema>;
export const labels: Record<Stage, string> = {
	acknowledge: 'Acknowledge',
	contain: 'Confirm containment',
	restore: 'Record restoration',
	verify: 'Verify recovery',
	review: 'Complete post-incident review',
	closed: 'Closed',
};
export const minutes = baseline;
export const identity = z.string().trim().min(1).max(256);
const time = z.number().int().nonnegative().max(8640000000000000);
const note = z.string().trim().min(3).max(1200);
export const eventSchema = z.strictObject({
	at: time,
	by: identity,
	action: z.enum([...stages, 'assign', 'relapse', 'escalate']),
	note,
	previous: identity.nullable().optional(),
	owner: identity.optional(),
	followUp: note.optional(),
	impact: note.optional(),
	due: z.iso.date().optional(),
	evidence: note.optional(),
});
export const incidentSchema = z.strictObject({
	id: identity,
	workspace: identity,
	eventType: z.string().regex(/^[a-z0-9_]{1,100}$/),
	responder: identity.nullable(),
	opened: time,
	stage: stageSchema,
	due: time.nullable(),
	revision: z.number().int().nonnegative(),
	history: z.array(eventSchema),
	escalated: time.nullable(),
	severity: z.enum(['critical', 'high']).optional(),
	policyRevision: z.number().int().nonnegative().optional(),
	policy: responsePolicy.optional(),
});
export type Incident = z.infer<typeof incidentSchema>;
export function handoff(r: Incident) {
	const p = r.policy;
	if (!p?.handoffMinutes || r.stage !== 'acknowledge' || !r.responder) return null;
	const assignments = r.history.filter((e) => e.action === 'assign');
	const tried = new Set([r.responder, ...assignments.flatMap((e) => [e.previous, e.owner])]);
	const order = rosterAt(p, r.opened);
	const offset = order.indexOf(r.responder) + 1;
	const remaining = [...order.slice(offset), ...order.slice(0, offset)].filter((id) => !tried.has(id));
	return remaining.length ? { at: (assignments.at(-1)?.at ?? r.opened) + p.handoffMinutes * 60000, remaining } : null;
}
export const snapshotSchema = z.strictObject({ version: z.literal(1), at: time, incident: incidentSchema });
export function incidentBytes(s: z.infer<typeof snapshotSchema>) {
	return new TextEncoder().encode('blackveil-incident/v1\n' + JSON.stringify(snapshotSchema.parse(s)));
}
export function playbook(type: string, policy?: Policy) {
	const base = standard(type);
	const overrides = policy?.guides[category(type)];
	if (overrides) for (const step of steps) if (overrides[step]) base[step] = overrides[step];
	return base;
}
export function approvals(r: Incident) {
	const last = r.history.map((e) => e.action).lastIndexOf('restore');
	return {
		restorer: r.history[last]?.by,
		approved: r.history
			.slice(last + 1)
			.filter((e) => e.action === 'verify')
			.map((e) => e.by),
	};
}
function standard(type: string) {
	const common = {
		acknowledge: 'Confirm the affected service, customer impact and incident lead. Preserve a time-stamped copy of the alert.',
		verify:
			'Independently check service availability and the original alert condition. Record the test and evidence reference. Return to containment if symptoms persist.',
		review: 'Document the cause, impact and lessons. Assign a dated preventive action before closure.',
		closed: 'Keep the review with the evidence and track the preventive action to completion.',
	};
	if (['credential_breach', 'lockout_burst', 'm365_drift'].includes(type))
		return {
			...common,
			name: 'Identity compromise',
			contain: 'Preserve sign-in logs. Restrict affected access and revoke suspect sessions through authorised identity controls.',
			restore: 'Restore known-good access, rotate affected credentials and validate MFA with the account owner.',
		};
	if (['bec_tail_signal', 'dmarc_forensic', 'spf_change', 'ct_lookalike'].includes(type))
		return {
			...common,
			name: 'Email and impersonation',
			contain: 'Retain message headers. Pause suspect payments, verify by phone and isolate affected mail flow.',
			restore: 'Remove unauthorised forwarding and verify sender settings and delivery with an independent mailbox.',
		};
	return {
		...common,
		name: 'Service disruption',
		contain: 'Identify affected systems, preserve logs and isolate the affected component with service owner approval.',
		restore: 'Use a known-good configuration or backup. Record the change reference and test a customer workflow.',
	};
}
export function responseMetrics(r: Incident) {
	const ack = r.history.find((e) => e.action === 'acknowledge');
	const restored = r.history.filter((e) => e.action === 'restore').at(-1);
	return {
		ackMinutes: ack ? Math.floor((ack.at - r.opened) / 60000) : null,
		recoveryMinutes: restored && ['verify', 'review', 'closed'].includes(r.stage) ? Math.floor((restored.at - r.opened) / 60000) : null,
	};
}
