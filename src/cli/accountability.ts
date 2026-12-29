// SPDX-License-Identifier: BUSL-1.1

import { z } from 'zod';

const stamp = z.number().int().min(0).max(8640000000000000);
export const policySchema = z.object({
	leadDays: z.number().int().min(0).max(90),
	overdueDays: z.number().int().min(1).max(30),
	ackDays: z.number().int().min(1).max(30),
});
export const defaultPolicy = { leadDays: 30, overdueDays: 1, ackDays: 3 };
export const evidenceRef = z
	.string()
	.trim()
	.regex(/^[a-z0-9][a-z0-9_./-]{0,79}$/i)
	.refine((v) => !v.includes('..') && !v.includes('//'));
const identity = z.string().min(1).max(256);
export const taskSchema = z
	.object({
		id: z.string().min(1).max(512),
		kind: z.enum(['insurance', 'supplier', 'remediation', 'signoff']),
		title: z.string().min(1).max(1024),
		due: z.iso.date().nullable(),
		assignee: identity,
		assignedBy: identity,
		assignedAt: stamp,
		ackAt: stamp.nullable(),
		completedAt: stamp.nullable(),
		evidence: evidenceRef.nullable(),
		endedAt: stamp.nullable(),
		corrective: z
			.object({
				source: z.enum(['m365', 'psa', 'remediation']),
				subject: z.string().max(256),
				key: z.string().regex(/^[a-f0-9]{64}$/),
				code: z.string().min(1).max(90),
				failedAt: stamp,
				state: z.enum(['failed', 'unknown', 'clear']),
			})
			.optional(),
	})
	.refine(
		(t) =>
			(t.ackAt === null || t.ackAt >= t.assignedAt) &&
			(t.completedAt === null ? t.evidence === null : t.evidence !== null && t.ackAt !== null && t.completedAt >= t.ackAt),
	);
export const accountabilitySchema = z.object({ policy: policySchema, tasks: z.array(taskSchema).max(1000) });
export type Accountability = z.infer<typeof accountabilitySchema>;
export type Task = z.infer<typeof taskSchema>;
export function emptyAccountability(): Accountability {
	return { policy: { ...defaultPolicy }, tasks: [] };
}
export function forReview(data: Accountability, month: string): Accountability {
	return {
		policy: data.policy,
		tasks: data.tasks.filter((t) => {
			const at = t.completedAt ?? t.endedAt;
			return at === null || new Date(at).toISOString().slice(0, 7) === month;
		}),
	};
}
export function taskSignal(days: number | null, task: Task | undefined, policy: Accountability['policy'], now: number) {
	const pending = !!task && task.ackAt === null;
	const missed = pending && now >= task.assignedAt + policy.ackDays * 86400000;
	const overdue = days !== null && days <= -policy.overdueDays;
	return { remind: pending || days === null || days <= policy.leadDays, escalate: missed || overdue, missed };
}
