// SPDX-License-Identifier: BUSL-1.1
import { z } from 'zod';
export const nativeChannels = ['slack', 'teams', 'sms'] as const;
export const channelNames = { slack: 'Slack', teams: 'Microsoft Teams', sms: 'SMS' };
export type Channel = (typeof nativeChannels)[number];
export const steps = ['acknowledge', 'contain', 'restore', 'verify', 'review'] as const;
export const categories = ['identity', 'email', 'service'] as const;
export const categoryNames = { identity: 'Identity compromise', email: 'Email and impersonation', service: 'Service disruption' };
export function category(type: string) {
	if (['credential_breach', 'lockout_burst', 'm365_drift'].includes(type)) return 'identity';
	if (['bec_tail_signal', 'dmarc_forensic', 'spf_change', 'ct_lookalike'].includes(type)) return 'email';
	return 'service';
}
const member = z
	.string()
	.min(1)
	.max(256)
	.regex(/^[^\s\p{Cc}\p{Cf}]+$/u);
const roster = z
	.array(member)
	.max(10)
	.refine((ids) => new Set(ids).size === ids.length, 'Choose each member once.');
const targets = z.record(z.enum(steps), z.number().int().min(5).max(43200));
const guide = z.record(
	z.enum(steps),
	z
		.string()
		.trim()
		.max(800)
		.refine((t) => !/[\p{Cf}]/u.test(t)),
);
export const responsePolicy = z
	.strictObject({
		version: z.literal(1),
		team: roster,
		rotation: z.enum(['priority', 'weekly']),
		includeHigh: z.boolean(),
		critical: targets,
		high: targets,
		escalateTo: roster,
		repeatMinutes: z.number().int().min(15).max(10080),
		email: z.boolean(),
		webhook: z.boolean(),
		slack: z.boolean().optional(),
		teams: z.boolean().optional(),
		sms: z.boolean().optional(),
		handoffMinutes: z.union([z.literal(0), z.number().int().min(5).max(1440)]).optional(),
		notifyAssignment: z.boolean(),
		notifyApproval: z.boolean(),
		notifyOverdue: z.boolean(),
		approvers: roster,
		required: z.union([z.literal(1), z.literal(2)]),
		independent: z.boolean(),
		evidence: z.boolean(),
		guides: z.record(z.enum(categories), guide),
	})
	.refine(
		(p) => !p.approvers.length || p.approvers.length >= p.required + Number(p.independent),
		'Add enough approvers for the required signatures and any independent check.',
	);
export type Policy = z.infer<typeof responsePolicy>;
export const baseline = { acknowledge: 15, contain: 60, restore: 240, verify: 1440, review: 10080 };
export function defaults(): Policy {
	const blank = () => ({ acknowledge: '', contain: '', restore: '', verify: '', review: '' });
	return {
		version: 1,
		team: [],
		rotation: 'priority',
		includeHigh: false,
		critical: { ...baseline },
		high: { acknowledge: 60, contain: 240, restore: 480, verify: 2880, review: 10080 },
		escalateTo: [],
		repeatMinutes: 1440,
		email: true,
		webhook: false,
		slack: false,
		teams: false,
		sms: false,
		handoffMinutes: 5,
		notifyAssignment: true,
		notifyApproval: true,
		notifyOverdue: true,
		approvers: [],
		required: 1,
		independent: false,
		evidence: false,
		guides: { identity: blank(), email: blank(), service: blank() },
	};
}
export function rosterAt(p: Policy, at: number) {
	const start = p.rotation === 'weekly' && p.team.length ? Math.floor((at + 259200000) / 604800000) % p.team.length : 0;
	return [...p.team.slice(start), ...p.team.slice(0, start)];
}
export function simulate(p: Policy, at: number, severity: 'critical' | 'high') {
	return {
		severity,
		admitted: severity === 'critical' || p.includeHigh,
		order: rosterAt(p, at),
		ackBy: new Date(at + p[severity].acknowledge * 60000).toISOString(),
		targets: p[severity],
		escalateTo: p.escalateTo,
		repeatMinutes: p.repeatMinutes,
		channels: ['in-app', ...(p.email ? ['email'] : []), ...(p.webhook ? ['webhook'] : []), ...nativeChannels.filter((c) => p[c])],
		unanswered:
			p.handoffMinutes && (severity === 'critical' || p.includeHigh)
				? rosterAt(p, at)
						.slice(1)
						.map((recipient, index) => ({ recipient, afterMinutes: (index + 1) * p.handoffMinutes! }))
				: [],
		required: p.required,
		independent: p.independent,
		evidence: p.evidence,
	};
}
