// SPDX-License-Identifier: BUSL-1.1
import { z } from 'zod';
export const policies = {
	'tenant-create-allowed': {
		name: 'Restrict tenant creation',
		field: 'defaultUserRolePermissions.allowedToCreateTenants',
		before: 'true',
		after: 'false',
		impact: 'Non-admin users will lose the ability to create new tenants.',
	},
	'spo-sharing-defaults': {
		name: 'Require authenticated SharePoint sharing',
		field: 'sharingCapability',
		before: 'externalUserAndGuestSharing',
		after: 'externalUserSharingOnly',
		impact: 'Anonymous SharePoint and OneDrive links may stop working across the organisation.',
	},
} as const;
export const policyId = z.enum(['tenant-create-allowed', 'spo-sharing-defaults']);
const actor = z.string().min(1).max(256);
const time = z.number().int().positive().max(8640000000000000);
const approval = z.strictObject({ by: actor, at: time });
export const changeSchema = z
	.strictObject({
		version: z.literal('blackveil-change/v1'),
		id: z.uuid(),
		workspace: actor,
		task: z.string().regex(/^fix\/[a-f0-9-]{36}$/),
		org: z.uuid(),
		client: z.uuid(),
		policy: policyId,
		field: actor,
		before: actor,
		after: actor,
		requested: approval,
		approved: approval.nullable(),
		restoreRequested: approval.nullable(),
		restoreApproved: approval.nullable(),
		declined: approval.nullable(),
		state: z.enum(['requested', 'declined', 'applying', 'uncertain', 'verified', 'drift', 'restoring', 'restored', 'restore-uncertain']),
		checkedAt: time.nullable(),
		verifiedAt: time.nullable(),
		ticket: z.enum(['none', 'pending', 'linked', 'unconfirmed']),
		ticketId: z.number().int().positive().nullable(),
		ticketStatusId: z.number().int().positive().optional(),
		baselineVersion: z
			.string()
			.regex(/^[a-f0-9]{64}$/)
			.optional(),
		appliedVersion: z
			.string()
			.regex(/^[a-f0-9]{64}$/)
			.optional(),
		provider: z.enum(['halo', 'connectwise']).nullable(),
		destination: z
			.string()
			.regex(/^[a-f0-9]{64}$/)
			.nullable(),
	})
	.refine((r) => {
		const p = policies[r.policy];
		return (
			p.before === r.before &&
			p.after === r.after &&
			p.field === r.field &&
			(!r.approved || (r.approved.by !== r.requested.by && r.approved.at >= r.requested.at && r.approved.at - r.requested.at <= 3600000)) &&
			(!r.restoreApproved ||
				(r.restoreRequested &&
					r.restoreRequested.by !== r.restoreApproved.by &&
					r.restoreRequested.at <= r.restoreApproved.at &&
					r.restoreApproved.at - r.restoreRequested.at <= 3600000)) &&
			(r.state !== 'verified' || (r.approved && r.verifiedAt && r.verifiedAt >= r.approved.at && !r.restoreApproved)) &&
			(r.state !== 'restored' || (r.restoreApproved && r.checkedAt && r.checkedAt >= r.restoreApproved.at)) &&
			(r.ticket !== 'linked' || (r.ticketId && r.provider))
		);
	});
export type Change = z.infer<typeof changeSchema>;
export const changeBytes = (change: Change) =>
	new TextEncoder().encode('blackveil-change/v1\n' + JSON.stringify(changeSchema.parse(change)));
