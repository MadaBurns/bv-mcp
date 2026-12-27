// SPDX-License-Identifier: BUSL-1.1

import { z } from 'zod';

export const fileLimit = 2 * 1024 * 1024;
export const volumeSize = 4;
const identity = z.string().trim().min(1).max(256);
const timestamp = z.number().int().nonnegative().max(8640000000000000);
const digest = z.string().regex(/^[a-f0-9]{64}$/);
export const monthSchema = z.string().regex(/^[1-9]\d{3}-(0[1-9]|1[0-2])$/);
export const reference = z.string().regex(/^EV-[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/);
export const vaultInput = z.strictObject({
	month: monthSchema,
	expires: z.iso.date(),
	label: z.string().trim().min(1).max(120),
	subject: z
		.strictObject({ kind: z.enum(['insurance', 'supplier']), id: identity, title: identity, assignedTo: identity.nullable() })
		.nullable(),
});
const decision = z.strictObject({
	by: identity,
	at: timestamp,
	note: z.string().trim().min(1).max(300),
	result: z.enum(['verified', 'rejected']),
});
export const recordSchema = vaultInput
	.extend({
		id: reference,
		format: z.enum(['pdf', 'png', 'txt']),
		size: z.number().int().positive().max(fileLimit),
		sha256: digest,
		submittedBy: identity,
		submittedAt: timestamp,
		decision: decision.nullable(),
	})
	.refine(
		(r) => !r.decision || (r.decision.by !== r.submittedBy && r.decision.by !== r.subject?.assignedTo && r.decision.at >= r.submittedAt),
	);
export type VaultRecord = z.infer<typeof recordSchema>;
export function statusOf(record: VaultRecord, now: number) {
	if (record.decision?.result === 'rejected') return 'rejected';
	if (record.expires < new Date(now).toISOString().slice(0, 10)) return 'expired';
	return record.decision ? 'verified' : 'pending';
}

export const manifestSchema = z.strictObject({
	version: z.literal('blackveil-vault/v1'),
	tenantId: identity,
	month: monthSchema,
	subjectId: identity.nullable(),
	generatedAt: timestamp,
	generatedBy: identity,
	volume: z.number().int().positive(),
	volumes: z.number().int().positive(),
	review: z.strictObject({ savedAt: timestamp, approvedBy: identity.nullable(), approvedAt: timestamp.nullable() }).nullable(),
	records: z.array(recordSchema).min(1).max(200),
});
const packSchema = z.strictObject({
	manifest: manifestSchema,
	digest,
	files: z.array(z.strictObject({ id: reference, base64: z.string().max(2796204) })).max(volumeSize),
});
export type EvidencePack = z.infer<typeof packSchema>;

export async function hashBytes(bytes: Uint8Array) {
	const value = await crypto.subtle.digest('SHA-256', new Uint8Array(bytes));
	return Array.from(new Uint8Array(value), (n) => n.toString(16).padStart(2, '0')).join('');
}
export function manifestDigest(manifest: EvidencePack['manifest']) {
	return hashBytes(new TextEncoder().encode(JSON.stringify(manifestSchema.parse(manifest))));
}
export function decodeFile(value: string) {
	return Uint8Array.from(atob(value), (c) => c.charCodeAt(0));
}
export function volumeRecords(manifest: EvidencePack['manifest']) {
	const current = manifest.records.filter((r) => statusOf(r, manifest.generatedAt) === 'verified');
	if (manifest.volumes !== Math.max(1, Math.ceil(current.length / volumeSize)) || manifest.volume > manifest.volumes)
		throw new Error('Invalid volume');
	return current.slice((manifest.volume - 1) * volumeSize, manifest.volume * volumeSize);
}
export async function verifyPack(input: unknown, expected?: string) {
	const pack = packSchema.parse(input);
	const { manifest, files } = pack;
	if ((expected !== undefined && expected !== pack.digest) || (await manifestDigest(manifest)) !== pack.digest)
		throw new Error('Manifest mismatch');
	const ids = new Set<string>();
	for (const r of manifest.records) {
		if (
			ids.has(r.id) ||
			r.month !== manifest.month ||
			(manifest.subjectId !== null && r.subject?.id !== manifest.subjectId) ||
			r.submittedAt > manifest.generatedAt ||
			(r.decision && r.decision.at > manifest.generatedAt)
		)
			throw new Error('Invalid evidence scope');
		ids.add(r.id);
	}
	const records = volumeRecords(manifest);
	if (files.length !== records.length) throw new Error('Missing attachment');
	for (const [index, r] of records.entries()) {
		const file = files[index];
		if (!file || file.id !== r.id) throw new Error('Wrong attachment');
		const bytes = decodeFile(file.base64);
		if (bytes.length !== r.size || (await hashBytes(bytes)) !== r.sha256) throw new Error('Attachment mismatch');
	}
	return pack;
}
