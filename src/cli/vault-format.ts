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
export const controlSchema = z
	.strictObject({
		source: z.enum(['m365', 'psa', 'remediation']),
		observedAt: timestamp,
		checked: z.number().int().nonnegative(),
		failed: z.number().int().nonnegative(),
		unknown: z.number().int().nonnegative(),
		issues: z.array(z.string().regex(/^[a-zA-Z0-9_.:-]{1,90}$/)).max(12),
		actions: z
			.array(
				z
					.strictObject({
						id: z.uuid(),
						code: z.string().regex(/^[a-zA-Z0-9_.:-]{1,90}$/),
						due: z.iso.date(),
						owner: identity.optional(),
						failedAt: timestamp,
						observedAt: timestamp,
						result: z.enum(['failed', 'unknown', 'clear']),
					})
					.refine((a) => a.result !== 'clear' || a.observedAt > a.failedAt),
			)
			.max(500)
			.optional(),
	})
	.refine((c) => c.failed + c.unknown <= c.checked && c.checked > 0);
export const recordSchema = vaultInput
	.extend({
		control: controlSchema.optional(),
		id: reference,
		format: z.enum(['pdf', 'png', 'txt']),
		size: z.number().int().positive().max(fileLimit),
		sha256: digest,
		submittedBy: identity,
		submittedAt: timestamp,
		decision: decision.nullable(),
		scan: z.strictObject({ result: z.enum(['quarantined', 'infected', 'clean']), at: timestamp, engine: z.string().max(100) }).optional(),
	})
	.refine(
		(r) => !r.decision || (r.decision.by !== r.submittedBy && r.decision.by !== r.subject?.assignedTo && r.decision.at >= r.submittedAt),
	);
export type VaultRecord = z.infer<typeof recordSchema>;
type Correction = NonNullable<NonNullable<VaultRecord['control']>['actions']>[number];
const proofLifetime = 30 * 86400000;

function currentCorrection(action: Correction, record: VaultRecord, through: string) {
	return (
		action.result === 'clear' &&
		action.owner !== record.decision?.by &&
		action.observedAt <= record.submittedAt &&
		Date.parse(through) <= action.observedAt + proofLifetime
	);
}

type Capture = { record: VaultRecord; observedAt: number; accepted: boolean };

// An exact timestamp tie must never hide an unresolved finding. Use the
// immutable record ID only when both observations agree on readiness.
function supersedes(next: Capture, prior: Capture | undefined) {
	if (!prior) return true;
	if (next.record.submittedAt !== prior.record.submittedAt) return next.record.submittedAt > prior.record.submittedAt;
	if (next.observedAt !== prior.observedAt) return next.observedAt > prior.observedAt;
	if (next.accepted !== prior.accepted) return !next.accepted;
	return next.record.id > prior.record.id;
}

/** Keep older findings in the signed history, but gate readiness on the latest capture per scope. */
export function controlReadiness(records: VaultRecord[], now: number, through = new Date(now).toISOString().slice(0, 10)) {
	const latest = new Map<string, Capture>();
	for (const record of records) {
		const c = record.control;
		if (!c) continue;
		const key = JSON.stringify([c.source, record.subject?.kind ?? null, record.subject?.id ?? null]);
		const accepted =
			statusOf(record, now) === 'verified' &&
			!c.failed &&
			!c.unknown &&
			!c.actions?.some((a) => !currentCorrection(a, record, through)) &&
			record.expires >= through &&
			c.observedAt <= record.submittedAt &&
			record.submittedAt <= now &&
			Date.parse(through) <= c.observedAt + proofLifetime;
		const capture = { record, observedAt: c.observedAt, accepted };
		if (supersedes(capture, latest.get(key))) latest.set(key, capture);
	}
	return [...latest.values()].map(({ record: r, accepted: ready }) => ({
		...r.control!, id: r.id, subjectKind: r.subject?.kind ?? null, subjectId: r.subject?.id ?? null, expires: r.expires, status: statusOf(r, now), ready,
	}));
}
/** A reviewed observation proves a source result. The live ledger separately requires acknowledgement. */
export function correctiveActions(records: VaultRecord[], included: Set<string>, now: number, through: string) {
	const history = new Map<string, Capture & { action: Correction }>();
	for (const record of records) {
		for (const action of record.control?.actions ?? []) {
			const accepted =
				currentCorrection(action, record, through) &&
				statusOf(record, now) === 'verified' &&
				record.expires >= through &&
				record.submittedAt <= now &&
				included.has(record.id);
			const capture = { record, action, observedAt: action.observedAt, accepted };
			if (supersedes(capture, history.get(action.id))) history.set(action.id, capture);
		}
	}
	return [...history.values()]
		.map(({ record, action, accepted: verified }) => {
			const status = statusOf(record, now);
			const next =
				action.result === 'failed'
					? 'Correct the source record'
					: action.result === 'unknown'
						? 'Recheck the same source record'
						: verified
							? 'Proof verified. Confirm closure in the workspace'
							: status === 'pending'
								? 'Obtain independent review'
								: status === 'verified' && !included.has(record.id)
									? 'Supply the missing volume'
									: 'Refresh and verify the proof';
			return {
				...action,
				id: 'fix/' + action.id,
				source: record.control!.source,
				record: record.id,
				verified,
				overdue: !verified && action.due < new Date(now).toISOString().slice(0, 10),
				next,
			};
		})
		.sort((a, b) => a.due.localeCompare(b.due) || a.id.localeCompare(b.id));
}
export function statusOf(record: VaultRecord, now: number) {
	if (record.scan?.result !== 'clean') return record.scan?.result ?? 'quarantined';
	if (record.decision?.result === 'rejected') return 'rejected';
	if (record.scan.at > now || (record.decision && record.decision.at > now)) return 'pending';
	if (record.expires < new Date(now).toISOString().slice(0, 10)) return 'expired';
	return record.decision ? 'verified' : 'pending';
}

export const manifestSchema = z.strictObject({
	version: z.enum(['blackveil-vault/v1', 'blackveil-vault/v2']),
	disclosure: z.strictObject({ audience: z.enum(['auditor', 'insurer', 'supplier']), expiresAt: timestamp, shareId: z.uuid() }).optional(),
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
	signature: z.strictObject({ algorithm: z.literal('Ed25519'), keyId: digest, value: z.string().length(88) }).optional(),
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
	const binary = atob(value);
	const bytes = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
	return bytes;
}
export function volumeRecords(manifest: EvidencePack['manifest']) {
	const current = manifest.records.filter((r) =>
		manifest.version === 'blackveil-vault/v1'
			? r.decision?.result === 'verified' && r.expires >= new Date(manifest.generatedAt).toISOString().slice(0, 10)
			: statusOf(r, manifest.generatedAt) === 'verified',
	);
	if (manifest.volumes !== Math.max(1, Math.ceil(current.length / volumeSize)) || manifest.volume > manifest.volumes)
		throw new Error('Invalid volume');
	return current.slice((manifest.volume - 1) * volumeSize, manifest.volume * volumeSize);
}
export function signingBytes(digest: string) {
	return new TextEncoder().encode('blackveil-vault/v2\n' + digest);
}
export async function verifyPack(input: unknown, expected?: string, trustedSpki?: string) {
	const pack = packSchema.parse(input);
	const { manifest, files } = pack;
	if ((expected !== undefined && expected !== pack.digest) || (await manifestDigest(manifest)) !== pack.digest)
		throw new Error('Manifest mismatch');
	const ids = new Set<string>();
	if (manifest.version === 'blackveil-vault/v2') {
		if (!trustedSpki || !pack.signature) throw new Error('Trusted signing key required');
		const der = decodeFile(trustedSpki.trim());
		if ((await hashBytes(der)) !== pack.signature.keyId) throw new Error('Unexpected signing key');
		const key = await crypto.subtle.importKey('spki', der, 'Ed25519', false, ['verify']);
		if (!(await crypto.subtle.verify('Ed25519', key, decodeFile(pack.signature.value), signingBytes(pack.digest))))
			throw new Error('Invalid signature');
	} else if (pack.signature || trustedSpki || manifest.disclosure || manifest.records.some((r) => r.scan))
		throw new Error('Unsigned legacy pack');
	const disclosure = manifest.disclosure;
	if (
		disclosure &&
		(disclosure.expiresAt <= manifest.generatedAt ||
			manifest.review ||
			manifest.records.some(
				(r) =>
					statusOf(r, manifest.generatedAt) !== 'verified' ||
					(disclosure.audience !== 'auditor' &&
						(!manifest.subjectId || r.subject?.kind !== (disclosure.audience === 'insurer' ? 'insurance' : 'supplier'))),
			))
	)
		throw new Error('Invalid external scope');
	for (const r of manifest.records) {
		if (
			ids.has(r.id) ||
			r.month !== manifest.month ||
			(manifest.subjectId !== null && r.subject?.id !== manifest.subjectId) ||
			r.submittedAt > manifest.generatedAt ||
			(r.scan && (r.scan.at < r.submittedAt || r.scan.at > manifest.generatedAt)) ||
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
