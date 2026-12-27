// SPDX-License-Identifier: BUSL-1.1

import { z } from 'zod';
import { accountabilitySchema, taskSignal, emptyAccountability, type Accountability } from './accountability';

export const kinds = {
	insurance: 'Insurance renewal',
	supplier: 'Supplier reassessment',
	remediation: 'Remediation',
	signoff: 'Management sign-off',
};
export type Deadline = { id: string; kind: keyof typeof kinds; title: string; owner: string; due: string | null };

export function agenda(events: Deadline[], now: number) {
	const today = Math.floor(now / 86400000);
	return events
		.map((event) => {
			const days = event.due ? Date.parse(event.due) / 86400000 - today : null;
			const label = days === null ? 'No date' : days < 0 ? -days + 'd overdue' : days === 0 ? 'Today' : 'In ' + days + 'd';
			return { ...event, days, label };
		})
		.sort((a, b) => (a.days ?? Infinity) - (b.days ?? Infinity) || a.id.localeCompare(b.id));
}

function escapeField(value: string) {
	return value.replace(/[\r\n\t]+/g, ' ').replace(/[\\,;]/g, '\\$&');
}
function fold(line: string) {
	const encoder = new TextEncoder();
	let size = 0;
	let result = '';
	for (const char of line) {
		const length = encoder.encode(char).length;
		if (size + length > 75) {
			result += '\r\n ';
			size = 1;
		}
		size += length;
		result += char;
	}
	return result;
}
export function calendarFile(events: Deadline[], now: number) {
	const stamp = new Date(now)
		.toISOString()
		.replace(/[-:]/g, '')
		.replace(/\.\d+Z$/, 'Z');
	const lines = ['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//Blackveil//Renewals v1//EN'];
	for (const item of agenda(events, now)) {
		if (!item.due) continue;
		const summary = escapeField(kinds[item.kind] + ' - ' + item.title);
		lines.push(
			'BEGIN:VEVENT',
			'UID:' + encodeURIComponent(item.id) + '@renewals.blackveil',
			'DTSTAMP:' + stamp,
			'DTSTART;VALUE=DATE:' + item.due.replace(/-/g, ''),
			'SUMMARY:' + summary,
			'DESCRIPTION:Owner - ' + escapeField(item.owner || 'Unassigned'),
		);
		for (const days of [30, 7, 1]) {
			lines.push('BEGIN:VALARM', 'ACTION:DISPLAY', 'TRIGGER:-P' + days + 'D', 'DESCRIPTION:' + summary, 'END:VALARM');
		}
		lines.push('END:VEVENT');
	}
	return [...lines, 'END:VCALENDAR'].map(fold).join('\r\n') + '\r\n';
}

export const calendarSchema = z
	.object({
		accountability: accountabilitySchema.optional(),
		version: z.literal('blackveil-renewals/v1'),
		events: z
			.array(
				z.object({
					id: z.string().trim().min(1).max(512),
					kind: z.enum(['insurance', 'supplier', 'remediation', 'signoff']),
					title: z.string().trim().min(1).max(1024),
					owner: z.string().max(512),
					due: z.iso.date().nullable(),
				}),
			)
			.max(5000),
	})
	.refine(({ events }) => new Set(events.map((item) => item.id)).size === events.length);

export function reminderAgenda(events: Deadline[], now: number, record: Accountability = emptyAccountability()) {
	const active = new Map(record.tasks.filter((t) => t.endedAt === null).map((t) => [t.id, t]));
	const managementEscalations: string[] = [];
	const reminders = agenda(events, now).flatMap((item) => {
		const task = active.get(item.id);
		const signal = taskSignal(item.days, task, record.policy, now);
		if (signal.escalate) managementEscalations.push(item.id);
		if (!signal.remind) return [];
		return [{ ...item, ...(task ? { assignee: task.assignee, ackAt: task.ackAt, acknowledgementOverdue: signal.missed } : {}) }];
	});
	return { asOf: new Date(now).toISOString().slice(0, 10), reminders, managementEscalations };
}
