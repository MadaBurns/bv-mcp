// SPDX-License-Identifier: BUSL-1.1

/**
 * Why messages of a queue failed. A `queue_batch` row carries one count per cause, and the operator alert keeps a
 * repeat cooldown per queue and cause. The position in this list is the position in the row: only ever append, and
 * keep at most 17 (Analytics Engine takes 20 numbers a row and 3 are in use). Every cause adds one possible alert a
 * day for each queue that can report it.
 */
const WATCH_NOTICE_FAULTS = [
	/** Our receiver's binding or key is missing or too weak. */
	'receiver_not_configured',
	/** The signature for a customer's address could not be made. */
	'signing_failed',
	/** Our receiver does not answer, throttles or answers 5xx. */
	'receiver_outage',
	/** Our receiver refuses the route, the method or the payload. */
	'receiver_refused',
	/** The payload we made does not pass our own validation or size limit. */
	'payload_rejected',
	/** Our database or code failed around the delivery. */
	'notice_step_failed',
] as const;

export const QUEUE_FAILURE_CAUSES = [...WATCH_NOTICE_FAULTS, 'binding_missing', 'unreadable_message', 'tenant_lookup_failed'] as const;

/** A brand-watch notice that failed through a fault on our side. */
export type WatchNoticeFault = (typeof WATCH_NOTICE_FAULTS)[number];
export type QueueFailureCause = (typeof QUEUE_FAILURE_CAUSES)[number];
export type QueueFailureCauseCounts = Partial<Record<QueueFailureCause, number>>;
