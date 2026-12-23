// SPDX-License-Identifier: BUSL-1.1

/**
 * A shared in-flight ceiling for a check that fans out many lookups. A permit is handed straight to
 * the next waiter on release (rather than decremented and re-acquired), so the ceiling can never be
 * overshot by a caller that slips in between the release and the waiter resuming.
 */
export function createGate(limit: number): <T>(task: () => Promise<T>) => Promise<T> {
	let active = 0;
	const waiting: Array<() => void> = [];

	return async (task) => {
		if (active < limit) {
			active++;
		} else {
			await new Promise<void>((resolve) => waiting.push(resolve));
		}
		try {
			return await task();
		} finally {
			const next = waiting.shift();
			if (next) next();
			else active--;
		}
	};
}
