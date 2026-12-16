// SPDX-License-Identifier: BUSL-1.1

import { queryDnsRecordsWithRcode, queryTxtRecordsWithRcode, type DnsRecordsOutcome, type QueryDnsOptions } from './dns';

// A series of individually bounded TXT requests can still outrun the 28s
// tool deadline. Leave time for returning the observations already collected.
const ASN_DNS_BUDGET_MS = 12_000;

/** DNS operations that share one caller's enrichment deadline. */
export interface AsnDns {
	signal: AbortSignal;
	query: <T>(lookup: (options: QueryDnsOptions) => Promise<T>) => Promise<T>;
	addresses: (name: string) => Promise<DnsRecordsOutcome>;
	txt: (name: string) => Promise<DnsRecordsOutcome>;
}

// Stop waiting immediately even during retry backoff or while joining a
// pending cache entry. A shared query stays under its original owner's control.
function waitForAnswer<T>(query: Promise<T>, signal: AbortSignal): Promise<T> {
	return new Promise((resolve, reject) => {
		const abort = () => reject(signal.reason);
		if (signal.aborted) abort();
		else signal.addEventListener('abort', abort, { once: true });
		query.then(resolve, reject).finally(() => signal.removeEventListener('abort', abort));
	});
}

/** One deadline across all addresses, retries and secondary confirmations. */
export async function withAsnDnsBudget<T>(options: QueryDnsOptions | undefined, run: (dns: AsnDns) => Promise<T>): Promise<T> {
	const deadline = new AbortController();
	const timer = setTimeout(() => deadline.abort(new DOMException('ASN lookup timed out', 'TimeoutError')), ASN_DNS_BUDGET_MS);
	const signal = options?.signal ? AbortSignal.any([options.signal, deadline.signal]) : deadline.signal;
	const bounded = { ...options, signal };
	const query = <R>(lookup: (opts: QueryDnsOptions) => Promise<R>) =>
		signal.aborted ? Promise.reject<R>(signal.reason) : waitForAnswer(lookup(bounded), signal);
	try {
		return await run({
			signal,
			query,
			addresses: (name) => query((opts) => queryDnsRecordsWithRcode(name, 'A', opts)),
			txt: (name) => query((opts) => queryTxtRecordsWithRcode(name, opts)),
		});
	} finally {
		clearTimeout(timer);
	}
}
