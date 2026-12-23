// SPDX-License-Identifier: BUSL-1.1

/**
 * Which finding changes a cycle comparison must ignore because a check did not
 * complete in one of the two compared scans.
 *
 * A check that timed out or errored contributes no findings, so comparing it with a
 * week in which it ran reports every finding as `lost`, then as `gained` a week later,
 * although the domain never changed. The same failure also moves findings of OTHER
 * checks whose wording or severity rests on it (no MX answer means no "this domain
 * takes no mail" downgrade, for example). {@link DEPENDENCIES} lists those.
 *
 * A dependent check is still measured, so its rule covers only what the missing check
 * can move. A real change elsewhere in the dependent check is reported as usual.
 */

interface Dependency {
	/** Checks whose failure moves findings of `check`. */
	on: readonly string[];
	check: string;
	/**
	 * Title prefixes that come and go with the failure. A severity change is covered as
	 * well, because a dependency can regrade a finding under an unchanged title; an empty
	 * list covers only that. Omitted: the whole check rests on the failed one.
	 */
	titles?: readonly string[];
}

/**
 * `test/tenants/alerts/unmeasured-dependencies.spec.ts` fails single lookups under the real
 * checks, so a reworded title or a new dependency between them shows up there.
 */
const DEPENDENCIES: readonly Dependency[] = [
	// BIMI works only under an enforcing DMARC policy, and its absence is worded by it.
	{ on: ['dmarc'], check: 'bimi' },
	// ~all is judged against the DMARC policy, and so is a shared sending platform.
	{ on: ['dmarc'], check: 'spf', titles: ['SPF soft fail (~all)', 'SPF record configured'] },
	// A DANE pin is only as good as the DNSSEC signature over it.
	{ on: ['dnssec'], check: 'dane' },
	{ on: ['dnssec'], check: 'dane_https' },
	// MTA-STS is judged against the MX hosts, and its absence is reported together with TLS-RPT's.
	{ on: ['mx', 'tlsrpt'], check: 'mta_sts' },
	// An undiscovered DKIM selector is reworded when MX names a provider known to sign.
	{ on: ['mx'], check: 'dkim', titles: ['No DKIM records found', 'DKIM selector not discovered', 'DKIM provider signing unverified'] },
	// scan/provider-inference.ts files this SPF finding from MX and DKIM evidence, and from
	// the SPF findings that the DMARC policy decides.
	{ on: ['mx', 'dkim', 'dmarc'], check: 'spf', titles: ['Outbound email provider inferred'] },
	// scan/cdn-heuristics.ts attributes the web origin from the nameservers.
	{ on: ['ns'], check: 'http_security', titles: ['HTTP origin attributed to'] },
	// scan/mail-applicability.ts regrades these on "takes no mail" (MX) and "sends no mail" (SPF).
	...['dmarc', 'tlsrpt', 'subdomailing'].map((check) => ({ on: ['mx'], check, titles: [] })),
	...['dkim', 'mta_sts'].map((check) => ({ on: ['spf'], check, titles: [] })),
];

/** A finding change, reduced to what decides whether it can be trusted. */
interface FindingChange {
	category: string;
	title: string;
	delta: 'gained' | 'lost' | 'severity_changed';
}

/** True when `change` can be explained by a check that did not complete, so it says nothing about the domain. */
export function restsOnUnmeasuredCheck(change: FindingChange, unmeasured: ReadonlySet<string>): boolean {
	if (unmeasured.has(change.category)) return true;
	return DEPENDENCIES.some(
		({ on, check, titles }) =>
			check === change.category &&
			on.some((category) => unmeasured.has(category)) &&
			(titles === undefined || change.delta === 'severity_changed' || titles.some((prefix) => change.title.startsWith(prefix))),
	);
}
