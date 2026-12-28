// SPDX-License-Identifier: BUSL-1.1
/**
 * Shared bv-ct-index data shapes (US-12 contract v2, "Data model" and "Read seam").
 *
 * The tailer, indexer/compactor and query API are built in parallel against these. Changing one is a
 * contract change.
 */

// key = reversed labels joined by '\x01', e.g. 'nz\x01govt\x01dia\x01www' — every domain/suffix is a contiguous key range
export interface NameObservation {
	key: string;
	name: string;
	apex: string;
	/** Epoch seconds: the EARLIEST notBefore of any certificate seen for this name. */
	firstSeen: number;
	notAfter: number /* epoch s, max seen */;
	/**
	 * Epoch seconds: the LATEST notBefore of any certificate seen for this name, so a re-issue shows even when the
	 * first certificate is years old. Written only while the LAST_ISSUED switch is on (Env), so absent on rows written
	 * before that or while it was off, and on rows whose queued value the indexer refused; never backfilled. An absent
	 * value is "not assessed", never "equal to firstSeen" and never "not re-issued". After such a row merges with a
	 * newer one it holds the latest of the certificates seen while recording was on: a lower bound.
	 */
	lastIssued?: number;
	issuer: string;
	wildcard: boolean;
	/**
	 * Epoch seconds of the EARLIEST CT log entry seen for this name (min across logs and certificates),
	 * from the log leaf's own timestamp. Absent on rows written before the tailer captured it.
	 *
	 * THIS, never notBefore, is the sound basis for issuance-timing correlation. notBefore is set by the
	 * issuing CA and every CA backdates differently (Let's Encrypt about an hour, some a full day, some
	 * pin to midnight UTC), so comparing it across two CAs reads two clocks with two offsets: it invents
	 * bursts that never happened and flattens ones that did. A measured case had four certificates issued
	 * inside 21 minutes by log time stretch to 70 minutes by notBefore, and one notBefore predated the
	 * registration of the domain it covered by 56 minutes. The log entry is a fact; notBefore is a CA's opinion.
	 */
	loggedAt?: number;
	/** The certificate details of the certificate this row's notAfter and issuer came from; absent on rows written before them. */
	details?: CertDetails;
}
/** What the scanners show about a certificate beyond its names and dates (same vocabulary as @blackveil/dns-checks CertMetadata). */
export interface CertDetails {
	notBefore: number /* epoch s, of this certificate */;
	serial: string /* lowercase hex */;
	keyType: 'rsa' | 'ec' | 'unknown';
	keyBits: number | null;
	sigAlg: string;
	sanCount: number;
}
export interface SiblingObservation {
	key: string /* 's\x00' + reversed(apex) + '\x00' + sibling */;
	apex: string;
	sibling: string;
	firstSeen: number;
	notAfter: number;
	/**
	 * Distinct registrable apexes on the certificate that linked this pair, minimised across the
	 * certificates that link it. Absent on rows written before it was captured.
	 *
	 * Co-tenancy on a certificate implies common ownership only while the certificate is SMALL. Bulk
	 * certificate services bundle unrelated tenants: in one measured sample 162 certificates carried
	 * exactly 100 names (Let's Encrypt's SAN limit), and expanding on such a certificate hands you
	 * somebody else's estate. The minimum is kept because the TIGHTEST certificate linking a pair is the
	 * strongest evidence about it; a reader treats a high count as "shared host, proves nothing".
	 */
	apexCount?: number;
}
// merge rule (idempotent, order-free): firstSeen=min, notAfter=max, loggedAt=min of the present values,
// lastIssued=max of the present values, apexCount=min of the present values, issuer=from the row with the
// larger notAfter; drop rows with notAfter < now on any rewrite. loggedAt and apexCount are mins so a row that
// gains either keeps the earliest/tightest evidence whatever order the rows merge in; lastIssued is a max for
// the same reason, the other way round.

/**
 * One indexable CT log entry: the precertificate's TBSCertificate bytes and when the log recorded it.
 * `null` in place of this means an x509 entry, which the index does not read.
 */
export interface CtLeaf {
	tbs: Uint8Array;
	/** Epoch MILLISECONDS, from the leaf's own timestamp field (RFC 6962 section 3.4, uint64 ms). */
	loggedAtMs: number;
}

/** A name row as queued. The tailer omits key and apex; the indexer derives both from name and checks any it is given (SQ-528/SQ-530). */
export type QueuedName = Omit<NameObservation, 'key' | 'apex'> & Partial<Pick<NameObservation, 'key' | 'apex'>>;
/** A sibling row as queued. The tailer omits key; the indexer derives it from apex and sibling. */
export type QueuedSibling = Omit<SiblingObservation, 'key'> & Partial<Pick<SiblingObservation, 'key'>>;
export interface ObservationBatch {
	logId: string;
	startIndex: number;
	endIndex: number;
	names: QueuedName[];
	siblings: QueuedSibling[];
}

/** Optional compressed form of an entries batch. Both formats can be in flight together. */
export interface QueueEnvelope {
	v: 2;
	/** The batch's JSON, deflate-raw compressed, base64-encoded. */
	z: string;
}

export interface ScanPage {
	names: NameObservation[];
	truncated: boolean;
	cursor: string | null;
}

/** Per-request counters for the catalog and block reads, including outstanding I/O at the deadline. */
export interface ReadTiming {
	started: number;
	pending: number;
	maxMs: number;
}
export interface ReadStats {
	catalog: ReadTiming;
	blocks: ReadTiming;
	/** Reads that have their full page and are checking whether another live row exists. */
	lookahead: ReadTiming;
	catalogRetries: number;
}

export interface IndexReader {
	readonly stats?: ReadStats;
	/** All live names at or under domain, merged across tiers. Cancellation stops further storage work. */
	scan(domain: string, opts: { limit: number; cursor?: string | null; signal?: AbortSignal }): Promise<ScanPage>;
	siblings(apex: string, opts: { limit: number; signal?: AbortSignal }): Promise<{ siblings: SiblingObservation[]; truncated: boolean }>;
	// entriesBehind: unread log entries summed over the logs with a cursor; null before any log has one.
	meta(): Promise<{
		indexStartedAt: string | null;
		freshThrough: string | null;
		entriesBehind: number | null;
		/** Selected logs only, sampled before fanout. Missing cursors make both counts unknown. */
		activeLag?: { asOf: string; entriesBehind: number | null; maxEntriesBehind: number | null } | null;
		generation: number;
	}>;
}

/** One row of a sorted run. A run holds one kind only: name keys never start with the sibling prefix 's\x00'. */
export type RunRow = NameObservation | SiblingObservation;

/** One deflate-raw block of a run: the key of its first row, and its byte range in the R2 object. */
export interface BlockIndexEntry {
	firstKey: string;
	offset: number;
	length: number;
	/** Derived from the full catalog index before range pruning. Neither bound is serialized. */
	nextFirstKey?: string;
	/** The inclusive catalog high key on the final block only. */
	lastKey?: string;
}

/**
 * One row of the D1 `runs` catalog table (migrations/0002_catalog.sql), column for column, so
 * `prepare(...).all<RunDescriptor>()` returns it as is. `block_index` holds `serializeBlockIndex` output;
 * read it back with `parseBlockIndex`, which accepts every shape D1 hands a BLOB back as.
 */
export interface RunDescriptor {
	id: string;
	generation: number;
	tier: 0 | 1 | 2 | 3;
	/** Smallest and largest row key in the run, both inclusive. */
	key_lo: string;
	key_hi: string;
	r2_key: string;
	rows: number;
	bytes: number;
	block_index: ArrayBuffer | ArrayBufferView | number[];
	/** ISO timestamp. */
	created_at: string;
	/** Read-path columns (migrations/0005_runs_key_filter.sql), left out of catalog.ts RUN_COLUMNS: compaction never reads them. */
	/** The key filter (codec KEY_FILTER_VERSION); null = none, so every read takes the run. */
	key_filter?: ArrayBuffer | ArrayBufferView | number[] | null;
	/** The interval-index split key (codec runSplitKey); null = not indexed. */
	key_split?: string | null;
}
