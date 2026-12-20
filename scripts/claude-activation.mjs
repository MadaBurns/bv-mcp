// SPDX-License-Identifier: BUSL-1.1
// Run with CF_ACCOUNT_ID and CF_ANALYTICS_KEY in the environment:
// node scripts/claude-activation.mjs <inclusive UTC ISO start> <exclusive UTC ISO end> [--all-clients]
// Only aggregate output leaves the process. Session hashes are lossy, not user identifiers.
const limit = 50000;
const clients = ['anthropic/claudeai', 'claude-code', 'other'];

// Keep the historical connector cohort comparable. Use --all-clients to check
// declared client names across every initialization User-Agent bucket.
export function statements(start, end, allClients = false) {
	const timestamps = [start, end].map((value) => {
		if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(value) || new Date(value).toISOString() !== value.slice(0, -1) + '.000Z')
			throw new Error('Use UTC timestamps with second precision');
		return value.slice(0, -1).replace('T', ' ');
	});
	if (start >= end || Date.parse(end) - Date.parse(start) > 31 * 86400000) throw new Error('Select a positive window up to 31 days');
	const from = `FROM bv_dns_security_mcp WHERE timestamp >= toDateTime('${timestamps[0]}') AND timestamp < toDateTime('${timestamps[1]}')`;
	// Keep data-plane calls even when the User-Agent changes. No key, IP, arguments or raw client names.
	return [
		`SELECT blob8 AS sid, if(blob7 IN ('anthropic/claudeai','claude-code'),blob7,'other') AS client, _sample_interval AS weight
		${from} AND index1='session' AND blob1='created'${allClients ? '' : " AND blob3='claude_connector'"} LIMIT ${limit}`,
		`SELECT blob9 AS sid, blob1 AS method, blob4 AS auth, blob5 AS rpc, blob13 AS outcome, _sample_interval AS weight
		${from} AND index1='mcp_request' AND blob1 IN ('tools/list','prompts/list','resources/list','tools/call','prompts/get','resources/read') LIMIT ${limit}`,
	];
}

export function summarize(sessions, requests) {
	for (const rows of [sessions, requests]) {
		if (!Array.isArray(rows) || rows.length >= limit) throw new Error('Incomplete data. Use a shorter window');
		if (rows.some((r) => typeof r.sid !== 'string' || !Number.isSafeInteger(Number(r.weight)) || Number(r.weight) < 1))
			throw new Error('Invalid analytics row');
	}
	if (!sessions.length || !requests.length) throw new Error('Missing session or request evidence');
	const totals = clients.map((client) => ({
		client,
		created: 0,
		linked: 0, // Unique session hash, even when no request was observed.
		withRequest: 0,
		listedAll: 0,
		listedAllWithoutCallOrRead: 0,
		callRows: 0,
		successRows: 0,
		challengeRows: 0,
		listed: 0,
		attempted: 0,
		succeeded: 0,
		challenged: 0,
		authenticatedSuccess: 0,
		unknownOutcome: 0,
	}));
	// These are request rows across the entire dataset, not inferred Claude activity.
	const unmatched = { missingId: 0, ambiguousId: 0, outsideCohort: 0 };
	const unmatchedCalls = { ...unmatched };
	let sampledLinkedRequests = false;
	const byId = new Map();
	for (const { sid, client } of sessions) {
		const total = totals.find((t) => t.client === client);
		if (!total) throw new Error('Unexpected client bucket');
		total.created++;
		if (!sid || sid === 'none') continue;
		// Drop every occurrence of ambiguous identifiers, including cross-client collisions.
		byId.set(sid, byId.has(sid) ? null : { total, flags: new Set() });
	}
	for (const { sid, method, auth, rpc, outcome, weight } of requests) {
		const session = byId.get(sid);
		if (!session) {
			const reason = !sid || sid === 'none' ? 'missingId' : session === null ? 'ambiguousId' : 'outsideCohort';
			unmatched[reason]++;
			if (method === 'tools/call') unmatchedCalls[reason]++;
			continue;
		}
		if (!['auth', 'anon'].includes(auth) || !['jsonrpc_ok', 'jsonrpc_error'].includes(rpc) || typeof outcome !== 'string')
			throw new Error('Invalid request dimensions');
		if (Number(weight) > 1) sampledLinkedRequests = true;
		const { flags, total } = session;
		flags.add('withRequest');
		if (rpc === 'jsonrpc_ok' && (method === 'prompts/list' || method === 'resources/list')) flags.add(method);
		if (method === 'prompts/get' || method === 'resources/read') flags.add('read');
		if (method !== 'tools/list' && method !== 'tools/call') {
			if (!['prompts/get', 'resources/read', 'prompts/list', 'resources/list'].includes(method)) throw new Error('Unexpected method');
			continue;
		}
		if (method === 'tools/list') {
			if (rpc === 'jsonrpc_ok') flags.add('listed');
		} else {
			total.callRows++;
			flags.add('attempted');
			if (outcome === 'tool_ok') {
				total.successRows++;
				flags.add('succeeded');
				if (auth === 'auth') flags.add('authenticatedSuccess');
			} else if (outcome === 'auth_required') {
				total.challengeRows++;
				flags.add('challenged');
			} else if (!outcome || outcome === 'unknown') flags.add('unknownOutcome');
		}
	}
	for (const session of byId.values()) {
		if (!session) continue;
		session.total.linked++;
		const { flags, total } = session;
		if (flags.has('listed') && flags.has('prompts/list') && flags.has('resources/list')) {
			total.listedAll++;
			if (!flags.has('attempted') && !flags.has('read')) total.listedAllWithoutCallOrRead++;
		}
		for (const flag of flags) if (Object.hasOwn(total, flag)) total[flag]++;
	}
	if (!totals.some((t) => t.client !== 'other' && (t.listed || t.attempted))) throw new Error('No session correlation positive control');
	return {
		scope: 'Observed MCP request rows only. Access receipts bypass request telemetry. List traffic does not establish human intent.',
		unmatched,
		unmatchedCalls,
		sampledSessionRows: sessions.some((r) => Number(r.weight) > 1),
		sampledLinkedRequests,
		sampledRequestStream: requests.some((r) => Number(r.weight) > 1),
		totals,
	};
}

if (import.meta.main) {
	const [start, end, flag] = process.argv.slice(2);
	if (process.argv.length > 5 || (flag !== undefined && flag !== '--all-clients')) throw new Error('Unexpected activation report option');
	const allClients = flag === '--all-clients';
	const sql = statements(start, end, allClients);
	const { CF_ACCOUNT_ID: account, CF_ANALYTICS_KEY: token } = process.env;
	if (!/^[a-f0-9]{32}$/i.test(account ?? '') || !token) throw new Error('Missing Cloudflare account or analytics credential');
	const rows = await Promise.all(
		sql.map(async (query) => {
			const response = await fetch(`https://api.cloudflare.com/client/v4/accounts/${account}/analytics_engine/sql`, {
				method: 'POST',
				headers: { Authorization: 'Bearer ' + token },
				body: query + ' FORMAT JSON',
				signal: AbortSignal.timeout(30000),
				redirect: 'error',
			});
			if (!response.ok) throw new Error('Analytics HTTP ' + response.status);
			const payload = await response.json().catch(() => {
				throw new Error('Invalid analytics response');
			});
			if (!Array.isArray(payload.data) || Number(payload.rows) !== payload.data.length) throw new Error('Incomplete analytics response');
			return payload.data;
		}),
	);
	const cohort = allClients ? 'all_clients' : 'claude_connector';
	const unit = 'observed sessions, not installs or users';
	console.log(JSON.stringify({ start, end, cohort, unit, ...summarize(...rows) }, null, 2));
}
