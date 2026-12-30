// SPDX-License-Identifier: BUSL-1.1

import { z } from 'zod';
import { changeSchema, changeBytes, type Change } from './change-format';
import { verifyPack, decodeFile, hashBytes, statusOf, controlReadiness, correctiveActions, type EvidencePack } from './vault-format';
import { renderBrief } from './brief';
import { renderOperations } from './operations';
import { handoff, incidentBytes, labels, playbook, responseMetrics, snapshotSchema, stages } from './incident-format';
import { defaults,responsePolicy,simulate } from './response-policy';
import { operationsBytes,operationsSchema,type Operations } from './operations-format';
import { renderMonthlyReview, type ReviewSnapshot } from './monthly-review';
import { reminderAgenda, calendarFile, calendarSchema } from './renewals';
import { supplierRoster } from './supplier-roster';
import { driftBaselineFromScan } from '../lib/drift-baseline';
import { hasUnreadSpfTargets } from '../lib/scan-coverage';
import { createEvidenceSnapshot, verifyEvidenceSnapshot, type EvidenceSnapshot } from './evidence';
import { DEFAULT_MCP_ENDPOINT, McpClientError, McpHttpClient, type ListedTool, type ToolCallResult } from './mcp-http-client';
import {
	BatchResultSchema,
	CheckResultSchema,
	DriftResultSchema,
	hasIncompleteCheckEvidence,
	hasIncompleteScanEvidence,
	PolicyResultSchema,
	ScanResultSchema,
	type ScanResult,
} from './schemas';

export type CliExitCode = 0 | 1 | 2 | 3 | 4;
export type CliOutputFormat = 'human' | 'json' | 'ndjson' | 'evidence';

export interface CliIo {
	writePrivateFile?(path: string, bytes: Uint8Array): Promise<void>;
	readTextFile(path: string): Promise<string>;
	writeTextFile(path: string, content: string, overwrite: boolean): Promise<void>;
	stdout(text: string): void;
	stderr(text: string): void;
}

export interface CliDependencies {
	scanFile?: (bytes: Uint8Array) => Promise<boolean>;
	io: CliIo;
	env?: Record<string, string | undefined>;
	fetchFn?: typeof fetch;
	now?: () => Date;
	nowMs?: () => number;
	deadlineAt?: number;
}

class CliUsageError extends Error {}
class CliVerificationError extends Error {}

const HELP = `BlackVeil hosted DNS security CLI

Usage:
  blackveil scan <domain> [--format human|json|ndjson|evidence] [--out <file>] [--force-refresh]
                         [--fail-below <0-100> | --policy <file>]
  blackveil check <name> <domain> [--format human|json|ndjson|evidence] [--out <file>] [--force-refresh]
  blackveil batch --file <domains.txt> [--format human|json|ndjson|evidence] [--out <file>] [--force-refresh]
                                      [--fail-below <0-100> | --policy <file>]
  blackveil policy <domain> (--fail-below <0-100> | --policy <file>) [--format human|json|ndjson|evidence]
  blackveil drift save <domain> --out <file> [--force-refresh] [--force]
  blackveil drift compare <domain> --baseline <evidence.json> [--format human|json|ndjson|evidence]
  blackveil evidence verify <evidence.json> [--format human|json]
  blackveil vault verify <pack.json> [additional volumes...] [--sha256 <single volume manifest digest>]
  blackveil vault scan <pack.json> [additional volumes...]
  blackveil operations <snapshot.json> [--out <briefing.html>] [--force]
  blackveil incidents <signed-handoff.json> [--out <response.txt>] [--force]
  blackveil response-policy init [--out <policy.json>] [--force]
  blackveil response-policy check <policy.json>
  blackveil response-policy simulate <policy.json> [event_type]
  blackveil vault change <receipt.json> [--pack <signed-evidence.json>]
  blackveil vault controls <pack.json> [additional volumes...] [--through YYYY-MM-DD] [--require m365,psa,remediation]
  blackveil vault remediation <pack.json> [additional volumes...] [--through YYYY-MM-DD] [--require m365,psa,remediation]
  blackveil vault extract <pack.json> <evidence ID> --out <file.bin> [--sha256 <manifest digest>]
  blackveil evidence brief <evidence.json> --out <brief.html> [--force]
  blackveil suppliers onboard --file <domains.txt> --out <suppliers.json> [--force]
  blackveil renewals reminders (--file <renewals.json> | --live) [--out <agenda.json>] [--force]
  blackveil renewals export (--file <renewals.json> | --live) --out <calendar.ics> [--force]
  blackveil evidence review <YYYY-MM> <evidence.json>... --out <review.html> [--force]
                            [--pack <monthly-pack.json>]
                            [--file <suppliers.json>] [--insurer aig-nz|chubb-nz] [--calendar <renewals.json> | --live]

Environment:
  BLACKVEIL_VAULT_PUBLIC_KEY  Trusted Ed25519 public key (base64 SPKI), required for signed packs.
  BLACKVEIL_RENEWALS_URL  Private workspace calendar subscription for --live only.
  BLACKVEIL_API_KEY   Optional bearer credential. API keys are never accepted on the command line.
  BLACKVEIL_MCP_URL   Optional MCP endpoint. HTTPS is required except for loopback development.

Exit codes:
  0 completed/pass; 1 verified policy or integrity failure; 2 usage/input;
  3 auth/quota/transport/protocol/tool error; 4 ungraded/inconclusive/incomplete.
`;

type ParsedArgs = {
	positionals: string[];
	values: Map<string, string>;
	flags: Set<string>;
};

const VALUE_OPTIONS = new Set(['--format', '--out', '--file', '--policy', '--fail-below', '--baseline', '--insurer', '--calendar', '--pack', '--sha256', '--through','--require']);
const BOOLEAN_OPTIONS = new Set(['--force-refresh', '--force', '--live']);

function parseArgs(args: string[]): ParsedArgs {
	const parsed: ParsedArgs = { positionals: [], values: new Map(), flags: new Set() };
	for (let index = 0; index < args.length; index += 1) {
		const token = args[index];
		if (!token) continue;
		if (VALUE_OPTIONS.has(token)) {
			if (parsed.values.has(token)) throw new CliUsageError(`Duplicate option ${token}`);
			const value = args[++index];
			if (!value || value.startsWith('--')) throw new CliUsageError(`Missing value for ${token}`);
			parsed.values.set(token, value);
			continue;
		}
		if (BOOLEAN_OPTIONS.has(token)) {
			if (parsed.flags.has(token)) throw new CliUsageError(`Duplicate option ${token}`);
			parsed.flags.add(token);
			continue;
		}
		if (token.startsWith('-')) throw new CliUsageError(`Unknown option ${token}`);
		parsed.positionals.push(token);
	}
	return parsed;
}

function assertOptions(parsed: ParsedArgs, allowedValues: string[], allowedFlags: string[]): void {
	for (const option of parsed.values.keys()) {
		if (!allowedValues.includes(option)) throw new CliUsageError(`Option ${option} is not valid for this command`);
	}
	for (const option of parsed.flags) {
		if (!allowedFlags.includes(option)) throw new CliUsageError(`Option ${option} is not valid for this command`);
	}
}

function outputFormat(parsed: ParsedArgs, allowed: readonly CliOutputFormat[] = ['human', 'json', 'ndjson', 'evidence']): CliOutputFormat {
	const value = parsed.values.get('--format') ?? 'human';
	if (!allowed.includes(value as CliOutputFormat)) throw new CliUsageError(`Invalid output format ${value}`);
	return value as CliOutputFormat;
}

function requiredSinglePosition(parsed: ParsedArgs, label: string): string {
	if (parsed.positionals.length !== 1 || !parsed.positionals[0]) throw new CliUsageError(`Expected exactly one ${label}`);
	return parsed.positionals[0];
}

function parseScoreFloor(raw: string): number {
	const value = Number(raw);
	if (!Number.isFinite(value) || value < 0 || value > 100) throw new CliUsageError('--fail-below must be a number from 0 to 100');
	return value;
}

async function parseJsonFile(io: CliIo, path: string): Promise<unknown> {
	let text: string;
	try {
		text = await io.readTextFile(path);
	} catch (error) {
		const message = error instanceof Error ? error.message : 'read failed';
		throw new CliUsageError(`Could not read ${path}: ${message}`);
	}
	try {
		return JSON.parse(text);
	} catch {
		throw new CliUsageError(`${path} does not contain valid JSON`);
	}
}

async function loadPolicy(parsed: ParsedArgs, io: CliIo): Promise<Record<string, unknown> | undefined> {
	const policyPath = parsed.values.get('--policy');
	const floor = parsed.values.get('--fail-below');
	if (policyPath && floor) throw new CliUsageError('Use either --policy or --fail-below, not both');
	if (floor !== undefined) return { score: parseScoreFloor(floor) };
	if (!policyPath) return undefined;
	const value = await parseJsonFile(io, policyPath);
	if (!value || typeof value !== 'object' || Array.isArray(value)) throw new CliUsageError('Policy JSON must be an object');
	return value as Record<string, unknown>;
}

function requireStructured(result: ToolCallResult, tool: string): Record<string, unknown> {
	if (!result.structuredContent) throw new McpClientError(`MCP tool ${tool} omitted structuredContent`, 'protocol');
	return result.structuredContent;
}

function toolText(result: ToolCallResult): string {
	const text = result.content.find((item) => item.type === 'text' && typeof item.text === 'string')?.text;
	if (!text) throw new McpClientError('MCP tool result omitted human-readable text', 'protocol');
	return text;
}

function toolErrorText(result: ToolCallResult): string {
	return result.content
		.filter((item) => item.type === 'text' && typeof item.text === 'string')
		.map((item) => item.text)
		.join('\n');
}

export function sanitizeDiagnostic(value: string): string {
	const withoutTerminalSequences: string[] = [];
	for (let index = 0; index < value.length; index += 1) {
		const code = value.charCodeAt(index);
		if (code !== 0x1b) {
			withoutTerminalSequences.push(value[index] ?? '');
			continue;
		}
		const marker = value.charCodeAt(index + 1);
		if (marker === 0x5b) {
			index += 2;
			while (index < value.length && (value.charCodeAt(index) < 0x40 || value.charCodeAt(index) > 0x7e)) index += 1;
			continue;
		}
		if (marker === 0x5d) {
			index += 2;
			while (index < value.length) {
				const current = value.charCodeAt(index);
				if (current === 0x07 || (current === 0x1b && value.charCodeAt(index + 1) === 0x5c)) break;
				index += 1;
			}
			if (value.charCodeAt(index) === 0x1b) index += 1;
			continue;
		}
		index += 1;
	}
	let sanitized = '';
	for (const character of withoutTerminalSequences.join('').normalize('NFKC')) {
		const code = character.codePointAt(0) ?? 0;
		const unsafeFormatting =
			code === 0x200b ||
			code === 0x200c ||
			code === 0x200d ||
			code === 0xfeff ||
			(code >= 0x202a && code <= 0x202e) ||
			(code >= 0x2066 && code <= 0x2069);
		if (!unsafeFormatting && (character === '\n' || character === '\t' || (code >= 0x20 && !(code >= 0x7f && code <= 0x9f))))
			sanitized += character;
	}
	return sanitized.replaceAll('\r', '').trim().slice(0, 2_000);
}

function classifyToolError(result: ToolCallResult, io: CliIo, tool: string): CliExitCode | undefined {
	if (!result.isError) return undefined;
	const message = sanitizeDiagnostic(toolErrorText(result)) || 'Remote tool returned an unspecified error';
	io.stderr(`${tool}: ${message}\n`);
	if (/Invalid baseline|could not read|valid JSON/i.test(message)) return 2;
	if (/never graded|could not be scored|nothing to measure/i.test(message)) return 4;
	return 3;
}

function scanExit(scan: ScanResult): CliExitCode {
	return !scan.measured ||
		scan.score === null ||
		scan.grade === null ||
		scan.evidenceInsufficient ||
		scan.error ||
		hasIncompleteScanEvidence(scan)
		? 4
		: 0;
}

function policyExit(value: z.infer<typeof PolicyResultSchema>): CliExitCode {
	return value.passed === null ? 4 : value.passed ? 0 : 1;
}

/** System errors outrank incomplete evidence, which outranks measured policy failure. */
export function combineBatchExitCodes(codes: readonly CliExitCode[]): CliExitCode {
	if (codes.includes(3)) return 3;
	if (codes.includes(4)) return 4;
	if (codes.includes(1)) return 1;
	if (codes.includes(2)) return 2;
	return 0;
}

function ndjson(value: Record<string, unknown>): string {
	const results = value.results;
	if (Array.isArray(results)) return results.map((entry) => JSON.stringify(entry)).join('\n');
	return JSON.stringify(value);
}

async function renderedOutput(args: {
	result: ToolCallResult;
	format: CliOutputFormat;
	tool: string;
	client: McpHttpClient;
	now: () => Date;
}): Promise<string> {
	if (args.format === 'human') return toolText(args.result);
	const structured = requireStructured(args.result, args.tool);
	if (args.format === 'json') return JSON.stringify(structured, null, 2);
	if (args.format === 'ndjson') return ndjson(structured);
	const serverInfo = args.client.serverInfo;
	if (!serverInfo) throw new McpClientError('MCP client has no server provenance', 'protocol');
	const evidence = await createEvidenceSnapshot({
		capturedAt: args.now().toISOString(),
		serverName: serverInfo.name,
		serverVersion: serverInfo.version,
		endpointOrigin: args.client.endpointOrigin,
		tool: args.tool,
		result: structured,
	});
	return JSON.stringify(evidence, null, 2);
}

async function emit(io: CliIo, parsed: ParsedArgs, content: string): Promise<void> {
	const out = parsed.values.get('--out');
	if (!out) {
		io.stdout(`${content}\n`);
		return;
	}
	try {
		await io.writeTextFile(out, `${content}\n`, parsed.flags.has('--force'));
	} catch (error) {
		const message = error instanceof Error ? error.message : 'write failed';
		throw new CliUsageError(`Could not write ${out}: ${message}`);
	}
	io.stderr(`Wrote ${out}\n`);
}

function createClient(deps: CliDependencies): McpHttpClient {
	const now = deps.nowMs ?? Date.now;
	return new McpHttpClient({
		endpoint: deps.env?.BLACKVEIL_MCP_URL ?? DEFAULT_MCP_ENDPOINT,
		apiKey: deps.env?.BLACKVEIL_API_KEY,
		fetchFn: deps.fetchFn,
		deadlineAt: deps.deadlineAt,
		now,
	});
}

async function connectedClient(deps: CliDependencies): Promise<McpHttpClient> {
	const client = createClient(deps);
	await client.connect();
	return client;
}

async function callPolicy(client: McpHttpClient, domain: string, baseline: Record<string, unknown>, io: CliIo) {
	const result = await client.callTool('compare_baseline', { domain, baseline, format: 'full' }, { readOnly: true });
	const errorExit = classifyToolError(result, io, 'compare_baseline');
	if (errorExit !== undefined) return { result, exit: errorExit };
	const parsed = PolicyResultSchema.safeParse(requireStructured(result, 'compare_baseline'));
	if (!parsed.success) throw new McpClientError('compare_baseline returned malformed structuredContent', 'protocol');
	return { result, exit: policyExit(parsed.data) };
}

async function runScan(parsed: ParsedArgs, deps: CliDependencies): Promise<CliExitCode> {
	assertOptions(parsed, ['--format', '--out', '--policy', '--fail-below'], ['--force-refresh', '--force']);
	const domain = requiredSinglePosition(parsed, 'domain');
	const format = outputFormat(parsed);
	const baseline = await loadPolicy(parsed, deps.io);
	const client = await connectedClient(deps);
	const result = await client.callTool(
		'scan_domain',
		{
			domain,
			format: 'full',
			...(parsed.flags.has('--force-refresh') ? { force_refresh: true } : {}),
		},
		{ readOnly: true },
	);
	const errorExit = classifyToolError(result, deps.io, 'scan_domain');
	if (errorExit !== undefined) return errorExit;
	const structured = ScanResultSchema.safeParse(requireStructured(result, 'scan_domain'));
	if (!structured.success) throw new McpClientError('scan_domain returned malformed structuredContent', 'protocol');
	await emit(deps.io, parsed, await renderedOutput({ result, format, tool: 'scan_domain', client, now: deps.now ?? (() => new Date()) }));
	const scanCode = scanExit(structured.data);
	if (scanCode !== 0 || !baseline) return scanCode;
	return (await callPolicy(client, domain, baseline, deps.io)).exit;
}

/**
 * Arguments for `blackveil check`, limited to the keys the tool's published inputSchema declares.
 * Every tool rejects undeclared arguments, and some checks take no domain (check_root_server_set).
 * A tool that publishes no properties gets the full set, as before.
 */
function checkArguments(tool: ListedTool, domain: string, forceRefresh: boolean): Record<string, unknown> {
	const declared = tool.inputSchema?.properties;
	const wanted: Record<string, unknown> = { domain, format: 'full', ...(forceRefresh ? { force_refresh: true } : {}) };
	if (!declared) return wanted;
	return Object.fromEntries(Object.entries(wanted).filter(([key]) => key in declared));
}

async function runCheck(parsed: ParsedArgs, deps: CliDependencies): Promise<CliExitCode> {
	assertOptions(parsed, ['--format', '--out'], ['--force-refresh', '--force']);
	if (parsed.positionals.length !== 2) throw new CliUsageError('Expected a check name and one domain');
	const [rawName, domain] = parsed.positionals;
	if (!rawName || !domain) throw new CliUsageError('Expected a check name and one domain');
	const toolName = rawName.startsWith('check_') ? rawName : `check_${rawName.replaceAll('-', '_')}`;
	if (!/^check_[a-z0-9_]+$/.test(toolName)) throw new CliUsageError('Invalid check name');
	const format = outputFormat(parsed);
	const client = await connectedClient(deps);
	const tools = await client.listTools();
	const tool = tools.find((entry) => entry.name === toolName);
	if (!tool || tool.annotations?.readOnlyHint !== true || tool.outputSchema === undefined) {
		throw new CliUsageError(`${toolName} is not a public read-only CheckResult tool`);
	}
	const result = await client.callTool(toolName, checkArguments(tool, domain, parsed.flags.has('--force-refresh')), { readOnly: true });
	const errorExit = classifyToolError(result, deps.io, toolName);
	if (errorExit !== undefined) return errorExit;
	const structured = CheckResultSchema.safeParse(requireStructured(result, toolName));
	if (!structured.success) throw new McpClientError(`${toolName} returned malformed CheckResult structuredContent`, 'protocol');
	await emit(deps.io, parsed, await renderedOutput({ result, format, tool: toolName, client, now: deps.now ?? (() => new Date()) }));
	return hasIncompleteCheckEvidence(structured.data) ? 4 : 0;
}

async function readLines(io: CliIo, path: string): Promise<string[]> {
	let text: string;
	try {
		text = await io.readTextFile(path);
	} catch (error) {
		const message = error instanceof Error ? error.message : 'read failed';
		throw new CliUsageError(`Could not read ${path}: ${message}`);
	}
	const domains = text
		.split(/\r?\n/)
		.map((line) => line.trim())
		.filter((line) => line.length > 0 && !line.startsWith('#'));
	return domains;
}

async function runBatch(parsed: ParsedArgs, deps: CliDependencies): Promise<CliExitCode> {
	assertOptions(parsed, ['--format', '--out', '--file', '--policy', '--fail-below'], ['--force-refresh', '--force']);
	if (parsed.positionals.length !== 0) throw new CliUsageError('Batch accepts domains only through --file');
	const file = parsed.values.get('--file');
	if (!file) throw new CliUsageError('Batch requires --file');
	const format = outputFormat(parsed);
	const domains = await readLines(deps.io, file);
	if (domains.length < 1 || domains.length > 10) throw new CliUsageError('Batch file must contain 1 to 10 domains');
	const baseline = await loadPolicy(parsed, deps.io);
	const client = await connectedClient(deps);
	const result = await client.callTool(
		'batch_scan',
		{
			domains,
			format: 'full',
			...(parsed.flags.has('--force-refresh') ? { force_refresh: true } : {}),
		},
		{ readOnly: true },
	);
	const errorExit = classifyToolError(result, deps.io, 'batch_scan');
	if (errorExit !== undefined) return errorExit;
	const structured = BatchResultSchema.safeParse(requireStructured(result, 'batch_scan'));
	if (!structured.success) throw new McpClientError('batch_scan returned malformed structuredContent', 'protocol');
	await emit(deps.io, parsed, await renderedOutput({ result, format, tool: 'batch_scan', client, now: deps.now ?? (() => new Date()) }));

	const codes: CliExitCode[] = structured.data.results.map(scanExit);
	if (baseline) {
		for (const scan of structured.data.results) {
			if (scanExit(scan) !== 0) continue;
			codes.push((await callPolicy(client, scan.domain, baseline, deps.io)).exit);
		}
	}
	return combineBatchExitCodes(codes);
}

async function runPolicy(parsed: ParsedArgs, deps: CliDependencies): Promise<CliExitCode> {
	assertOptions(parsed, ['--format', '--out', '--policy', '--fail-below'], ['--force']);
	const domain = requiredSinglePosition(parsed, 'domain');
	const baseline = await loadPolicy(parsed, deps.io);
	if (!baseline) throw new CliUsageError('Policy requires --policy or --fail-below');
	const format = outputFormat(parsed);
	const client = await connectedClient(deps);
	const evaluated = await callPolicy(client, domain, baseline, deps.io);
	if (evaluated.exit === 2 || evaluated.exit === 3) return evaluated.exit;
	await emit(
		deps.io,
		parsed,
		await renderedOutput({ result: evaluated.result, format, tool: 'compare_baseline', client, now: deps.now ?? (() => new Date()) }),
	);
	return evaluated.exit;
}

/** Validate `drift save` arguments and return the domain to scan. */
function driftSaveDomain(parsed: ParsedArgs): string {
	assertOptions(parsed, ['--out'], ['--force-refresh', '--force']);
	const domain = requiredSinglePosition(parsed, 'domain');
	if (!parsed.values.get('--out')) throw new CliUsageError('drift save requires --out');
	return domain;
}

function callDriftSaveScan(client: McpHttpClient, domain: string, forceRefresh: boolean) {
	return client.callTool(
		'scan_domain',
		{
			domain,
			format: 'full',
			...(forceRefresh ? { force_refresh: true } : {}),
		},
		{ readOnly: true },
	);
}

async function runDriftSave(parsed: ParsedArgs, deps: CliDependencies): Promise<CliExitCode> {
	const domain = driftSaveDomain(parsed);
	const client = await connectedClient(deps);
	const result = await callDriftSaveScan(client, domain, parsed.flags.has('--force-refresh'));
	const errorExit = classifyToolError(result, deps.io, 'scan_domain');
	if (errorExit !== undefined) return errorExit;
	const structured = ScanResultSchema.safeParse(requireStructured(result, 'scan_domain'));
	if (!structured.success) throw new McpClientError('scan_domain returned malformed structuredContent', 'protocol');
	await emit(
		deps.io,
		parsed,
		await renderedOutput({ result, format: 'evidence', tool: 'scan_domain', client, now: deps.now ?? (() => new Date()) }),
	);
	return scanExit(structured.data);
}

async function loadVerifiedEvidence(io: CliIo, path: string): Promise<EvidenceSnapshot> {
	const raw = await parseJsonFile(io, path);
	let verification;
	try {
		verification = await verifyEvidenceSnapshot(raw);
	} catch (error) {
		const message = error instanceof Error ? error.message : 'schema validation failed';
		throw new CliUsageError(`Invalid evidence snapshot: ${message}`);
	}
	if (!verification.valid) throw new CliVerificationError('Evidence snapshot integrity verification failed');
	return verification.snapshot;
}

async function runDriftCompare(parsed: ParsedArgs, deps: CliDependencies): Promise<CliExitCode> {
	assertOptions(parsed, ['--format', '--out', '--baseline'], ['--force']);
	const domain = requiredSinglePosition(parsed, 'domain');
	const baselinePath = parsed.values.get('--baseline');
	if (!baselinePath) throw new CliUsageError('drift compare requires --baseline');
	const evidence = await loadVerifiedEvidence(deps.io, baselinePath);
	if (evidence.source.tool !== 'scan_domain') throw new CliUsageError('Drift baseline evidence must come from scan_domain');
	const scan = ScanResultSchema.safeParse(evidence.result);
	if (!scan.success) throw new CliUsageError('Drift baseline does not contain a valid scan result');
	if (scan.data.domain !== domain) throw new CliUsageError('Drift baseline domain does not match the requested domain');
	// Check completeness before the baseline projection discards measurement status.
	if (scanExit(scan.data) !== 0) {
		deps.io.stderr('Drift baseline contains incomplete scan evidence. Save a complete scan before comparing drift.\n');
		return 4;
	}
	const baseline = driftBaselineFromScan(scan.data);
	if (!baseline) throw new CliUsageError('An ungraded scan cannot be used as a drift baseline');
	const format = outputFormat(parsed);
	const client = await connectedClient(deps);
	const result = await client.callTool('analyze_drift', { domain, baseline: JSON.stringify(baseline), format: 'full' }, { readOnly: true });
	const errorExit = classifyToolError(result, deps.io, 'analyze_drift');
	if (errorExit !== undefined) return errorExit;
	const structured = DriftResultSchema.safeParse(requireStructured(result, 'analyze_drift'));
	if (!structured.success) throw new McpClientError('analyze_drift returned malformed structuredContent', 'protocol');
	await emit(deps.io, parsed, await renderedOutput({ result, format, tool: 'analyze_drift', client, now: deps.now ?? (() => new Date()) }));
	// As for `scan`: a verdict can stand while the evidence of the new scan is incomplete.
	const { classification, redirectEndUnseen } = structured.data;
	return classification === 'inconclusive' || redirectEndUnseen === true || hasUnreadSpfTargets(structured.data) ? 4 : 0;
}

async function runEvidenceVerify(parsed: ParsedArgs, deps: CliDependencies): Promise<CliExitCode> {
	assertOptions(parsed, ['--format'], []);
	const path = requiredSinglePosition(parsed, 'evidence file');
	const format = outputFormat(parsed, ['human', 'json']);
	const raw = await parseJsonFile(deps.io, path);
	let verification;
	try {
		verification = await verifyEvidenceSnapshot(raw);
	} catch (error) {
		const message = error instanceof Error ? error.message : 'schema validation failed';
		throw new CliUsageError(`Invalid evidence snapshot: ${message}`);
	}
	if (format === 'json') {
		deps.io.stdout(
			`${JSON.stringify({ valid: verification.valid, expectedDigest: verification.expectedDigest, actualDigest: verification.actualDigest }, null, 2)}\n`,
		);
	} else {
		deps.io.stdout(
			verification.valid
				? `VALID ${verification.actualDigest}\n`
				: `INVALID expected ${verification.expectedDigest} but computed ${verification.actualDigest}\n`,
		);
	}
	return verification.valid ? 0 : 1;
}

/** Execute one CLI invocation without mutating process globals. */
export async function runCli(argv: string[], deps: CliDependencies): Promise<CliExitCode> {
	if (isHelpRequest(argv)) {
		deps.io.stdout(HELP);
		return 0;
	}

	try {
		const commandDeps = withDeadline(deps);
		const [command, ...rest] = argv;
		const parsed = parseArgs(rest);
		return await commandHandler(command)(parsed, rest, commandDeps);
	} catch (error) {
		return reportCliFailure(error, deps.io);
	}
}

/** The shared command deadline starts before any command input is read. */
function withDeadline(deps: CliDependencies): CliDependencies {
	return { ...deps, deadlineAt: deps.deadlineAt ?? (deps.nowMs ?? Date.now)() + 45_000 };
}

function commandHandler(command: string): CommandHandler {
	const handler = COMMAND_HANDLERS.get(command);
	if (!handler) throw new CliUsageError(`Unknown command ${command}`);
	return handler;
}

function isHelpRequest(argv: string[]): boolean {
	return argv.length === 0 || argv[0] === '--help' || argv[0] === '-h' || argv[0] === 'help';
}

async function runDrift(rest: string[], deps: CliDependencies): Promise<CliExitCode> {
	const [subcommand, ...subcommandArgs] = rest;
	if (!subcommand) throw new CliUsageError('drift requires save or compare');
	const driftParsed = parseArgs(subcommandArgs);
	if (subcommand === 'save') return await runDriftSave(driftParsed, deps);
	if (subcommand === 'compare') return await runDriftCompare(driftParsed, deps);
	throw new CliUsageError('drift requires save or compare');
}

async function runSuppliers(parsed: ParsedArgs, _rest: string[], deps: CliDependencies): Promise<CliExitCode> {
	assertOptions(parsed, ['--file', '--out'], ['--force']);
	const file = parsed.values.get('--file');
	const out = parsed.values.get('--out');
	if (requiredSinglePosition(parsed, 'supplier command') !== 'onboard' || !file || !out || !out.toLowerCase().endsWith('.json'))
		throw new CliUsageError('Use suppliers onboard --file domains.txt --out suppliers.json');
	const unique = new Map<string, { primaryDomain: string; name: string; category: string }>();
	for (const line of await readLines(deps.io, file)) {
		const [domain, name, category = '', extra] = line.split('|').map((field) => field.trim());
		if (!domain || domain.endsWith('..') || extra !== undefined)
			throw new CliUsageError('Use domain | name | category, one supplier per line');
		const primaryDomain = domain.toLowerCase().replace(/\.$/, '');
		const item = { primaryDomain, name: name || primaryDomain, category };
		const existing = unique.get(primaryDomain);
		if (existing && (existing.name !== item.name || existing.category !== item.category))
			throw new CliUsageError('Conflicting supplier entries');
		unique.set(primaryDomain, item);
	}
	const roster = supplierRoster.safeParse({ version: 'blackveil-suppliers/v1', suppliers: [...unique.values()] });
	if (!roster.success)
		throw new CliUsageError('Supply 1–20 valid supplier domains, names up to 200 characters and categories up to 120 characters');
	await emit(deps.io, parsed, JSON.stringify(roster.data, null, 2));
	return 0;
}

async function readCalendar(io: CliIo, path: string) {
	const result = calendarSchema.safeParse(await parseJsonFile(io, path));
	if (!result.success) throw new CliUsageError('Invalid renewal calendar. Check version, unique IDs, owners and dates.');
	return result.data;
}

const renewalMediaType = 'application/vnd.blackveil.renewals+json';

async function liveCalendar(deps: CliDependencies) {
	const url = deps.env?.BLACKVEIL_RENEWALS_URL ?? '';
	if (!/^https:\/\/www\.blackveilsecurity\.com\/renewals\/[-\w]{1,128}\/[a-f0-9]{48}\/calendar\.ics$/.test(url))
		throw new CliUsageError('Set BLACKVEIL_RENEWALS_URL to the private subscription from Security trends.');
	try {
		const response = await (deps.fetchFn ?? fetch)(url, {
			headers: { Accept: renewalMediaType },
			redirect: 'error',
			signal: AbortSignal.timeout(15000),
		});
		const type = response.headers.get('content-type')?.split(';', 1)[0]?.trim().toLowerCase();
		if (!response.ok || (type !== renewalMediaType && type !== 'application/json')) throw new Error();
		return { events: calendarSchema.parse(await response.json()).events, accountability: undefined };
	} catch {
		// Fetch diagnostics may include the URL, which is itself a credential.
		throw new Error('Live calendar unavailable. Check connectivity and subscription status.');
	}
}

const runRenewals: CommandHandler = async (parsed, _rest, deps) => {
	assertOptions(parsed, ['--out', '--file'], ['--force', '--live']);
	const [mode] = parsed.positionals;
	const path = parsed.values.get('--file');
	if (Boolean(path) === parsed.flags.has('--live') || parsed.positionals.length !== 1 || (mode !== 'export' && mode !== 'reminders'))
		throw new CliUsageError('Expected renewals reminders|export with either --file <renewals.json> or --live');
	const { events, accountability } = path ? await readCalendar(deps.io, path) : await liveCalendar(deps);
	const now = (deps.now ?? (() => new Date()))().getTime();
	if (mode === 'export') {
		if (!parsed.values.get('--out')?.toLowerCase().endsWith('.ics')) throw new CliUsageError('Expected --out <calendar.ics>');
		if (!events.some((item) => item.due)) throw new CliUsageError('No dated entries to export');
		// emit supplies the final LF.
		await emit(deps.io, parsed, calendarFile(events, now).slice(0, -1));
	} else {
		await emit(deps.io, parsed, JSON.stringify(reminderAgenda(events, now, accountability), null, 2));
	}
	return 0;
};

async function loadPack(deps: CliDependencies, path: string, expected?: string): Promise<EvidencePack> {
	const input = await parseJsonFile(deps.io, path);
	const key = deps.env?.BLACKVEIL_VAULT_PUBLIC_KEY;
	if (!key) throw new CliUsageError('Set BLACKVEIL_VAULT_PUBLIC_KEY from a trusted source before opening a pack.');
	try {
		return await verifyPack(input, expected, key);
	} catch {
		throw new CliVerificationError('Evidence pack failed signature, scope, manifest or attachment verification.');
	}
}

async function verifyChange(parsed: ParsedArgs, deps: CliDependencies, path: string): Promise<CliExitCode> {
	assertOptions(parsed, ['--pack'], []);
	const key = deps.env?.BLACKVEIL_VAULT_PUBLIC_KEY;
	if (!key || !path || parsed.positionals.length !== 2)
		throw new CliUsageError('Supply one change receipt and set BLACKVEIL_VAULT_PUBLIC_KEY.');
	const raw = await parseJsonFile(deps.io, path);
	let change: Change;
	try {
		const receipt = z.strictObject({ change: changeSchema, keyId: z.string(), signature: z.string().length(88) }).parse(raw);
		change = receipt.change;
		const der = decodeFile(key.trim());
		const pub = await crypto.subtle.importKey('spki', der, 'Ed25519', false, ['verify']);
		if (
			(await hashBytes(der)) !== receipt.keyId ||
			!(await crypto.subtle.verify('Ed25519', pub, decodeFile(receipt.signature), changeBytes(change)))
		)
			throw new Error();
	} catch {
		throw new CliVerificationError('Invalid approval, policy or change signature.');
	}
	const now = (deps.now ?? (() => new Date()))().getTime();
	const applied =
		change.state === 'verified' &&
		!!change.approved &&
		!!change.checkedAt &&
		change.checkedAt <= now &&
		!!change.verifiedAt &&
		change.verifiedAt <= change.checkedAt &&
		(!change.restoreRequested || change.restoreRequested.at + 3600000 < now);
	const file = parsed.values.get('--pack');
	let evidence: string | null = null;
	if (file) {
		const { manifest, files } = await loadPack(deps, file);
		if (manifest.tenantId !== change.workspace || manifest.disclosure)
			throw new CliVerificationError('Expected an internal pack from the same workspace.');
		const action = correctiveActions(manifest.records, new Set(files.map((f) => f.id)), now, new Date(now).toISOString().slice(0, 10)).find(
			(a) => a.id === change.task,
		);
		if (
			applied &&
			change.verifiedAt !== null &&
			action?.verified &&
			action.source === 'm365' &&
			action.code === change.policy &&
			action.failedAt <= change.requested.at &&
			action.observedAt >= change.verifiedAt &&
			action.owner === change.requested.by
		)
			evidence = action.record;
	}
	await emit(deps.io, parsed, JSON.stringify({ signature: 'verified', change, applied, evidence }, null, 2));
	return applied && (!file || !!evidence) && ['linked', 'none'].includes(change.ticket) ? 0 : 4;
}

const runResponsePolicy: CommandHandler = async (parsed, _rest, deps) => {
	const [mode, path, type = 'custom_rule'] = parsed.positionals;
	if (mode === 'init' && parsed.positionals.length === 1) {
		assertOptions(parsed, ['--out'], ['--force']);
		await emit(deps.io, parsed, JSON.stringify(defaults(), null, 2));
		return 0;
	}
	assertOptions(parsed, [], []);
	if (
		!path ||
		!((mode === 'check' && parsed.positionals.length === 2) || (mode === 'simulate' && parsed.positionals.length <= 3)) ||
		!/^[a-z0-9_]{1,100}$/.test(type)
	)
		throw new CliUsageError('Expected response-policy init, check <policy.json> or simulate <policy.json> [event_type].');
	const parsedPolicy = responsePolicy.safeParse(await parseJsonFile(deps.io, path));
	if (!parsedPolicy.success) {
		const issue = parsedPolicy.error.issues[0]!;
		throw new CliUsageError('Invalid policy ' + issue.path.join('.') + ' ' + issue.message);
	}
	const p = parsedPolicy.data;
	const at = (deps.now ?? (() => new Date()))().getTime();
	const output = { valid: true, workspaceChecks: 'Publishing checks active members, manager permissions, verified destinations and webhook availability.' };
	await emit(
		deps.io,
		parsed,
		JSON.stringify(
			mode === 'check'
				? output
				: {
						...output,
						at,
						type,
						critical: simulate(p, at, 'critical'),
						high: simulate(p, at, 'high'),
						notifications: { assignment: p.notifyAssignment, approval: p.notifyApproval, overdue: p.notifyOverdue,
							acknowledge: [p.slack && 'Slack button', p.teams && 'Teams signed-in confirmation', p.sms && 'SMS reply ACK followed by the alert code'].filter(Boolean) },
						playbook: playbook(type, p),
					},
			null,
			2,
		),
	);
	return 0;
};

const runIncidents: CommandHandler = async (parsed, _rest, deps) => {
	assertOptions(parsed, ['--out'], ['--force']);
	const path = requiredSinglePosition(parsed, 'signed incident handoff');
	const key = deps.env?.BLACKVEIL_VAULT_PUBLIC_KEY;
	const out = parsed.values.get('--out');
	if (!key || (out && !/\.txt$/i.test(out))) throw new CliUsageError('Set BLACKVEIL_VAULT_PUBLIC_KEY and use a text file for --out.');
	const raw = await parseJsonFile(deps.io, path);
	const now = (deps.now ?? (() => new Date()))().getTime();
	let snapshot: z.infer<typeof snapshotSchema>;
	try {
		const receipt = z.strictObject({ snapshot: snapshotSchema, keyId: z.string(), signature: z.string().length(88) }).parse(raw);
		snapshot = receipt.snapshot;
		const der = decodeFile(key.trim());
		const pub = await crypto.subtle.importKey('spki', der, 'Ed25519', false, ['verify']);
		if (
			snapshot.at > now ||
			snapshot.incident.opened > snapshot.at ||
			receipt.keyId !== (await hashBytes(der)) ||
			!(await crypto.subtle.verify('Ed25519', pub, decodeFile(receipt.signature), incidentBytes(snapshot)))
		)
			throw new Error();
	} catch {
		throw new CliVerificationError('Invalid incident handoff, time or signature.');
	}
	const r = snapshot.incident;
	const next = handoff(r);
	const guide = playbook(r.eventType,r.policy),
		metrics = responseMetrics(r);
	const overdue = r.due !== null && now >= r.due;
	const stale = r.stage !== 'closed' && now - snapshot.at > 900000;
	const iso = (ms: number) => new Date(ms).toISOString();
	const lines = [
		'BLACKVEIL  /  CONFIDENTIAL INCIDENT HANDOFF',
		'Signature verified · captured ' + iso(snapshot.at),
		r.workspace + ' / ' + r.id,
		(r.severity??'critical')+' · '+(r.policyRevision?'Policy v'+r.policyRevision:'Default policy'),
		'Recovery approvals required '+(r.policy?.required??1)+(r.policy?.independent?' · independent':'')+(r.policy?.evidence?' · evidence reference required':''),
		r.eventType + ' · opened ' + iso(r.opened),
		'Responder ' + (r.responder ?? 'UNASSIGNED'),
		next ? 'Next on call if unanswered · ' + next.remaining[0] + ' · ' + iso(next.at) : '',
		labels[r.stage] + (r.due ? ' · due ' + iso(r.due) : ''),
		overdue ? 'OVERDUE at verification time' : '',
		stale ? 'STALE · refresh in the workspace' : '',
		'Acknowledgement (minutes) ' + (metrics.ackMinutes ?? 'pending'),
		'Restoration (minutes) ' + (metrics.recoveryMinutes ?? 'pending'),
		'',
		'PLAYBOOK / ' + guide.name,
		...stages.map((stage) => (stage === r.stage ? '> ' : '  ') + labels[stage] + ' — ' + guide[stage]),
		'',
		'TIMELINE',
		...r.history.map((e) =>
			[iso(e.at), e.by, e.action, e.note, e.evidence,e.previous, e.impact, e.followUp, e.owner, e.due]
				.filter(Boolean)
				.join(' · ')
				.replace(/[\p{Cc}\p{Cf}]/gu, ' '),
		),
	];
	await emit(
		deps.io,
		parsed,
		out ? lines.join('\n') : JSON.stringify({ signature: 'verified', overdue, stale, metrics, guide, next, snapshot }, null, 2),
	);
	return r.stage === 'closed' && r.history.at(-1)?.action === 'review' ? 0 : 4;
};

const runOperations: CommandHandler = async (parsed, _rest, deps) => {
	assertOptions(parsed, ['--out'], ['--force']);
	const path = requiredSinglePosition(parsed, 'signed operations snapshot');
	const key = deps.env?.BLACKVEIL_VAULT_PUBLIC_KEY;
	const out = parsed.values.get('--out');
	if (!key || (out && !/\.html?$/i.test(out))) throw new CliUsageError('Set BLACKVEIL_VAULT_PUBLIC_KEY and use an HTML file for --out.');
	const raw = await parseJsonFile(deps.io, path);
	const now = (deps.now ?? (() => new Date()))().getTime();
	let snapshot: Operations;
	try {
		const receipt = z.strictObject({ snapshot: operationsSchema, keyId: z.string(), signature: z.string().length(88) }).parse(raw);
		snapshot = receipt.snapshot;
		const der = decodeFile(key.trim());
		const pub = await crypto.subtle.importKey('spki', der, 'Ed25519', false, ['verify']);
		if (
			snapshot.at > now ||
			receipt.keyId !== (await hashBytes(der)) ||
			!(await crypto.subtle.verify('Ed25519', pub, decodeFile(receipt.signature), operationsBytes(snapshot)))
		)
			throw new Error();
	} catch {
		throw new CliVerificationError('Invalid operations snapshot, time or signature.');
	}
	const stale = now - snapshot.at > 86400000;
	const incomplete =
		stale ||
		!snapshot.controls?.length ||
		snapshot.controls.some((row) => !row.current || !row.proof || row.unknown > 0) ||
		Object.values(snapshot).includes(null) ||
		snapshot.calendar?.covered === null ||
		snapshot.review?.status === 'Archive unavailable';
	await emit(
		deps.io,
		parsed,
		out ? renderOperations(snapshot, stale) : JSON.stringify({ signature: 'verified', stale, incomplete, snapshot }, null, 2),
	);
	return incomplete ? 4 : 0;
};

const runVault: CommandHandler = async (parsed, _rest, deps) => {
	const [mode, path, id] = parsed.positionals;
	if (mode === 'change') return verifyChange(parsed, deps, path ?? '');
	const readiness = mode === 'controls' || mode === 'remediation';
	assertOptions(parsed, mode === 'extract' ? ['--sha256', '--out'] : readiness ? ['--sha256','--through','--require'] : ['--sha256'], []);
	if (!path || (mode !== 'verify' && mode !== 'scan' && mode !== 'extract' && !readiness) || (mode === 'extract' && parsed.positionals.length !== 3))
		throw new CliUsageError('Expected vault verify, controls, remediation, scan or extract with a signed pack');
	const expected = parsed.values.get('--sha256');
	if (mode !== 'extract' && expected && parsed.positionals.length > 2)
		throw new CliUsageError('Check each pinned volume separately');
	const { manifest, digest, files, signature } = await loadPack(deps, path, expected);
	const now = (deps.now ?? (() => new Date()))().getTime();
	const expired = !!manifest.disclosure && manifest.disclosure.expiresAt <= now;
	async function inspect(attachments: EvidencePack['files']) {
		if (mode !== 'scan') return;
		if (!deps.scanFile) throw new Error('Local ClamAV is unavailable');
		for (const file of attachments) {
			if (!(await deps.scanFile(decodeFile(file.base64)))) throw new CliVerificationError('Local scanner blocked an attachment');
		}
	}
	await inspect(files);
	if (mode === 'extract') {
		if (expired) throw new CliVerificationError('External share expired');
		const out = parsed.values.get('--out');
		const file = files.find((f) => f.id === id);
		if (!out?.endsWith('.bin') || !deps.io.writePrivateFile) throw new CliUsageError('Choose a new .bin output file');
		if (!file) throw new CliUsageError('Attachment unavailable in this volume');
		const item = manifest.records.find((r) => r.id === id);
		if (!item || statusOf(item, now) !== 'verified') throw new CliVerificationError('Evidence is no longer current');
		await deps.io.writePrivateFile(out, decodeFile(file.base64));
		deps.io.stderr('Extracted verified bytes. Inspect the file safely before opening.\n');
		return 0;
	}
	const volumes = new Map([[manifest.volume, digest]]);
	const included = new Set(files.map((file) => file.id));
	const scope = (m: EvidencePack['manifest']) => JSON.stringify({ ...m, generatedAt: 0, volume: 0 });
	for (const extra of parsed.positionals.slice(2)) {
		const part = await loadPack(deps, extra);
		await inspect(part.files);
		if (volumes.has(part.manifest.volume) || scope(part.manifest) !== scope(manifest))
			throw new CliVerificationError('Duplicate volume or inconsistent evidence scope');
		volumes.set(part.manifest.volume, part.digest);
		for (const file of part.files) {
			if (included.has(file.id)) throw new CliVerificationError('Repeated evidence across volumes');
			included.add(file.id);
		}
	}
	const today = new Date(now).toISOString().slice(0,10);
	const through = parsed.values.get('--through') ?? today;
	if(!/^\d{4}-\d\d-\d\d$/.test(through) || !Number.isFinite(Date.parse(through)) || new Date(through).toISOString().slice(0,10)!==through || through < today)
		throw new CliUsageError('Use a current or future UTC date for --through');
	const controls=controlReadiness(manifest.records,now,through);
	const actions=correctiveActions(manifest.records,included,now,through);
	const required = parsed.values.get('--require')?.split(',') ?? [];
	if(required.some(s=>!['m365','psa','remediation'].includes(s)))throw new CliUsageError('Expected m365, psa or remediation in --require');
	const missing=required.filter(s=>!controls.some(c=>c.source===s));
	const sharingValid = !manifest.disclosure || manifest.disclosure.expiresAt > Math.max(now, Date.parse(through));
	const controlsReady=!!controls.length && !missing.length && sharingValid && volumes.size===manifest.volumes && controls.every(c=>c.ready&&included.has(c.id));
	if(mode==='remediation'){
		const proofReady=controlsReady && actions.length>0 && actions.every(a=>a.verified);
		await emit(deps.io,parsed,JSON.stringify({signature:'verified',month:manifest.month,through,expired,missing,proofReady,actions},null,2));
		return proofReady?0:4;
	}
	const records = manifest.records.map((r) => ({
		id: r.id, sha256: r.sha256, status: statusOf(r, now), expires: r.expires, included: included.has(r.id),
	}));
	await emit(deps.io, parsed, JSON.stringify({
		signature: 'verified', keyId: signature?.keyId, audience: manifest.disclosure?.audience, expired,
		locallyScanned: mode === 'scan' ? included.size : 0,
		controls, controlsReady, through, missing,
		integrity: 'matched', pinned: !!expected, digest, month: manifest.month, subjectId: manifest.subjectId,
		volume: manifest.volume, volumes: manifest.volumes, checkedVolumes: Object.fromEntries(volumes), records,
	}, null, 2));
	if(mode==='controls') return controlsReady ? 0 : 4;
	return expired || volumes.size !== manifest.volumes || records.some((r) => r.status !== 'verified' || !r.included) ? 4 : 0;
};

async function runMonthlyReview(parsed: ParsedArgs, deps: CliDependencies): Promise<CliExitCode> {
	assertOptions(parsed, ['--out', '--file', '--insurer', '--calendar', '--pack'], ['--force', '--live']);
	if (parsed.values.has('--calendar') && parsed.flags.has('--live')) throw new CliUsageError('Choose --calendar or --live');
	const insurer = parsed.values.get('--insurer');
	if (insurer !== undefined && insurer !== 'aig-nz' && insurer !== 'chubb-nz') throw new CliUsageError('Use --insurer aig-nz or chubb-nz');
	const file = parsed.values.get('--file');
	const roster = file ? supplierRoster.safeParse(await parseJsonFile(deps.io, file)) : null;
	if (roster && !roster.success) throw new CliUsageError('Invalid supplier register');
	const [month, ...paths] = parsed.positionals;
	const out = parsed.values.get('--out');
	if (!out || !/\.html?$/i.test(out)) throw new CliUsageError('Expected --out <review.html>');
	const now = (deps.now ?? (() => new Date()))();
	if (!month || !/^[1-9]\d{3}-(0[1-9]|1[0-2])$/.test(month) || month >= now.toISOString().slice(0, 7))
		throw new CliUsageError('Review requires a completed UTC month (YYYY-MM)');
	if (!paths.length || paths.length > 250) throw new CliUsageError('Supply 1 to 250 evidence files');
	const prior = new Date(Date.parse(month + '-01T00:00:00Z') - 1).toISOString().slice(0, 7);
	const records: ReviewSnapshot[] = [];
	const observations = new Set<string>();
	for (const path of paths) {
		const evidence = await loadVerifiedEvidence(deps.io, path);
		if (evidence.source.tool !== 'scan_domain') throw new CliUsageError('Review evidence must come from scan_domain');
		const result = ScanResultSchema.safeParse(evidence.result);
		if (!result.success) throw new CliUsageError('Invalid scan evidence');
		const scan = result.data;
		if (![month, prior].includes(scan.timestamp.slice(0, 7))) throw new CliUsageError(`Expected scans from ${month} or ${prior}`);
		const key = JSON.stringify([scan.domain.toLowerCase().replace(/\.$/, ''), Date.parse(scan.timestamp)]);
		if (observations.has(key)) throw new CliUsageError('Duplicate domain and scan time');
		observations.add(key);
		records.push({ scan, digest: evidence.integrity.digest, origin: evidence.source.endpointOrigin });
	}
	const path = parsed.values.get('--calendar');
	const source = path ? await readCalendar(deps.io, path) : parsed.flags.has('--live') ? await liveCalendar(deps) : undefined;
	const calendar = source ? { ...source, now: now.getTime(), live: parsed.flags.has('--live') } : undefined;
	const packPath = parsed.values.get('--pack');
	const pack = packPath ? await loadPack(deps, packPath) : undefined;
	if (pack?.manifest.disclosure && pack.manifest.disclosure.expiresAt <= now.getTime()) throw new CliVerificationError('External share expired');
	if (pack && (pack.manifest.month !== month || pack.manifest.subjectId !== null))
		throw new CliUsageError('Expected a monthly evidence pack for the requested review period');
	const report = await renderMonthlyReview(month, records, roster?.data.suppliers, insurer, calendar, pack, now.getTime());
	await emit(deps.io, parsed, report.html);
	return report.incomplete ? 4 : 0;
}

async function runEvidence(rest: string[], deps: CliDependencies): Promise<CliExitCode> {
	const [subcommand, ...subcommandArgs] = rest;
	if (subcommand === 'review') return runMonthlyReview(parseArgs(subcommandArgs), deps);
	if (subcommand === 'brief') {
		const parsed = parseArgs(subcommandArgs);
		assertOptions(parsed, ['--out'], ['--force']);
		const path = requiredSinglePosition(parsed, 'evidence file');
		const out = parsed.values.get('--out');
		if (!out || !/\.html?$/i.test(out)) throw new CliUsageError('Expected --out <brief.html>');
		const evidence = await loadVerifiedEvidence(deps.io, path);
		if (evidence.source.tool !== 'scan_domain') throw new CliUsageError('Brief evidence must come from scan_domain');
		const scan = ScanResultSchema.safeParse(evidence.result);
		if (!scan.success) throw new CliUsageError('Invalid scan evidence');
		const brief = renderBrief(scan.data, evidence.integrity.digest);
		await emit(deps.io, parsed, brief.html);
		return brief.incomplete ? 4 : 0;
	}
	if (subcommand !== 'verify') throw new CliUsageError('evidence requires verify, brief or review');
	return await runEvidenceVerify(parseArgs(subcommandArgs), deps);
}

type CommandHandler = (parsed: ParsedArgs, rest: string[], deps: CliDependencies) => Promise<CliExitCode>;

const COMMAND_HANDLERS: ReadonlyMap<string, CommandHandler> = new Map<string, CommandHandler>([
	['scan', (parsed, _rest, deps) => runScan(parsed, deps)],
	['check', (parsed, _rest, deps) => runCheck(parsed, deps)],
	['batch', (parsed, _rest, deps) => runBatch(parsed, deps)],
	['policy', (parsed, _rest, deps) => runPolicy(parsed, deps)],
	['drift', (_parsed, rest, deps) => runDrift(rest, deps)],
	['evidence', (_parsed, rest, deps) => runEvidence(rest, deps)],
	['renewals', runRenewals],
	['response-policy',runResponsePolicy],
	['incidents',runIncidents],
	['operations', runOperations],
	['vault', runVault],
	['suppliers',runSuppliers],
]);

/** Write the diagnostic for a failed invocation and return its exit code (1 verification, 2 usage, 3 everything else). */
function reportCliFailure(error: unknown, io: CliIo): CliExitCode {
	if (error instanceof CliVerificationError) {
		io.stderr(`${sanitizeDiagnostic(error.message)}\n`);
		return 1;
	}
	if (error instanceof CliUsageError) {
		io.stderr(`${sanitizeDiagnostic(error.message)}\nRun blackveil --help for usage.\n`);
		return 2;
	}
	if (error instanceof McpClientError) {
		io.stderr(`${sanitizeDiagnostic(error.message)}\n`);
		return 3;
	}
	io.stderr(`${sanitizeDiagnostic(error instanceof Error ? error.message : 'Unexpected CLI failure')}\n`);
	return 3;
}
