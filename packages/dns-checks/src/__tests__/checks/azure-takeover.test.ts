// SPDX-License-Identifier: BUSL-1.1

/**
 * Azure names in the takeover check. SCORE-BEARING. Only App Service documents that a published
 * verification ID stops another subscription from claiming a name. A stopped app still exists,
 * so nobody else can claim its name either.
 */

import { describe, it, expect } from 'vitest';
import { checkSubdomainTakeover } from '../../checks/check-subdomain-takeover';
import type { DNSQueryFunction, FetchFunction } from '../../types';

const HOST = 'app.example.com';
const APP = 'demo-app.azurewebsites.net';
const API = 'demo-api.azure-api.net';
const CONTAINER = 'demo.happyplant.westeurope.azurecontainerapps.io';
const ID = '7A0573F1F669F3FB9CC3841DEBDF60E2'.repeat(2);

const STOPPED_PAGE =
	'<!DOCTYPE html><html><head><title>Web App - Unavailable</title></head><body><h1 id="unavailable">Error 403 - This web app is stopped.</h1></body></html>';
const page =
	(body: string, status: number): FetchFunction =>
	async () =>
		new Response(body, { status });

/** One alias; `answers` by `TYPE name`. A target without an A answer does not resolve. */
function run(target: string, answers: Record<string, string[]>, fetchFn: FetchFunction = page('', 200)) {
	const zone: Record<string, string[]> = { [`CNAME ${HOST}`]: [`${target}.`], ...answers };
	const query: DNSQueryFunction = async (name, type) => zone[`${type} ${name}`] ?? [];
	return checkSubdomainTakeover('example.com', query, { subdomains: [HOST], fetchFn });
}

describe('a dead Azure name with an ownership record', () => {
	it.each<[string, string]>([
		['as published', ID],
		['in quotes', `"${ID}"`],
		['in lower case', ID.toLowerCase()],
	])('App Service with a verification ID %s stays low', async (_label, id) => {
		const result = await run(APP, { [`TXT asuid.${HOST}`]: [id] });
		expect(result.findings.map((f) => f.severity)).toEqual(['low']);
		expect(result.score).toBe(95);
	});

	it('App Service finds the ID beside another record', async () => {
		const result = await run(APP, { [`TXT asuid.${HOST}`]: ['v=spf1 -all', ID] });
		expect(result.score).toBe(95);
	});

	it.each<[string, string]>([
		['an SPF record from a wildcard', 'v=spf1 -all'],
		['a word', 'owner'],
		['too few digits', ID.slice(1)],
		['an ID inside other text', `id=${ID}`],
	])('App Service with %s is high', async (_label, txt) => {
		const result = await run(APP, { [`TXT asuid.${HOST}`]: [txt] });
		expect(result.findings.map((f) => f.severity)).toEqual(['high']);
		expect(result.score).toBe(75);
	});

	it.each<[string, string, string]>([
		['API Management, apimuid', API, 'apimuid'],
		['API Management, asuid', API, 'asuid'],
		['Container Apps, asuid', CONTAINER, 'asuid'],
	])('%s is not called safe', async (_label, target, label) => {
		const result = await run(target, { [`TXT ${label}.${HOST}`]: [ID] });
		expect(result.findings.map((f) => f.severity)).toEqual(['high']);
		expect(JSON.stringify(result.findings)).not.toMatch(/not a takeover risk|not_exploitable/);
		expect(result.score).toBe(75);
	});
});

describe('a stopped Azure site', () => {
	const RESOLVES = { [`A ${APP}`]: ['192.0.2.10'] };

	it('that resolves is reported as stopped, and costs nothing', async () => {
		const result = await run(APP, RESOLVES, page(STOPPED_PAGE, 403));
		const stopped = result.findings.find((f) => f.title.startsWith('Stopped Azure site'));
		expect(stopped?.severity).toBe('info');
		expect(stopped?.title).toContain(HOST);
		expect(stopped?.metadata?.verificationStatus).toBe('not_exploitable');
		expect(result.findings.every((f) => f.severity === 'info')).toBe(true);
		expect(result.findings.some((f) => f.title.startsWith('No dangling aliases'))).toBe(true);
		expect(result.score).toBe(100);
	});

	it('that was deleted and does not resolve stays high', async () => {
		const result = await run(APP, {}, page(STOPPED_PAGE, 403));
		expect(result.findings.map((f) => [f.severity, f.title])).toEqual([['high', `Dangling CNAME: ${HOST} → ${APP}`]]);
		expect(result.score).toBe(75);
	});

	it('the page for a name no site is bound to stays high', async () => {
		const result = await run(APP, RESOLVES, page('<title>404 Web Site not found</title>', 404));
		expect(result.findings.map((f) => f.severity)).toEqual(['high']);
		expect(result.score).toBe(75);
	});

	it('a live page that quotes the sentence is not called stopped', async () => {
		const result = await run(APP, RESOLVES, page('<p>Seeing "This web app is stopped"? Read our guide.</p>', 200));
		expect(result.findings.some((f) => f.title.startsWith('Stopped Azure site'))).toBe(false);
		expect(result.score).toBe(100);
	});

	it('the bare "Unavailable" title says nothing about deletion', async () => {
		const result = await run(APP, RESOLVES, page('<title>Web App - Unavailable</title>', 403));
		expect(result.findings.every((f) => f.severity === 'info')).toBe(true);
		expect(result.findings.some((f) => f.title.startsWith('Stopped Azure site'))).toBe(false);
	});
});

describe('a host name that contains "altname"', () => {
	const refuse =
		(message: string): FetchFunction =>
		async () => {
			throw new Error(message);
		};
	const RESOLVES = { [`A ${APP}`]: ['10.0.0.5'] };

	it.each([
		'Blocked non-public scan target: www.altname-shop.example',
		'Blocked non-public scan target: altname.example',
		'getaddrinfo ENOTFOUND shop-altname.example',
		'connect ECONNREFUSED my_altnames.example:443',
		'getaddrinfo ENOTFOUND subjectaltname.example',
	])('is not a certificate fault: %s', async (message) => {
		const result = await run(APP, RESOLVES, refuse(message));
		expect(result.findings.every((f) => f.severity === 'info')).toBe(true);
		expect(result.score).toBe(100);
	});

	it.each([
		"Hostname/IP does not match certificate's altnames: Host: www.altname-shop.example. is not in the cert's altnames: DNS:*.azurewebsites.net",
		'write EPROTO [ERR_TLS_CERT_ALTNAME_INVALID]',
		'subjectAltName does not match www.altname-shop.example',
	])('a real certificate mismatch stays high: %s', async (message) => {
		const result = await run(APP, RESOLVES, refuse(message));
		expect(result.findings.map((f) => f.severity)).toEqual(['high']);
		expect(result.score).toBe(75);
	});
});
