// SPDX-License-Identifier: BUSL-1.1

/**
 * MX record check tool for MCP server.
 * Thin wrapper around @blackveil/dns-checks — delegates core logic to the shared package.
 * Adds provider detection post-processing on top of the package result.
 */

import { checkMX, createFinding } from '@blackveil/dns-checks';
import type { CheckResult } from '../lib/scoring';
import { queryDnsRecords } from '../lib/dns';
import { makeQueryDNS } from '../lib/dns-query-adapter';
import type { QueryDnsOptions } from '../lib/dns-types';
import { detectProviderMatches, loadProviderSignatures } from '../lib/provider-signatures';
import { logEvent } from '../lib/log';
import { matchBounceRouteForMxHost } from './provider-guides';

export interface CheckMxOptions {
	providerSignaturesUrl?: string;
	providerSignaturesAllowedHosts?: string[];
	providerSignaturesSha256?: string;
}

/** Check MX record configuration for a domain */
export async function checkMx(domain: string, options?: CheckMxOptions, dnsOptions?: QueryDnsOptions): Promise<CheckResult> {
	const timeout = dnsOptions?.timeoutMs ?? 5000;

	// Run core MX check from shared package
	const baseResult = await checkMX(
		domain,
		makeQueryDNS(dnsOptions),
		{ timeout },
	) as CheckResult;

	// Early return if MX check already returned critical/error findings (no MX records, etc.)
	// Only add provider detection when we have meaningful MX records
	const hasCritical = baseResult.findings.some((f) => f.severity === 'critical');
	// A transient MX-query failure is now marked inconclusive (checkStatus:'error') by the package
	// check — skip provider-detection augmentation and propagate it rather than sniffing a title.
	const isInconclusive = baseResult.checkStatus === 'error';
	if (hasCritical || isInconclusive) {
		return baseResult;
	}

	// Provider detection post-processing
	const findings = [...baseResult.findings];
	let providerDetectionFailed = false;

	try {
		// Re-query MX records to get raw strings for provider matching
		const mxAnswers = await queryDnsRecords(domain, 'MX', dnsOptions);
		const mxTargets = mxAnswers.map((answer) => {
			const parts = answer.split(' ');
			return (parts.slice(1).join(' ') || '').replace(/\.$/, '').toLowerCase();
		}).filter(Boolean);

		if (mxTargets.length > 0) {
			const providerSignatures = await loadProviderSignatures({
				sourceUrl: options?.providerSignaturesUrl,
				allowedHosts: options?.providerSignaturesAllowedHosts,
				expectedSha256: options?.providerSignaturesSha256,
			});
			// A bounce (MAIL FROM) route receives bounces for mail sent through a service; it is
			// not where the domain receives mail, so it never counts as an inbound provider.
			const bounceRoutes = new Map<string, string[]>();
			const inboundTargets: string[] = [];
			for (const target of mxTargets) {
				const service = matchBounceRouteForMxHost(target);
				if (service === null) {
					inboundTargets.push(target);
					continue;
				}
				bounceRoutes.set(service, [...(bounceRoutes.get(service) ?? []), target]);
			}
			const inboundMatches = detectProviderMatches(inboundTargets, providerSignatures.inbound);

			if (bounceRoutes.size > 0) {
				const serviceNames = [...bounceRoutes.keys()].join(', ');
				const evidence = [...bounceRoutes].map(([service, hosts]) => `${service}: ${hosts.join(', ')}`).join('; ');
				findings.push(
					createFinding(
						'mx',
						'Bounce route for a sending service detected',
						'info',
						`Bounce route for mail sent through: ${serviceNames}. Evidence: ${evidence}. This is where bounces return, not where the domain receives mail.`,
						{
							detectionType: 'bounce',
							providers: [...bounceRoutes].map(([service, hosts]) => ({ name: service, matches: hosts })),
						},
					) as (typeof findings)[0],
				);
			}

			if (inboundMatches.length > 0) {
				const providerNames = inboundMatches.map((m) => m.provider).join(', ');
				const evidence = inboundMatches.map((m) => `${m.provider}: ${m.matches.join(', ')}`).join('; ');
				const providerConfidence = providerSignatures.source === 'runtime' ? 0.95 : providerSignatures.source === 'stale' ? 0.75 : 0.7;

				findings.push(
					createFinding('mx', 'Managed email provider detected', 'info', `Inbound provider(s): ${providerNames}. Evidence: ${evidence}.`, {
						detectionType: 'inbound',
						providers: inboundMatches.map((m) => ({ name: m.provider, matches: m.matches })),
						providerConfidence,
						signatureSource: providerSignatures.source,
						signatureVersion: providerSignatures.version,
						signatureFetchedAt: providerSignatures.fetchedAt,
					}) as (typeof findings)[0],
				);
			}

			if (providerSignatures.degraded) {
				providerDetectionFailed = true;
				findings.push(
					createFinding(
						'mx',
						'Provider signature source unavailable',
						'info',
						`Provider detection used ${providerSignatures.source === 'stale' ? 'stale cached' : 'built-in fallback'} signatures.`,
						{
							detectionType: 'inbound',
							providerConfidence: providerSignatures.source === 'stale' ? 0.55 : 0.45,
							signatureSource: providerSignatures.source,
							signatureVersion: providerSignatures.version,
							signatureFetchedAt: providerSignatures.fetchedAt,
						},
					) as (typeof findings)[0],
				);
			}
		}
	} catch (err) {
		// Provider detection failure is non-critical — return base result with warning log
		providerDetectionFailed = true;
		logEvent({
			timestamp: new Date().toISOString(),
			severity: 'warn',
			category: 'provider-detection',
			domain,
			tool: 'check_mx',
			error: err instanceof Error ? err.message : String(err),
			details: { phase: 'provider_detection' },
		});
	}

	return {
		...baseResult,
		findings,
		...(providerDetectionFailed ? { metadata: { providerDetectionFailed: true } } : {}),
	};
}
