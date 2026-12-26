// SPDX-License-Identifier: BUSL-1.1
import {
	OAUTH_CLIENT_ID_METADATA_DOCUMENT_SUPPORTED,
	OAUTH_CODE_CHALLENGE_METHODS_SUPPORTED,
	OAUTH_GRANT_PROFILES_SUPPORTED,
	OAUTH_GRANT_TYPES_SUPPORTED,
	OAUTH_RESPONSE_TYPES_SUPPORTED,
	OAUTH_SCOPES_SUPPORTED,
	OAUTH_TOKEN_AUTH_METHODS_SUPPORTED,
} from '../lib/config';
import { RENEWAL_GRANT_TYPE, RENEWAL_SCOPE } from './kept-sign-in';

/**
 * Resolve the canonical OAuth issuer URL. When `envIssuer` is provided it wins (trailing
 * slash stripped); otherwise the issuer is derived from the request URL's origin. Deriving
 * from the request means the `Host` header influences the advertised `authorization_endpoint`
 * and `token_endpoint` in discovery metadata — in production, always set `OAUTH_ISSUER` to
 * prevent Host-header spoofing from injecting attacker-controlled endpoint URLs. Cloudflare's
 * route binding normally constrains Host, but setting `OAUTH_ISSUER` is the hardening path.
 */
export function resolveIssuer(requestUrl: string, envIssuer?: string): string {
	if (envIssuer && envIssuer.length > 0) return envIssuer.replace(/\/$/, '');
	const url = new URL(requestUrl);
	return `${url.protocol}//${url.host}`;
}

/**
 * Strict variant of `resolveIssuer` that enforces host-pinning when `configured` is set.
 * When the request's `Host` does not match the configured issuer's host, throws so that a
 * spoofed Host header cannot bypass the pin and reach attacker-controlled endpoints.
 */
export function resolveIssuerStrict(requestUrl: string, configured: string | undefined): string {
	const issuer = resolveIssuer(requestUrl, configured);
	if (configured) {
		const reqHost = new URL(requestUrl).host;
		const issHost = new URL(issuer).host;
		if (reqHost !== issHost) {
			throw new Error('Invalid issuer: request host does not match configured OAUTH_ISSUER');
		}
	}
	return issuer;
}

/**
 * Build RFC 8414 OAuth 2.0 Authorization Server Metadata for the given issuer. Claude asks to keep
 * a sign-in only when `offline_access` is listed HERE; the protected-resource metadata never lists it.
 */
export function buildAuthorizationServerMetadata(issuer: string, renewable = false): Record<string, unknown> {
	return {
		issuer,
		authorization_endpoint: `${issuer}/oauth/authorize`,
		token_endpoint: `${issuer}/oauth/token`,
		registration_endpoint: `${issuer}/oauth/register`,
		scopes_supported: [...OAUTH_SCOPES_SUPPORTED, ...(renewable ? [RENEWAL_SCOPE] : [])],
		response_types_supported: [...OAUTH_RESPONSE_TYPES_SUPPORTED],
		grant_types_supported: [...OAUTH_GRANT_TYPES_SUPPORTED, ...(renewable ? [RENEWAL_GRANT_TYPE] : [])],
		// Enterprise Managed Auth: an IdP checks for this profile before it issues an ID-JAG for us.
		authorization_grant_profiles_supported: [...OAUTH_GRANT_PROFILES_SUPPORTED],
		token_endpoint_auth_methods_supported: [...OAUTH_TOKEN_AUTH_METHODS_SUPPORTED],
		code_challenge_methods_supported: [...OAUTH_CODE_CHALLENGE_METHODS_SUPPORTED],
		authorization_response_iss_parameter_supported: true,
		client_id_metadata_document_supported: OAUTH_CLIENT_ID_METADATA_DOCUMENT_SUPPORTED,
		service_documentation: 'https://github.com/MadaBurns/bv-mcp',
	};
}

/** Build RFC 9728 OAuth 2.0 Protected Resource Metadata pointing at the `/mcp` resource. */
export function buildProtectedResourceMetadata(issuer: string): Record<string, unknown> {
	return {
		resource: `${issuer}/mcp`,
		authorization_servers: [issuer],
		scopes_supported: [...OAUTH_SCOPES_SUPPORTED],
		bearer_methods_supported: ['header'],
	};
}
