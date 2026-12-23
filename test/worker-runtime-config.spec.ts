// SPDX-License-Identifier: BUSL-1.1

import { describe, expect, it } from 'vitest';
import {
	certificateIndexOptions,
	ctSourceOptions,
	resolveCertstreamAuthToken,
	resolveOAuthAvailability,
	resolveQuotaShardRouting,
} from '../src/worker/runtime-config';

describe('worker runtime configuration', () => {
	it('preserves OAuth disabled, misconfigured, and ready states', () => {
		expect(resolveOAuthAvailability({})).toBe('disabled');
		expect(resolveOAuthAvailability({ ENABLE_OAUTH: 'true' })).toBe('misconfigured');
		expect(resolveOAuthAvailability({ ENABLE_OAUTH: 'true', OAUTH_SIGNING_SECRET: 'a'.repeat(32) })).toBe('ready');
	});

	it('preserves default-off quota routing and reads the dedicated certstream token', () => {
		expect(resolveQuotaShardRouting({})).toMatchObject({ enabled: false });
		expect(resolveQuotaShardRouting({ QUOTA_SHARDING_ENABLED: 'true', QUOTA_SHARD_SALT: 'salt' })).toEqual({ enabled: true, salt: 'salt' });
		expect(resolveCertstreamAuthToken({ BV_CERTSTREAM_ADMIN_KEY: 'dedicated' })).toBe('dedicated');
	});

	it('scopes credentials to configured CT readers', () => {
		const keys = { BV_CERTSTREAM_ADMIN_KEY: 'dedicated', CERTSPOTTER_TOKEN: 'provider' };
		const certstream = { fetch: async () => Response.json({}) } as unknown as Fetcher;
		expect(certificateIndexOptions(keys)).toEqual({});
		expect(ctSourceOptions(keys)).toEqual({ certspotterToken: 'provider' });
		expect(certificateIndexOptions({ ...keys, BV_CERTSTREAM: certstream })).toEqual({ certstream, certstreamAuthToken: 'dedicated' });
		expect(ctSourceOptions({ CERTSPOTTER_TOKEN: '' })).toEqual({});
	});

	it('never sends an owner key to the certificate index when the dedicated key is missing', () => {
		const ownerKeyOnly = { BV_INTERNAL_DEV_KEY: 'owner-key', BV_CERTSTREAM_ADMIN_KEY: '' };
		expect(resolveCertstreamAuthToken(ownerKeyOnly)).toBeUndefined();
	});
});
