// SPDX-License-Identifier: BUSL-1.1

import { z } from 'zod';

const domain = z
	.string()
	.trim()
	.toLowerCase()
	.transform((value) => value.replace(/\.$/, ''))
	.pipe(
		z
			.string()
			.max(253)
			.regex(/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/),
	);

export const supplierRoster = z
	.object({
		version: z.literal('blackveil-suppliers/v1'),
		suppliers: z
			.array(
				z
					.object({
						primaryDomain: domain,
						name: z.string().trim().min(1).max(200),
						category: z.string().trim().max(120),
					})
					.strict(),
			)
			.min(1)
			.max(20),
	})
	.strict()
	.refine(({ suppliers }) => new Set(suppliers.map((row) => row.primaryDomain)).size === suppliers.length, 'Duplicate supplier domain');

export type Supplier = z.infer<typeof supplierRoster>['suppliers'][number];
