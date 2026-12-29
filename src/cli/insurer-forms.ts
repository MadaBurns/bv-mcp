// SPDX-License-Identifier: BUSL-1.1

/** Original preparation prompts for selected sections. Never treat DNS as an attestation. */
export const insurerForms = {
	'aig-nz': {
		name: 'AIG NZ CyberEdge',
		source:
			'https://www.aig.co.nz/content/dam/aig/apac/new-zealand/new-documents/cyber-mid-market-application-0224-final.pdf.coredownload.pdf',
		questions: [
			['recovery', 'p. 4, 1', 'How are backups isolated or kept offline? Record the recovery procedure and incident plan.'],
			['access', 'p. 4, 2', 'Which employee, vendor and hosted-service access paths require MFA? List exceptions.'],
			['training', 'p. 5, 5', 'When did staff last complete phishing training and a simulation?'],
			['filtering', 'p. 5, 6', 'How are external messages marked and dangerous attachments blocked?'],
			['providers', 'p. 7', 'Which outside providers operate critical services? Match each to a service and owner.'],
		],
	},
	'chubb-nz': {
		name: 'Chubb NZ Cyber ERM',
		source:
			'https://www.chubb.com/content/dam/chubb-sites/chubb-com/nz-en/business/fin-lines/chubb-cyber-enterprise-risk-management-standard-cyber-prop-form.pdf',
		questions: [
			['remote', 'p. 4', 'Which remote access safeguards cover contractors, suppliers and privileged accounts?'],
			['factors', 'p. 5, 11', 'Can losing a single device compromise more than one authentication factor?'],
			['mail', 'p. 5, 12', 'Where do you enforce SPF and DKIM? Attach sending tests and explain any exceptions.'],
			['webmail', 'p. 5, 12', 'How do you protect webmail and quarantine suspicious messages?'],
			['restore', 'p. 6, 15–16', 'Which backup copies resist alteration? Record the latest full restore test and outcome.'],
		],
	},
} as const;

export type Insurer = keyof typeof insurerForms;

export const supplierChecklist = [
	'Confirm the legal entity, service owner and approved domains.',
	'Record data access, subprocessors and privileged accounts.',
	'Request current security evidence and an incident contact.',
	'Agree on remediation owners, review dates and an access removal plan.',
].join('\n');
