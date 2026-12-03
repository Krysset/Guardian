import type { Schema } from '#lib/api/client.ts';

// The profile form of the account page (AC1) and of an account in the admin area (AD2): the same fields,
// edited as text and sent as only what changed.

export type ProfileFields = {
	username: string;
	display_name: string;
	given_name: string;
	family_name: string;
	locale: string;
	zoneinfo: string;
};

/** The account's profile as form fields: empty strings for what is not set. */
export function profileFields(a: Schema<'Account'>): ProfileFields {
	return {
		username: a.username,
		display_name: a.display_name ?? '',
		given_name: a.given_name ?? '',
		family_name: a.family_name ?? '',
		locale: a.locale ?? '',
		zoneinfo: a.zoneinfo ?? ''
	};
}

/** The fields of form that differ from saved, trimmed: the body of the change. */
export function changedFields<T extends Record<string, string>>(form: T, saved: T): Partial<T> {
	return Object.fromEntries(
		Object.entries(form)
			.map(([k, v]) => [k, v.trim()])
			.filter(([k, v]) => v !== saved[k])
	) as Partial<T>;
}
