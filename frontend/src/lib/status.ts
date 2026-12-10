// An account's status in words, the same on the list (AD1) and the account's page (AD2).

export type AccountLike = { status: string; must_change_password?: boolean };

export function accountStatus(a: AccountLike): { text: string; cls: 'ok' | 'hl' | 'mute' } {
	if (a.status === 'pending') return { text: 'Waiting for email confirmation', cls: 'hl' };
	if (a.status === 'disabled') return { text: 'Disabled', cls: 'mute' };
	if (a.must_change_password) return { text: 'Must choose a new password', cls: 'hl' };
	return { text: 'Active', cls: 'ok' };
}
