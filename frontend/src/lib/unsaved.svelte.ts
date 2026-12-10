// Asks before leaving a page with unsaved edits, a two-factor setup half done, or a secret not yet stored.
// Inside the management UI it asks with the app's own dialog; reloading, closing the tab or typing an address
// gets the browser's own question.

import { beforeNavigate, goto } from '$app/navigation';
import { askConfirm } from '#lib/confirm.svelte.ts';

export type Leaving = { title?: string; message?: string; confirm?: string };

/** Call during component setup. `pending` returns false when leaving is fine, otherwise true or what to ask. */
export function guardLeaving(pending: () => boolean | Leaving) {
	let allowed = false;
	beforeNavigate((nav) => {
		const p = pending();
		if (!p || allowed || (nav.to && nav.from && nav.to.url.href === nav.from.url.href)) {
			allowed = false;
			return;
		}
		nav.cancel();
		if (nav.willUnload || !nav.to) return;
		const to = nav.to.url;
		const ask: Leaving = typeof p === 'object' ? p : {};
		askConfirm({
			title: ask.title ?? 'Leave without saving?',
			message: ask.message ?? 'Your changes on this page are not saved yet.',
			confirm: ask.confirm ?? 'Leave'
		}).then((ok) => {
			if (!ok) return;
			allowed = true;
			// The same kind of move as the one cancelled: back or forward, or a link.
			if (nav.type === 'popstate' && nav.delta) history.go(nav.delta);
			else goto(to);
		});
	});
}
