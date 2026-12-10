// What every button that changes something shares: one request at a time (a second click while it runs does
// nothing), a message where the action was, success that fades and errors that stay, and the page's data
// loaded again afterwards. Cancelling the "Confirm it's you" dialog is not an error, so it shows nothing.
//
//	const act = actions();
//	await act.run('profile', () => api.patch('/me', { body }), { ok: 'Saved.' });
//	<button class="btn" aria-disabled={act.busy === 'profile'} ...>
//	<Notice note={act.note} at="profile" />

import { refreshAll } from '$app/navigation';
import { isCancelled } from '#lib/api/client.ts';
import { messageOf } from '#lib/format.ts';

export type Note = { at: string; ok: boolean; text: string };

export type RunOptions = {
	/** The success message; none shows nothing (the change itself is visible). */
	ok?: string;
	/** Load the page's data again after success (default true). */
	refresh?: boolean;
	/** Words for some error codes, where the page can say more than the API's own message. */
	errors?: Record<string, string>;
};

/** How long a success message stays. Errors stay until the next action. */
const fade = 6000;

export function actions() {
	const s = $state({ busy: '', note: null as Note | null });
	let timer: ReturnType<typeof setTimeout> | undefined;

	function say(at: string, ok: boolean, text: string) {
		clearTimeout(timer);
		s.note = { at, ok, text };
		if (ok) timer = setTimeout(() => s.note?.ok && (s.note = null), fade);
	}

	return {
		/** The action running now ('' when none): disable or mark its button. */
		get busy() {
			return s.busy;
		},
		get note() {
			return s.note;
		},
		/** Runs one action. Resolves true when it succeeded, false when it failed, was cancelled, or another
		 *  action was still running. */
		async run(at: string, fn: () => Promise<unknown>, opts: RunOptions = {}): Promise<boolean> {
			if (s.busy) return false;
			s.busy = at;
			clearTimeout(timer);
			s.note = null;
			try {
				await fn();
				if (opts.refresh !== false) await refreshAll();
				if (opts.ok) say(at, true, opts.ok);
				return true;
			} catch (e) {
				if (!isCancelled(e)) say(at, false, messageOf(e, opts.errors));
				return false;
			} finally {
				s.busy = '';
			}
		},
		/** Shows a message without a request: a check the page made itself. */
		say,
		/** Removes the message (the person edits again). */
		clear() {
			clearTimeout(timer);
			s.note = null;
		}
	};
}

export type Actions = ReturnType<typeof actions>;
