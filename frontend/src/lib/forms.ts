// Small helpers for the management UI's forms.

import { tick } from 'svelte';

/** After a form's own checks found errors: focus the first field marked invalid, so the keyboard is where the
 *  fix is and a screen reader reads the field with its error (aria-describedby). */
export async function focusFirstInvalid(within?: HTMLElement | null) {
	await tick();
	(within ?? document).querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
}

/** Focuses an element by id once it is in the page (an inline editor that just opened). */
export async function focusId(id: string) {
	await tick();
	document.getElementById(id)?.focus();
}
