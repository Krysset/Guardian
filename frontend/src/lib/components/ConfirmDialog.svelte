<!-- The confirmation asked before something that cannot be undone (confirm.svelte.ts). It is a form: Enter in
     the typed field confirms once the text matches; the focus starts on Cancel otherwise, so Enter is safe. -->
<script lang="ts">
	import { tick } from 'svelte';
	import { confirmation } from '#lib/confirm.svelte.ts';

	let dialog: HTMLDialogElement | undefined = $state();
	let cancelButton: HTMLButtonElement | undefined = $state();
	let typedInput: HTMLInputElement | undefined = $state();
	let typed = $state('');
	const pending = $derived(confirmation.pending);
	const blocked = $derived(!!pending?.typeToConfirm && typed.trim() !== pending.typeToConfirm);

	$effect(() => {
		if (pending && dialog && !dialog.open) {
			typed = '';
			dialog.showModal();
			tick().then(() => (pending.typeToConfirm ? typedInput : cancelButton)?.focus());
		} else if (!pending && dialog?.open) {
			dialog.close();
		}
	});

	function submit(event: SubmitEvent) {
		event.preventDefault();
		if (pending && !blocked) pending.done(true);
	}
</script>

<dialog bind:this={dialog} class="dlg" aria-labelledby="confirm-h" aria-describedby={pending?.message ? 'confirm-msg' : undefined} oncancel={() => pending?.done(false)}>
	{#if pending}
		<form onsubmit={submit} novalidate>
			<h2 id="confirm-h">{pending.title}</h2>
			{#if pending.message}<p class="msg-text" id="confirm-msg">{pending.message}</p>{/if}
			{#if pending.typeToConfirm}
				<label class="lbl typed" for="confirm-typed">Type <strong>{pending.typeToConfirm}</strong> to confirm</label>
				<input bind:this={typedInput} bind:value={typed} class="in" id="confirm-typed" autocomplete="off" autocapitalize="none" spellcheck="false" />
			{/if}
			<div class="actions">
				<button bind:this={cancelButton} class="btn alt" type="button" onclick={() => pending.done(false)}>Cancel</button>
				<button class={pending.danger ? 'btn danger solid' : 'btn'} type="submit" aria-disabled={blocked}>{pending.confirm}</button>
			</div>
		</form>
	{/if}
</dialog>

<style>
	.msg-text {
		margin: 0;
		color: var(--mute);
	}
	.typed {
		margin-top: 16px;
	}
</style>
