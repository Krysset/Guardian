<!-- AD10 The secret, shown once: after registering an app with a secret, or rotating it. Done turns on once
     the secret was copied or "I have stored it" is ticked. Escape does not close it, and leaving the page asks
     first: the secret cannot be shown again. -->
<script lang="ts">
	import { formatWhen } from '#lib/format.ts';
	import { guardLeaving } from '#lib/unsaved.svelte.ts';
	import CopyField from './CopyField.svelte';

	let {
		appName,
		secret,
		oldUntil = null,
		done
	}: { appName: string; secret: string; oldUntil?: string | null; done: () => void } = $props();

	let dialog: HTMLDialogElement | undefined = $state();
	let copied = $state(false);
	let stored = $state(false);
	let finished = false;

	guardLeaving(() =>
		finished
			? false
			: { title: 'Leave without the secret?', message: "This is the only time it is shown. You'd have to create a new one.", confirm: 'Leave' }
	);

	$effect(() => {
		if (dialog && !dialog.open) dialog.showModal();
	});

	function finish() {
		if (!copied && !stored) return;
		finished = true;
		done();
	}
</script>

<dialog bind:this={dialog} class="dlg" style="--dlg-w: 520px" aria-labelledby="secret-h" aria-describedby="secret-lead" oncancel={(e) => e.preventDefault()}>
	<h2 id="secret-h">{appName}'s new secret</h2>
	<p class="lead" id="secret-lead">This is the only time it is shown. Store it now.</p>
	<CopyField label="Client secret" value={secret} primary oncopy={() => (copied = true)} />
	{#if oldUntil}
		<p class="note">The old secret keeps working until <strong>{formatWhen(oldUntil, undefined, true)}</strong>.</p>
	{/if}
	<label class="check"><input type="checkbox" bind:checked={stored} /> I have stored it</label>
	<div class="actions"><button class="btn" type="button" aria-disabled={!copied && !stored} onclick={finish}>Done</button></div>
</dialog>

<style>
	.lead {
		margin: 0 0 18px;
		color: var(--warn);
		font-weight: 600;
	}
	.note {
		margin: 16px 0 0;
	}
	.check {
		display: flex;
		gap: 10px;
		align-items: center;
		margin-top: 16px;
		font-size: 14px;
	}
	.check input {
		width: 18px;
		height: 18px;
	}
</style>
