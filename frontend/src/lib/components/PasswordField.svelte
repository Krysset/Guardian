<!-- A password input with a Show button. The hint (the rules) is read with the field; an error replaces it. -->
<script lang="ts">
	import Icon from './Icon.svelte';

	let {
		id,
		label,
		value = $bindable(''),
		autocomplete = 'new-password',
		error = '',
		hint = '',
		show = $bindable(false),
		input = $bindable()
	}: {
		id: string;
		label: string;
		value?: string;
		autocomplete?: AutoFill;
		error?: string;
		hint?: string;
		show?: boolean;
		input?: HTMLInputElement;
	} = $props();

	const described = $derived([error ? `${id}-err` : '', hint ? `${id}-hint` : ''].filter(Boolean).join(' ') || undefined);
</script>

<div>
	<label class="lbl" for={id}>{label}</label>
	<div class="pw">
		<input
			class="in"
			{id}
			bind:this={input}
			type={show ? 'text' : 'password'}
			bind:value
			{autocomplete}
			aria-invalid={error ? 'true' : undefined}
			aria-describedby={described}
		/>
		<!-- The name stays; aria-pressed says whether the password is shown. -->
		<button class="btn alt sm" type="button" aria-label="Show password" aria-pressed={show} onclick={() => (show = !show)}
			><Icon name={show ? 'eye-off' : 'eye'} /></button
		>
	</div>
	{#if error}<p class="err-t" id="{id}-err" role="alert">{error}</p>{/if}
	{#if hint}<p class="hint" id="{id}-hint" hidden={!!error}>{hint}</p>{/if}
</div>

<style>
	.pw {
		display: flex;
		align-items: center;
		gap: 6px;
		height: 42px;
		padding-right: 6px;
		border: 1px solid var(--field-line);
		border-radius: 6px;
		background: var(--field);
		box-sizing: border-box;
	}
	.pw:has(.in[aria-invalid='true']) {
		border-color: var(--danger);
	}
	.pw:focus-within {
		border-color: var(--accent);
		box-shadow: 0 0 0 3px color-mix(in srgb, var(--accent) 25%, transparent);
	}
	.pw .in {
		border: 0;
		height: 40px;
		background: transparent;
		box-shadow: none;
	}
	.pw .in:focus {
		box-shadow: none;
	}
</style>
