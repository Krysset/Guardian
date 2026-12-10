<!-- A list of URIs (redirect URIs, sign-out redirect URIs, back-channel sign-out URIs) with Remove on each and a
     field to add one; readonly shows the list only. max limits how many there may be. A form calls commit()
     before it is sent, so an address typed but not added yet still counts (or says what is wrong with it). -->
<script lang="ts">
	import { focusId } from '#lib/forms.ts';

	let {
		id,
		label,
		uris = $bindable([]),
		hint = '',
		required = false,
		readonly = false,
		max = 0,
		placeholder = 'https://…'
	}: { id: string; label: string; uris?: string[]; hint?: string; required?: boolean; readonly?: boolean; max?: number; placeholder?: string } = $props();

	let draft = $state('');
	let error = $state('');
	const one = $derived(label.toLowerCase().replace(/s$/, ''));

	function add(): boolean {
		const uri = draft.trim();
		error = '';
		if (!uri) return true;
		try {
			const u = new URL(uri);
			if (u.protocol !== 'https:' && !(u.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname)) && !/^[a-z][a-z0-9.+-]*:$/.test(u.protocol)) {
				throw new Error();
			}
			if (u.hash) {
				error = 'A redirect URI cannot have a #fragment.';
				return false;
			}
		} catch {
			error = 'Enter a full address, such as https://app.example.com/callback.';
			return false;
		}
		if (max && uris.length >= max) {
			error = `There can be up to ${max}.`;
			return false;
		}
		if (!uris.includes(uri)) uris = [...uris, uri];
		draft = '';
		return true;
	}

	/** Adds what is typed in the field, if anything. False (with the field marked and focused) when it is not a
	 *  valid address. */
	export function commit(): boolean {
		if (readonly) return true;
		const ok = add();
		if (!ok) {
			error = `${error} Fix it, or clear the field.`;
			focusId(`${id}-new`);
		}
		return ok;
	}

	function remove(uri: string) {
		if (required && uris.length === 1) return;
		uris = uris.filter((u) => u !== uri);
		focusId(`${id}-new`);
	}
</script>

<div>
	<span class="lbl" id="{id}-l">{label}</span>
	{#if uris.length}
		<ul class="uris" aria-labelledby="{id}-l">
			{#each uris as uri (uri)}
				<li class="boxed uri">
					<code title={uri}>{uri}</code>
					{#if !readonly}<button class="btn alt sm" type="button" aria-disabled={required && uris.length === 1} onclick={() => remove(uri)}
							>Remove<span class="visually-hidden"> {uri}</span></button
						>{/if}
				</li>
			{/each}
		</ul>
	{:else if readonly}
		<p class="none">None.</p>
	{/if}
	{#if !readonly}
		<div class="add">
			<input
				class="in"
				id="{id}-new"
				aria-label="New {one}"
				bind:value={draft}
				{placeholder}
				autocomplete="off"
				spellcheck="false"
				aria-invalid={error ? 'true' : undefined}
				aria-describedby="{id}-hint"
				onkeydown={(e) => {
					if (e.key === 'Enter') {
						e.preventDefault();
						add();
					}
				}}
			/>
			<button class="btn alt" type="button" onclick={add}>Add<span class="visually-hidden"> {one}</span></button>
		</div>
	{/if}
	{#if error}<p class="err-t" id="{id}-hint" role="alert">{error}</p>{:else if hint}<p class="hint" id="{id}-hint">{hint}</p>{/if}
</div>

<style>
	.none {
		margin: 0;
		color: var(--mute);
	}
	.uris {
		list-style: none;
		margin: 0 0 8px;
		padding: 0;
		display: flex;
		flex-direction: column;
		gap: 8px;
	}
	/* The whole address can be read: checking a redirect URI is a security task. */
	.uri > code {
		white-space: normal;
		overflow-wrap: anywhere;
		font-size: 13px;
		padding: 8px 0;
	}
	.add {
		display: flex;
		gap: 8px;
	}
</style>
