<!-- A picture or logo uploaded to Guardian (U7, AD2, A9): the current one, a button to choose a file, and
     Remove. Guardian re-encodes the file and serves it from its own address, so showing it tells no other
     host who looked. upload and remove call the API and return the new address ('' after removing). -->
<script lang="ts">
	import { messageOf } from '#lib/format.ts';

	let {
		url = $bindable(),
		label,
		fallback,
		upload,
		remove,
		preview = true
	}: {
		url: string;
		/** What the image is: "Picture", "Logo". */
		label: string;
		/** Shown when there is no image: an initial, say. */
		fallback: string;
		upload: (file: File) => Promise<string>;
		remove: () => Promise<void>;
		/** Show the image here; off where the page shows it already. */
		preview?: boolean;
	} = $props();

	let input: HTMLInputElement | undefined = $state();
	let busy = $state(false);
	let problem = $state('');

	async function chosen() {
		const file = input?.files?.[0];
		if (!file) return;
		problem = '';
		if (file.size > 5 * 1024 * 1024) {
			problem = 'The image is too large: up to 5 MB.';
			return;
		}
		busy = true;
		try {
			url = await upload(file);
		} catch (e) {
			problem = messageOf(e);
		} finally {
			busy = false;
			if (input) input.value = '';
		}
	}

	async function removeImage() {
		busy = true;
		problem = '';
		try {
			await remove();
			url = '';
		} catch (e) {
			problem = messageOf(e);
		} finally {
			busy = false;
		}
	}
</script>

<div class="image-upload">
	{#if preview}
		<div class="preview" aria-hidden="true">
			{#if url}<img src={url} alt="" />{:else}{fallback}{/if}
		</div>
	{/if}
	<div>
		<input bind:this={input} type="file" accept="image/png,image/jpeg,image/gif" hidden onchange={chosen} />
		<div class="img-actions">
			<button class="btn" type="button" disabled={busy} onclick={() => input?.click()}>{url ? `Change ${label.toLowerCase()}` : `Upload ${label.toLowerCase()}`}</button>
			{#if url}<button class="btn alt" type="button" disabled={busy} onclick={removeImage}>Remove</button>{/if}
		</div>
		<p class="hint">PNG, JPEG or GIF, up to 5 MB. Guardian keeps a copy of at most 512 pixels a side, without the file's details (such as where a photo was taken).</p>
		{#if problem}<p class="err-t" role="alert">{problem}</p>{/if}
	</div>
</div>

<style>
	.image-upload {
		display: flex;
		gap: 16px;
		align-items: flex-start;
	}
	.preview {
		flex: none;
		width: 64px;
		height: 64px;
		border-radius: 12px;
		overflow: hidden;
		display: grid;
		place-items: center;
		background: var(--tile);
		color: var(--ink);
		font-weight: 600;
		font-size: 24px;
	}
	.preview img {
		width: 100%;
		height: 100%;
		object-fit: cover;
	}
	.img-actions {
		display: flex;
		gap: 8px;
		flex-wrap: wrap;
	}
</style>
