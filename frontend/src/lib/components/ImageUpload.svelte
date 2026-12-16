<!-- A picture or logo uploaded to Guardian (U7, AD2, A9): the current one, a button to choose a file, and
     Remove. A larger image is scaled down here first, to the 512 pixels a side Guardian keeps (shrink): a
     photo straight from a camera fits Guardian's limits, and Guardian only checks and re-saves a small image
     instead of scaling a large one for everyone. Guardian re-encodes the file and serves it from its own address, so showing it tells no other
     host who looked. upload and remove call the API and return the new address ('' after removing). -->
<script lang="ts">
	import { site } from '#lib/site.svelte.ts';
	import { askConfirm } from '#lib/confirm.svelte.ts';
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
	let busy = $state<'' | 'upload' | 'remove'>('');
	let problem = $state('');
	let done = $state('');
	const what = $derived(label.toLowerCase());

	$effect(() => {
		if (!done) return;
		const t = setTimeout(() => (done = ''), 5000);
		return () => clearTimeout(t);
	});

	// shrinkTo is the longest side sent: what Guardian keeps (media.maxSide), so it has nothing to scale.
	const shrinkTo = 512;
	const maxUpload = 5 * 1024 * 1024;

	// shrink scales a larger PNG or JPEG down to shrinkTo pixels a side before it is sent (JPEG at 92 %, as
	// Guardian saves it again; PNG as PNG so a logo keeps its transparency). A GIF, a small image, or one the browser cannot open goes as
	// it is, and Guardian decides.
	async function shrink(file: File): Promise<File> {
		if (file.type !== 'image/jpeg' && file.type !== 'image/png') return file;
		let bitmap: ImageBitmap;
		try {
			bitmap = await createImageBitmap(file); // turned upright as the photo's orientation says
		} catch {
			return file;
		}
		try {
			const scale = Math.min(1, shrinkTo / Math.max(bitmap.width, bitmap.height));
			if (scale === 1 && file.size <= maxUpload) return file;
			const canvas = document.createElement('canvas');
			canvas.width = Math.max(1, Math.round(bitmap.width * scale));
			canvas.height = Math.max(1, Math.round(bitmap.height * scale));
			const ctx = canvas.getContext('2d');
			if (!ctx) return file;
			ctx.imageSmoothingQuality = 'high';
			ctx.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
			const blob = await new Promise<Blob | null>((resolve) => canvas.toBlob(resolve, file.type, 0.92));
			return blob ? new File([blob], file.name, { type: file.type }) : file;
		} finally {
			bitmap.close();
		}
	}

	async function chosen() {
		const chosenFile = input?.files?.[0];
		if (!chosenFile) return;
		problem = '';
		done = '';
		busy = 'upload';
		const file = await shrink(chosenFile);
		if (file.size > maxUpload) {
			problem = 'The image is too large: up to 5 MB and about 16 megapixels.';
			busy = '';
			if (input) input.value = '';
			return;
		}
		try {
			url = await upload(file);
			done = `${label} updated.`;
		} catch (e) {
			problem = messageOf(e);
		} finally {
			busy = '';
			if (input) input.value = '';
		}
	}

	async function removeImage() {
		if (busy) return;
		if (!(await askConfirm({ title: `Remove the ${what}?`, message: `You can upload a new one at any time.`, confirm: 'Remove' }))) return;
		busy = 'remove';
		problem = '';
		done = '';
		try {
			await remove();
			url = '';
			done = `${label} removed.`;
		} catch (e) {
			problem = messageOf(e);
		} finally {
			busy = '';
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
			<!-- Secondary: the image saves on its own, and the form's Save stays the main button. -->
			<button class="btn alt" type="button" aria-disabled={!!busy} aria-busy={busy === 'upload'} onclick={() => !busy && input?.click()}
				>{busy === 'upload' ? 'Uploading…' : url ? `Change ${what}` : `Upload ${what}`}</button
			>
			{#if url}<button class="btn alt" type="button" aria-disabled={!!busy} onclick={removeImage}>Remove<span class="visually-hidden"> {what}</span></button>{/if}
			<span role="status" class="done">{done}</span>
		</div>
		<p class="hint">PNG, JPEG or GIF. A larger image is scaled down to 512 pixels a side before it is sent; {site.title} keeps it without the file's details (such as where a photo was taken).</p>
		<p class="err-t" role="alert" hidden={!problem}>{problem}</p>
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
		align-items: center;
	}
	.done {
		color: var(--ok);
		font-size: 14px;
		font-weight: 600;
	}
</style>
