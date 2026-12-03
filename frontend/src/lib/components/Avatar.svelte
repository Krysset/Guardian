<!-- A person's picture, or the first letter of their name in a circle when they have none (or the image
     fails to load). -->
<script lang="ts">
	import { initial } from '#lib/format.ts';

	let { name, picture, size = 36 }: { name: string; picture?: string | null; size?: number } = $props();
	// Which address failed, so a new picture is tried again.
	let failed = $state('');
</script>

{#if picture && failed !== picture}
	<img class="av" src={picture} alt="" width={size} height={size} referrerpolicy="no-referrer" onerror={() => (failed = picture ?? '')} />
{:else}
	<span class="av letter" style:width="{size}px" style:height="{size}px" style:font-size="{Math.round(size * 0.42)}px" aria-hidden="true"
		>{initial(name)}</span
	>
{/if}

<style>
	.av {
		flex: none;
		border-radius: 50%;
		object-fit: cover;
		background: var(--tile);
	}
	.letter {
		display: grid;
		place-items: center;
		color: var(--accent);
		font-weight: 600;
	}
</style>
