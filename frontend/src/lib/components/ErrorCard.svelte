<!-- What a page that could not open shows: inside its area (the frame and navigation stay), or alone when even
     the signed-in account could not be loaded. A failure on Guardian's side can be tried again. -->
<script lang="ts">
	import { site } from '#lib/site.svelte.ts';
	import { refreshAll } from '$app/navigation';
	import { page } from '$app/state';

	let { home = '/', homeLabel = 'Go to Home' }: { home?: string; homeLabel?: string } = $props();

	const status = $derived(page.status);
	const title = $derived(status === 404 ? 'Page not found' : status === 403 ? 'Not for your account' : "This page didn't open");
	const message = $derived(
		status === 404 ? "There's nothing at this address." : status >= 500 || status === 0 ? `${site.title} couldn't load this page.` : (page.error?.message ?? '')
	);
	const retry = $derived(status >= 500 || status === 0);
	let busy = $state(false);

	async function again() {
		busy = true;
		await refreshAll().finally(() => (busy = false));
	}
</script>

<svelte:head><title>{title} · {site.title}</title></svelte:head>

<div class="card err-card">
	<h1>{title}</h1>
	<p>{message}</p>
	{#if page.error?.reference}
		<p class="reference">Reference for an administrator: <code>{page.error.reference}</code></p>
	{/if}
	<p class="buttons">
		{#if retry}<button class="btn" type="button" aria-disabled={busy} onclick={again}>Try again</button>{/if}
		<a class={retry ? 'btn alt' : 'btn'} href={home}>{homeLabel}</a>
	</p>
</div>

<style>
	.err-card {
		max-width: 520px;
	}
	h1 {
		font: 600 24px/1.25 Figtree, system-ui, sans-serif;
		margin: 0 0 8px;
	}
	p {
		margin: 0 0 16px;
		color: var(--mute);
	}
	.reference code {
		user-select: all;
		overflow-wrap: anywhere;
	}
	p:last-child {
		margin: 0;
	}
</style>
