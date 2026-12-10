<!-- Errors before an area could open (the signed-in account itself could not be loaded): the card alone, with
     the logo. Errors inside the account or admin area render there, in the frame (their own +error.svelte).
     A session that must pass two-factor is sent to /mfa/stepup by the API client instead. -->
<script lang="ts">
	import { site } from '#lib/site.svelte.ts';
	import ErrorCard from '#lib/components/ErrorCard.svelte';
</script>

<main class="alone">
	<img src="/static/favicon" alt={site.title} width="48" height="48" />
	<ErrorCard />
</main>

<style>
	.alone {
		min-height: 100vh;
		display: flex;
		flex-direction: column;
		align-items: center;
		justify-content: center;
		gap: 18px;
		padding: 16px;
		box-sizing: border-box;
	}
</style>
