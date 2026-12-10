<!-- A page of the admin area that could not open, shown inside the area. -->
<script lang="ts">
	import { page } from '$app/state';
	import ErrorCard from '#lib/components/ErrorCard.svelte';
</script>

{#if page.data.me?.is_admin}
	<ErrorCard home="/admin" homeLabel="Go to Overview" />
{:else}
	<ErrorCard />
{/if}
