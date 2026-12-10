<!-- A new page for each account: SvelteKit would otherwise reuse this page's component, and what was typed for one
     account would stay on the next. -->
<script lang="ts">
	import { page } from '$app/state';

	let { children } = $props();
</script>

{#key page.params.account}{@render children()}{/key}
