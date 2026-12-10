<!-- A new page for each group: SvelteKit would otherwise reuse this page's component, and what was typed for one
     group would stay on the next. -->
<script lang="ts">
	import { page } from '$app/state';

	let { children } = $props();
</script>

{#key page.params.group}{@render children()}{/key}
