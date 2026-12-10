<!-- A new page for each app: SvelteKit would otherwise reuse this page's component, and what was typed for one
     app would stay on the next. -->
<script lang="ts">
	import { page } from '$app/state';

	let { children } = $props();
</script>

{#key page.params.app}{@render children()}{/key}
