<!-- A new form for each group copied (?copy=<id>), so one copy's edits never carry into the next. -->
<script lang="ts">
	import { page } from '$app/state';

	let { children } = $props();
</script>

{#key page.url.searchParams.get('copy')}{@render children()}{/key}
