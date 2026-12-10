<!-- A table that may be wider than its card: it scrolls sideways inside it. It is a named region with a tab
     stop, so the keyboard can scroll it too (WCAG 2.1.1); shadows at its edges show there is more. -->
<script lang="ts">
	import type { Snippet } from 'svelte';

	let { label, labelledby, loading = false, class: cls = '', children }: { label?: string; labelledby?: string; loading?: boolean; class?: string; children: Snippet } =
		$props();
</script>

<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
<div class="scroll {cls}" class:loading role="region" tabindex="0" aria-label={label} aria-labelledby={labelledby}>
	{@render children()}
</div>

<style>
	.scroll {
		transition: opacity 0.15s 0.2s;
	}
	.loading {
		opacity: 0.6;
	}
</style>
