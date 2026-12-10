<!-- Previous and Next under a list, as links: each page is an entry in the browser's history. -->
<script lang="ts">
	let { label, previous, next }: { label: string; previous?: string; next?: string } = $props();
</script>

<nav class="pager" aria-label="Pages">
	<span>{label}</span>
	<span class="buttons">
		{#if previous}<a class="btn alt sm" href={previous}>Previous</a>{:else}<span class="btn alt sm" aria-disabled="true">Previous</span>{/if}
		{#if next}<a class="btn alt sm" href={next}>Next</a>{:else}<span class="btn alt sm" aria-disabled="true">Next</span>{/if}
	</span>
</nav>
