<!-- A value to copy into another system's configuration: a client id, a discovery URL, a group key. -->
<script lang="ts">
	import { copyText } from '#lib/format.ts';

	let { label, value, oncopy, primary = false }: { label?: string; value: string; oncopy?: () => void; primary?: boolean } = $props();
	let copied = $state(false);

	$effect(() => {
		if (!copied) return;
		const t = setTimeout(() => (copied = false), 2000);
		return () => clearTimeout(t);
	});

	async function copy() {
		copied = await copyText(value);
		if (copied) oncopy?.();
	}
</script>

<div>
	{#if label}<span class="lbl">{label}</span>{/if}
	<div class="boxed">
		<code title={value}>{value}</code>
		<button class={primary ? 'btn sm' : 'btn alt sm'} type="button" onclick={copy} aria-label={label ? `Copy ${label.toLowerCase()}` : 'Copy'}>{copied ? 'Copied' : 'Copy'}</button>
	</div>
</div>
