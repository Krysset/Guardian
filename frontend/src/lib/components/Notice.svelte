<!-- The message after an action (actions.svelte.ts), placed next to the buttons it answers. The live regions are
     always in the page, so screen readers announce what appears in them; a message out of view is scrolled to. -->
<script lang="ts">
	import type { Note } from '#lib/actions.svelte.ts';

	let { note, at, class: cls = '' }: { note: Note | null; at?: string | string[]; class?: string } = $props();

	const shown = $derived(note && (at === undefined || (Array.isArray(at) ? at.includes(note.at) : note.at === at)) ? note : null);
	let box: HTMLElement | undefined = $state();

	$effect(() => {
		if (shown && box) box.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
	});
</script>

<div class="notice {cls}" class:has={!!shown} bind:this={box}>
	<div role="status">{#if shown?.ok}<p class="ok-msg">{shown.text}</p>{/if}</div>
	<div role="alert">{#if shown && !shown.ok}<p class="err-msg">{shown.text}</p>{/if}</div>
</div>

<style>
	/* Empty, it takes no room anywhere (a flex row's spacing included), but stays in the page: a live region
	   must exist before its message does, or screen readers may not announce it. */
	.notice:not(.has) {
		position: absolute;
		width: 1px;
		height: 1px;
		overflow: hidden;
		clip-path: inset(50%);
	}
	p {
		margin: 0;
	}
	.notice.has {
		margin-top: 14px;
	}
	/* At the top of a card, under its heading: for actions in rows further down. */
	.notice.top.has {
		margin: 0 0 14px;
	}
	/* Beside the buttons at the end of a form: it takes the free space on their left. */
	:global(.actions) > .notice.has {
		margin: 0 auto 0 0;
	}
</style>
