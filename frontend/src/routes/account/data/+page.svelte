<!-- AC7 Your data: download a copy, or delete the account (a protected change, AC8, confirmed by typing the
     username). -->
<script lang="ts">
	import { site } from '#lib/site.svelte.ts';
	import { api, isCancelled } from '#lib/api/client.ts';
	import { actions } from '#lib/actions.svelte.ts';
	import Icon from '#lib/components/Icon.svelte';
	import Notice from '#lib/components/Notice.svelte';
	import { focusId } from '#lib/forms.ts';
	import { messageOf } from '#lib/format.ts';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
	const username = $derived(data.me.username);
	const act = actions();

	// Fetched through the API client rather than a plain link, so the "Confirm it's you" dialog can open.
	function download() {
		act.run(
			'download',
			async () => {
				const copy = await api.get('/me/export', { reason: 'download your data' });
				const href = URL.createObjectURL(new Blob([JSON.stringify(copy, null, 2)], { type: 'application/json' }));
				const a = document.createElement('a');
				a.href = href;
				a.download = `guardian-data-${new Date().toISOString().slice(0, 10)}.json`;
				a.click();
				setTimeout(() => URL.revokeObjectURL(href), 1000);
			},
			{ ok: 'Your data is downloaded. Find it in your downloads.', refresh: false }
		);
	}

	let typed = $state('');
	let error = $state('');
	let busy = $state(false);

	async function remove(event: SubmitEvent) {
		event.preventDefault();
		if (busy) return;
		error = '';
		if (typed.trim() !== username) {
			error = `Type your username, ${username}, exactly.`;
			return focusId('cu');
		}
		busy = true;
		try {
			await api.delete('/me', { body: { username }, reason: 'delete your account' });
			// The session is gone; the sign-in page says nothing about the account, which is now disabled.
			location.assign('/login');
		} catch (e) {
			if (!isCancelled(e)) error = messageOf(e);
		} finally {
			busy = false;
		}
	}
</script>

<svelte:head><title>Your data · {site.title}</title></svelte:head>

<div class="ph"><h1>Your data</h1><p>Take a copy of what {site.title} keeps about you, or delete your account.</p></div>

<section class="card" aria-labelledby="dl-h">
	<h2 class="sec-h" id="dl-h">Download your data</h2>
	<p class="text">Your profile, groups, sessions, connected apps and your own audit entries, in one file (JSON) that you can open in a text editor.</p>
	<div class="buttons">
		<button class="btn" type="button" onclick={download} aria-disabled={!!act.busy} aria-busy={act.busy === 'download'}
			><Icon name="data" />{act.busy === 'download' ? 'Preparing…' : 'Download'}</button
		>
	</div>
	<Notice note={act.note} at="download" />
</section>

<form class="card danger-card" onsubmit={remove} novalidate aria-labelledby="del-h">
	<h2 class="sec-h" id="del-h">Delete your account</h2>
	<ul>
		<li>You are signed out everywhere at once.</li>
		<li>The account is erased after 30 days. An administrator can restore it until then.</li>
		<li>Apps may keep data of their own. Ask them to delete it.</li>
	</ul>
	<div class="confirm">
		<label class="lbl" for="cu">Type your username, <strong>{username}</strong>, to confirm</label>
		<input class="in" id="cu" bind:value={typed} autocomplete="off" autocapitalize="none" spellcheck="false" aria-invalid={error ? 'true' : undefined} aria-describedby={error ? 'cu-err' : undefined} />
	</div>
	{#if error}<p class="err-msg msg" id="cu-err" role="alert">{error}</p>{/if}
	<div class="actions"><button class="btn danger" type="submit" aria-disabled={busy}>Delete my account</button></div>
</form>

<style>
	.text {
		margin: 14px 0 16px;
	}
	ul {
		margin: 14px 0 18px;
		padding-left: 20px;
		display: flex;
		flex-direction: column;
		gap: 6px;
	}
	.confirm {
		max-width: 360px;
	}
</style>
