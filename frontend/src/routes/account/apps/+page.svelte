<!-- AC4 Connected apps: the apps the user has signed in to, what each can see, and Remove access (a
     protected change, AC8). -->
<script lang="ts">
	import { site } from '#lib/site.svelte.ts';
	import { api } from '#lib/api/client.ts';
	import { actions } from '#lib/actions.svelte.ts';
	import { askConfirm } from '#lib/confirm.svelte.ts';
	import AppLogo from '#lib/components/AppLogo.svelte';
	import Notice from '#lib/components/Notice.svelte';
	import { formatDate, formatWhen } from '#lib/format.ts';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
	const apps = $derived(data.apps);
	const act = actions();

	async function remove(id: string, name: string) {
		const ok = await askConfirm({
			title: `Remove access for ${name}?`,
			message: `You are signed out of ${name}, and it asks for your permission again the next time you sign in to it.`,
			confirm: 'Remove access',
			danger: true
		});
		if (ok) act.run('apps', () => api.delete('/me/apps/{app}', { path: { app: id }, reason: `remove access for ${name}` }), { ok: `${name} no longer has access.` });
	}
</script>

<svelte:head><title>Connected apps · {site.title}</title></svelte:head>

<div class="ph"><h1>Connected apps</h1><p>Apps you have signed in to, and what each can see.</p></div>

<section class="card" aria-labelledby="apps-h">
	<h2 class="sec-h" id="apps-h">Apps</h2>
	<Notice note={act.note} at="apps" />
	{#if apps.length}
		<div class="rows list">
			{#each apps as app (app.id)}
				<div class="row">
					<span class="app">
						<AppLogo name={app.display_name} logo={app.logo_url} />
						<span class="body">
							<strong>{app.display_name}</strong>
							<span class="hint block">First used {formatDate(app.first_used_at)} · last used {formatWhen(app.last_used_at)}</span>
							<ul class="sees">
								{#each app.sees as line (line)}<li>{line}</li>{/each}
							</ul>
						</span>
					</span>
					<button class="btn alt" type="button" aria-disabled={!!act.busy} onclick={() => remove(app.id, app.display_name)}>Remove access<span class="visually-hidden"> for {app.display_name}</span></button>
				</div>
			{/each}
		</div>
		<p class="hint">Removing access signs you out of the app. It asks you again next time you sign in.</p>
	{:else}
		<p class="empty">You have not signed in to any apps yet.</p>
	{/if}
</section>

<style>
	.list {
		margin-top: 6px;
	}
	.row {
		align-items: flex-start;
	}
	.app {
		display: flex;
		gap: 14px;
		align-items: flex-start;
		flex: 1 1 360px;
	}
	.body {
		flex: 1;
		min-width: 0;
	}
	.body strong {
		font-weight: 600;
	}
	.body .block {
		margin: 2px 0 8px;
	}
	.sees {
		list-style: none;
		margin: 0;
		padding: 0;
		display: flex;
		flex-direction: column;
		gap: 4px;
		font-size: 14px;
	}
	.sees li {
		display: flex;
		gap: 8px;
		align-items: center;
	}
	.sees li::before {
		content: '';
		width: 6px;
		height: 6px;
		transform: rotate(45deg);
		background: var(--accent);
		flex: none;
	}
</style>
