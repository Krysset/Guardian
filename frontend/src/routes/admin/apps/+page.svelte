<!-- AD7 Apps: every app with its type, who may sign in, linked groups and whether it is enabled. An app admin
     sees only their own apps, and no New app. -->
<script lang="ts">
	import { site } from '#lib/site.svelte.ts';
	import AppLogo from '#lib/components/AppLogo.svelte';
	import Icon from '#lib/components/Icon.svelte';
	import Scroll from '#lib/components/Scroll.svelte';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
	const isAdmin = $derived(data.me.is_admin);
	// An app admin knows only the groups they own; the others are counted.
	function linkedNames(ids: string[]): string {
		const names = ids.map((id) => groupName.get(id)).filter(Boolean);
		const others = ids.length - names.length;
		if (others) names.push(others === 1 ? '1 other group' : `${others} other groups`);
		return names.join(', ') || '—';
	}
	const groupName = $derived(new Map(data.groups.map((g) => [g.id, g.display_name])));
	const apps = $derived([...data.apps].sort((a, b) => a.pretty_name.localeCompare(b.pretty_name)));
</script>

<svelte:head><title>Apps · Admin · {site.title}</title></svelte:head>

<div class="page-head">
	{#if isAdmin}
		<div class="ph"><h1>Apps</h1><p>Apps that sign people in with {site.title}.</p></div>
		<a class="btn" href="/admin/apps/new"><Icon name="plus" />New app</a>
	{:else}
		<div class="ph"><h1>Your apps</h1><p>The apps you are an admin of, through one of your groups.</p></div>
	{/if}
</div>

<section class="card" aria-label="Apps">
	{#if apps.length}
		<Scroll label="Apps list">
			<table class="tbl cards">
				<caption class="visually-hidden">Apps</caption>
				<thead><tr><th>App</th><th>Type</th><th>Who can sign in</th><th>Linked groups</th><th>Status</th></tr></thead>
				<tbody>
					{#each apps as a (a.id)}
						<tr>
							<th scope="row"><span class="app"><AppLogo name={a.pretty_name} logo={a.logo_url} /><a href="/admin/apps/{a.id}">{a.pretty_name}</a></span></th>
							<td data-label="Type">{a.client_type === 'confidential' ? 'With a secret' : 'Without a secret'}</td>
							<td data-label="Who">{a.access_rule === 'anyone' ? 'Anyone with an account' : 'Linked groups only'}</td>
							<td data-label="Groups">{linkedNames(a.group_ids)}</td>
							<td>{#if a.enabled}<span class="badge ok">Enabled</span>{:else}<span class="badge mute">Disabled</span>{/if}</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</Scroll>
	{:else}
		<p class="empty">{isAdmin ? 'No apps yet. Register the first one with New app.' : 'You are not an admin of any app.'}</p>
	{/if}
</section>

<style>
	.app {
		display: flex;
		align-items: center;
		gap: 10px;
	}
</style>
