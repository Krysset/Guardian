<!-- AD4 Groups: every group with its key, members, owner group and linked apps; filter by name or key
     (?q= fills the filter, as the one-administrator warning's link does). -->
<script lang="ts">
	import { site } from '#lib/site.svelte.ts';
	import { page } from '$app/state';
	import Icon from '#lib/components/Icon.svelte';
	import Scroll from '#lib/components/Scroll.svelte';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
	let filter = $state(page.url.searchParams.get('q') ?? '');

	const groupName = $derived(new Map(data.groups.map((g) => [g.id, g.display_name])));
	const appName = $derived(new Map(data.apps.map((a) => [a.id, a.pretty_name])));
	const shown = $derived.by(() => {
		const f = filter.trim().toLowerCase();
		return f ? data.groups.filter((g) => g.display_name.toLowerCase().includes(f) || g.key.includes(f)) : data.groups;
	});
	const apps = (ids: string[]) => ids.map((id) => appName.get(id)).filter(Boolean).join(', ') || '—';
</script>

<svelte:head><title>Groups · Admin · {site.title}</title></svelte:head>

<div class="page-head">
	<div class="ph"><h1>Groups</h1><p>Groups decide who can sign in to which app, and what the app is told.</p></div>
	<a class="btn" href="/admin/groups/new"><Icon name="plus" />New group</a>
</div>

<section class="card" aria-label="Groups">
	<div class="filter">
		<label class="lbl" for="gq">Filter</label>
		<input class="in" id="gq" type="search" bind:value={filter} placeholder="Name or key" autocomplete="off" />
	</div>
	{#if shown.length}
		<Scroll class="list" label="Groups list">
			<table class="tbl cards">
				<caption class="visually-hidden">Groups</caption>
				<thead><tr><th>Group</th><th>Key</th><th class="num">Members</th><th>Owner group</th><th>Linked apps</th></tr></thead>
				<tbody>
					{#each shown as g (g.id)}
						<tr>
							<th scope="row">
								<a href="/admin/groups/{g.id}">{g.display_name}</a>
								<span class="badges inline">
									{#if g.is_system}<span class="badge sm mute">Built-in</span>{/if}
									{#if g.open_requests}<span class="badge sm hl">{g.open_requests === 1 ? '1 request' : `${g.open_requests} requests`}</span>{/if}
									{#if g.hidden}<span class="badge sm mute">Hidden</span>{/if}
									{#if g.join_by_default}<span class="badge sm mute">New accounts join</span>{/if}
									{#if g.single_app}<span class="badge sm hl"
											>{g.bound_app_id && appName.get(g.bound_app_id) ? `Bound to ${appName.get(g.bound_app_id)}` : 'Bound to a deleted app'}</span
										>{/if}
								</span>
							</th>
							<td class="nowrap"><code>{g.key}</code></td>
							<td class="num" data-label="Members">{g.member_count}</td>
							<td data-label="Owner group">{g.owner_group_id ? (groupName.get(g.owner_group_id) ?? '—') : '—'}</td>
							<td data-label="Apps">{apps(g.app_ids)}</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</Scroll>
	{:else}
		<p class="empty">{filter ? 'No groups match.' : 'No groups yet.'}</p>
	{/if}
</section>

<style>
	.filter {
		max-width: 360px;
	}
	code {
		font-size: 13px;
	}
	.badges.inline {
		display: inline-flex;
		margin: 0 0 0 6px;
		gap: 6px;
		vertical-align: middle;
	}
</style>
