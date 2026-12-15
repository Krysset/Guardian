<!-- AC5 Groups: the groups the user is in, and the groups they manage as an owner (each opens AC6). Display
     names only: users never need group keys. Access is asked for per app, on AC10. -->
<script lang="ts">
	import { site } from '#lib/site.svelte.ts';
	import Scroll from '#lib/components/Scroll.svelte';
	import { formatDate } from '#lib/format.ts';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
	const memberOf = $derived(data.groups.member_of);
	const owns = $derived(data.groups.manages);
</script>

<svelte:head><title>Groups · {site.title}</title></svelte:head>

<div class="ph"><h1>Groups</h1><p>Groups decide which apps you can use and what you can do in them.</p></div>

{#if !memberOf.length && !owns.length}
	<section class="card">
		<p class="empty">You are not in any groups yet. An administrator or group owner can add you, or you can <a href="/account/requests">ask for access to an app</a>.</p>
	</section>
{:else}
	{#if memberOf.length}
		<section class="card">
			<h2 class="sec-h" id="in-h">Groups you're in</h2>
			<Scroll class="list" labelledby="in-h">
				<table class="tbl cards">
					<thead><tr><th>Group</th><th>Description</th><th>Expires</th></tr></thead>
					<tbody>
						{#each memberOf as g (g.id)}
							<tr><th scope="row"><strong>{g.display_name}</strong></th><td>{g.description}</td><td class="nowrap" data-label="Expires">{g.expires_at ? formatDate(g.expires_at) : 'Never'}</td></tr>
						{/each}
					</tbody>
				</table>
			</Scroll>
		</section>
	{/if}

	{#if owns.length}
		<section class="card">
			<h2 class="sec-h" id="own-h">Groups you own</h2>
			<p class="hint intro">You decide who is in these, together with the other members of the owner group.</p>
			<Scroll class="list" labelledby="own-h">
				<table class="tbl cards">
					<thead><tr><th>Group</th><th class="num">Members</th><th>Linked apps</th><th><span class="visually-hidden">Open</span></th></tr></thead>
					<tbody>
						{#each owns as g (g.id)}
							<tr>
								<th scope="row"><strong>{g.display_name}</strong></th>
								<td class="num" data-label="Members">{g.member_count}</td>
								<td data-label="Apps">{g.apps.length ? g.apps.join(', ') : 'None'}</td>
								<td class="end"><a class="btn alt sm" href="/account/groups/{g.id}">Open<span class="visually-hidden"> {g.display_name}</span></a></td>
							</tr>
						{/each}
					</tbody>
				</table>
			</Scroll>
		</section>
	{/if}
{/if}

