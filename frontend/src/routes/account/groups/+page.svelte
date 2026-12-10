<!-- AC5 Groups: the groups the user is in, the groups they manage as an owner (each opens AC6, with its
     waiting requests), the groups they may ask to join, and their own requests (A33). Display names only:
     users never need group keys. -->
<script lang="ts">
	import { site } from '#lib/site.svelte.ts';
	import { api } from '#lib/api/client.ts';
	import { actions } from '#lib/actions.svelte.ts';
	import Notice from '#lib/components/Notice.svelte';
	import Scroll from '#lib/components/Scroll.svelte';
	import { formatDate, formatWhen } from '#lib/format.ts';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
	const memberOf = $derived(data.groups.member_of);
	const owns = $derived(data.groups.manages);
	const requestable = $derived(data.requests.requestable.filter((g) => !g.requested));
	const myRequests = $derived(data.requests.requests);
	const act = actions();

	let messages = $state<Record<string, string>>({});
	const decisionWords: Record<string, string> = { approved: 'Approved', denied: 'Denied', withdrawn: 'Withdrawn' };

	async function ask(event: SubmitEvent, id: string, name: string) {
		event.preventDefault();
		const message = messages[id]?.trim();
		const ok = await act.run('requests', () => api.post('/me/group-requests', { body: { group_id: id, ...(message ? { message } : {}) } }), {
			ok: `You asked to join ${name}. You get an email when it is decided.`
		});
		if (ok) messages[id] = '';
	}

	function withdraw(id: string, name: string) {
		act.run('requests', () => api.delete('/me/group-requests/{request}', { path: { request: id } }), { ok: `Your request to join ${name} is withdrawn.` });
	}
</script>

<svelte:head><title>Groups · {site.title}</title></svelte:head>

<div class="ph"><h1>Groups</h1><p>Groups decide which apps you can use and what you can do in them.</p></div>

{#if !memberOf.length && !owns.length}
	<section class="card">
		<p class="empty">You are not in any groups yet. {requestable.length ? 'Ask to join one below, or' : 'An administrator or group owner can'} add you.</p>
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
								<th scope="row"><strong>{g.display_name}</strong>{#if g.open_requests}<span class="badge hl sm req">{g.open_requests === 1 ? '1 request' : `${g.open_requests} requests`}</span>{/if}</th>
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

<Notice note={act.note} at="requests" />

{#if myRequests.length}
	<section class="card">
		<h2 class="sec-h">Your requests</h2>
		<div class="rows">
			{#each myRequests as q (q.id)}
				<div class="row">
					<span class="grow"><strong>{q.group_name}</strong><span class="hint block">Asked {formatWhen(q.created_at)}{q.decided_at ? ` · ${decisionWords[q.decision ?? ''] ?? ''} ${formatWhen(q.decided_at)}` : ''}</span></span>
					{#if q.decision}
						<span class="badge {q.decision === 'approved' ? 'ok' : 'mute'}">{decisionWords[q.decision]}</span>
					{:else}
						<span class="badge hl">Waiting</span>
						<button class="btn alt sm" type="button" aria-disabled={!!act.busy} onclick={() => withdraw(q.id, q.group_name)}>Withdraw<span class="visually-hidden"> the request to join {q.group_name}</span></button>
					{/if}
				</div>
			{/each}
		</div>
	</section>
{/if}

{#if requestable.length}
	<section class="card">
		<h2 class="sec-h">Ask to join</h2>
		<p class="hint intro">Groups you can ask to join. Their owners decide, and you get an email.</p>
		<div class="rows">
			{#each requestable as g (g.id)}
				<div class="row">
					<span class="grow"><strong>{g.display_name}</strong>{#if g.description}<span class="hint block">{g.description}</span>{/if}</span>
					<form class="ask" onsubmit={(e) => ask(e, g.id, g.display_name)}>
						<label class="visually-hidden" for="msg-{g.id}">Message to the owners of {g.display_name} (optional)</label>
						<input class="in" id="msg-{g.id}" maxlength="500" placeholder="Why you need it (optional)" bind:value={messages[g.id]} />
						<button class="btn alt" type="submit" aria-disabled={!!act.busy}>Ask to join<span class="visually-hidden"> {g.display_name}</span></button>
					</form>
				</div>
			{/each}
		</div>
	</section>
{/if}

<style>
	.ask {
		display: flex;
		gap: 10px;
		flex: 1 1 320px;
	}
	.ask .in {
		flex: 1;
		min-width: 0;
	}
	.req {
		margin-left: 8px;
	}
</style>
