<!-- AC10 Requests: requests for access to apps (A33). People ask for an app, never for a group. Whoever decides
     (the owners of the app's linked groups, and Guardian administrators, who see every request) approves
     into one of the app's groups they may add people to, seeing what else that group gives, optionally until a date; or
     denies (asked first). The first decision counts, and whoever asked gets an email either way. Below: the
     user's own requests, and the apps they may ask for. -->
<script lang="ts">
	import { site } from '#lib/site.svelte.ts';
	import { refreshAll } from '$app/navigation';
	import { api, ApiError } from '#lib/api/client.ts';
	import { actions } from '#lib/actions.svelte.ts';
	import { askConfirm } from '#lib/confirm.svelte.ts';
	import AppLogo from '#lib/components/AppLogo.svelte';
	import Notice from '#lib/components/Notice.svelte';
	import { endOfDay, formatWhen, todayInput } from '#lib/format.ts';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
	type ToDecide = (typeof data.toDecide)[number];

	const toDecide = $derived(data.toDecide);
	const myRequests = $derived(data.mine.requests);
	const requestable = $derived(data.mine.requestable.filter((a) => !a.requested));
	const act = actions();
	const today = todayInput();

	// Per request: the chosen group (the only one, when there is one) and the end date.
	let chosen = $state<Record<string, string>>({});
	let until = $state<Record<string, string>>({});
	let messages = $state<Record<string, string>>({});
	const groupOf = (q: ToDecide) => chosen[q.id] ?? (q.groups.length === 1 ? q.groups[0].id : '');

	const decisionWords: Record<string, string> = { approved: 'Approved', denied: 'Denied', withdrawn: 'Withdrawn' };

	async function decide(q: ToDecide, approve: boolean) {
		const who = q.display_name || q.username;
		const groupId = groupOf(q);
		const group = q.groups.find((g) => g.id === groupId);
		if (approve && !group) {
			act.say('decide', false, `Choose the group to add ${who} to.`);
			return;
		}
		if (!approve && !(await askConfirm({ title: `Deny ${who}'s request?`, message: `${who} is told by email that they did not get access to ${q.app_name}.`, confirm: 'Deny' }))) return;
		const date = until[q.id];
		await act.run(
			'decide',
			() =>
				api
					.post('/access-requests/{request}', {
						path: { request: q.id },
						body: approve ? { approve, group_id: groupId, ...(date ? { expires_at: endOfDay(date) } : {}) } : { approve }
					})
					.catch(async (e) => {
						// Someone else decided it first, or it was withdrawn: the list is out of date, so it is read
						// again and the request leaves it.
						if (e instanceof ApiError && (e.code === 'request_not_open' || e.code === 'not_found')) await refreshAll();
						throw e;
					}),
			{
				ok: approve && group ? `${who} was added to ${group.display_name} and can use ${q.app_name}.` : `${who}'s request was denied.`,
				errors: {
					request_not_open: `${who}'s request was already decided by someone else.`,
					not_found: `${who}'s request is gone: it was withdrawn or decided.`
				}
			}
		);
	}

	async function ask(event: SubmitEvent, app: string, name: string) {
		event.preventDefault();
		const message = messages[app]?.trim();
		const ok = await act.run('mine', () => api.post('/me/access-requests', { body: { app_id: app, ...(message ? { message } : {}) } }), {
			ok: `You asked for access to ${name}. You get an email when it is decided.`
		});
		if (ok) messages[app] = '';
	}

	function withdraw(id: string, name: string) {
		act.run('mine', () => api.delete('/me/access-requests/{request}', { path: { request: id } }), { ok: `Your request for ${name} is withdrawn.` });
	}
</script>

<svelte:head><title>Requests · {site.title}</title></svelte:head>

<div class="ph"><h1>Requests</h1><p>Ask for access to an app, and decide the requests for apps your groups give.</p></div>

{#if toDecide.length || act.note?.at === 'decide'}
	<section class="card" aria-labelledby="decide-h">
		<h2 class="sec-h" id="decide-h">Waiting for your decision</h2>
		<p class="hint intro">To approve, choose the group to add them to. The first decision counts, and whoever asked is told by email.</p>
		<Notice note={act.note} at="decide" class="top" />
		<div class="rows">
			{#each toDecide as q (q.id)}
				{@const who = q.display_name || q.username}
				{@const picked = q.groups.find((g) => g.id === groupOf(q))}
				<div class="row request">
					<span class="grow">
						<strong>{who}</strong> asks for <strong>{q.app_name}</strong>
						{#if q.display_name}<span class="hint block">{q.username}</span>{/if}
						<span class="hint block">Asked {formatWhen(q.created_at, undefined, true)}</span>
						{#if q.message}<span class="message">“{q.message}”</span>{/if}
					</span>
					<span class="decide">
						{#if q.groups.length}
							<label class="lbl small" for="group-{q.id}">Add to group<span class="visually-hidden"> for {who}</span></label>
							<select class="in" id="group-{q.id}" value={groupOf(q)} onchange={(e) => (chosen[q.id] = e.currentTarget.value)}>
								{#if q.groups.length > 1}<option value="" disabled>Choose a group</option>{/if}
								{#each q.groups as g (g.id)}<option value={g.id}>{g.display_name}</option>{/each}
							</select>
							{#if picked}
								<span class="hint gives">{picked.other_apps.length ? `Also gives: ${picked.other_apps.join(', ')}` : `Gives ${q.app_name} only`}</span>
							{/if}
							<label class="lbl small" for="until-{q.id}">Until <span class="opt">(optional)</span><span class="visually-hidden"> for {who}</span></label>
							<input class="in" id="until-{q.id}" type="date" min={today} bind:value={until[q.id]} />
						{:else}
							<span class="hint gives">{q.app_name} has no linked groups, so there is no group to add them to. Link one on the app's page to approve, or deny.</span>
						{/if}
						<span class="buttons">
							<button class="btn alt" type="button" aria-disabled={!!act.busy} onclick={() => decide(q, false)}>Deny<span class="visually-hidden"> {who}</span></button>
							{#if q.groups.length}<button class="btn" type="button" aria-disabled={!!act.busy} onclick={() => decide(q, true)}>Approve<span class="visually-hidden"> {who}</span></button>{/if}
						</span>
					</span>
				</div>
			{/each}
		</div>
	</section>
{/if}

<Notice note={act.note} at="mine" />

{#if myRequests.length}
	<section class="card" aria-labelledby="mine-h">
		<h2 class="sec-h" id="mine-h">Your requests</h2>
		<div class="rows">
			{#each myRequests as q (q.id)}
				<div class="row">
					<span class="grow">
						<strong>{q.app_name}</strong>
						<span class="hint block">Asked {formatWhen(q.created_at)}{q.decided_at ? ` · ${decisionWords[q.decision ?? ''] ?? ''} ${formatWhen(q.decided_at)}` : ''}</span>
					</span>
					{#if q.decision}
						<span class="badge {q.decision === 'approved' ? 'ok' : 'mute'}">{decisionWords[q.decision]}</span>
					{:else}
						<span class="badge hl">Waiting</span>
						<button class="btn alt sm" type="button" aria-disabled={!!act.busy} onclick={() => withdraw(q.id, q.app_name)}>Withdraw<span class="visually-hidden"> the request for {q.app_name}</span></button>
					{/if}
				</div>
			{/each}
		</div>
	</section>
{/if}

<section class="card" aria-labelledby="ask-h">
	<h2 class="sec-h" id="ask-h">Ask for access</h2>
	{#if requestable.length}
		<p class="hint intro">Apps you can ask for. The people who manage each one decide, and you get an email.</p>
		<div class="rows">
			{#each requestable as a (a.id)}
				<div class="row">
					<span class="app">
						<AppLogo name={a.display_name} logo={a.logo_url} />
						<span class="grow"><strong>{a.display_name}</strong>{#if a.description}<span class="hint block">{a.description}</span>{/if}</span>
					</span>
					<form class="ask" onsubmit={(e) => ask(e, a.id, a.display_name)}>
						<label class="visually-hidden" for="msg-{a.id}">Why you need {a.display_name} (optional)</label>
						<input class="in" id="msg-{a.id}" maxlength="500" placeholder="Why you need it (optional)" bind:value={messages[a.id]} />
						<button class="btn alt" type="submit" aria-disabled={!!act.busy}>Ask for access<span class="visually-hidden"> to {a.display_name}</span></button>
					</form>
				</div>
			{/each}
		</div>
	{:else}
		<p class="empty">There are no apps to ask for right now. An administrator can give you access.</p>
	{/if}
</section>

<style>
	.request {
		align-items: flex-start;
		gap: 18px;
	}
	.message {
		display: block;
		margin-top: 6px;
		overflow-wrap: anywhere;
	}
	.decide {
		display: flex;
		flex-direction: column;
		gap: 6px;
		flex: 0 1 300px;
		min-width: 0;
	}
	.gives {
		font-size: 13px;
	}
	.small {
		font-size: 13px;
	}
	.buttons {
		margin-top: 4px;
	}
	.app {
		display: flex;
		gap: 12px;
		align-items: center;
		flex: 1 1 240px;
		min-width: 0;
	}
	.ask {
		display: flex;
		gap: 10px;
		flex: 1 1 320px;
	}
	.ask .in {
		flex: 1;
		min-width: 0;
	}
</style>
