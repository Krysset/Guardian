<!-- Open requests to join a group (A33), for its owners (AC6) and administrators (AD5): approve, optionally
     until a date, or deny (asked first). Whoever asked gets an email either way. -->
<script lang="ts">
	import { api, type Schema } from '#lib/api/client.ts';
	import { actions } from '#lib/actions.svelte.ts';
	import { askConfirm } from '#lib/confirm.svelte.ts';
	import { endOfDay, formatWhen, todayInput } from '#lib/format.ts';
	import Notice from './Notice.svelte';

	let { groupId, groupName, requests }: { groupId: string; groupName: string; requests: Schema<'GroupRequest'>[] } = $props();

	const act = actions();
	let until = $state<Record<string, string>>({});
	const today = todayInput();

	async function decide(q: Schema<'GroupRequest'>, approve: boolean) {
		const who = q.display_name || q.username;
		if (!approve && !(await askConfirm({ title: `Deny ${who}'s request?`, message: `${who} is told by email that they were not added to ${groupName}.`, confirm: 'Deny' }))) return;
		const date = until[q.id];
		await act.run(
			'requests',
			() =>
				api.post('/groups/{group}/requests/{request}', {
					path: { group: groupId, request: q.id },
					body: { approve, ...(approve && date ? { expires_at: endOfDay(date) } : {}) }
				}),
			{ ok: approve ? `${who} was added to ${groupName}.` : `${who}'s request was denied.` }
		);
	}
</script>

{#if requests.length || act.note}
	<section class="card" aria-labelledby="req-h">
		<h2 class="sec-h" id="req-h">Requests to join</h2>
		<p class="hint intro">Whoever asked is told by email when you decide.</p>
		<Notice note={act.note} at="requests" class="top" />
		<div class="rows">
			{#each requests as q (q.id)}
				{@const who = q.display_name || q.username}
				<div class="row">
					<span class="grow">
						<strong>{who}</strong>
						{#if q.display_name}<span class="hint block">{q.username}</span>{/if}
						<span class="hint block">Asked {formatWhen(q.created_at, undefined, true)}</span>
						{#if q.message}<span class="message">“{q.message}”</span>{/if}
					</span>
					<span class="decide">
						<label class="lbl small" for="until-{q.id}">Until <span class="opt">(optional)</span><span class="visually-hidden"> for {who}</span></label>
						<input class="in" id="until-{q.id}" type="date" min={today} bind:value={until[q.id]} />
						<span class="buttons">
							<button class="btn alt" type="button" aria-disabled={!!act.busy} onclick={() => decide(q, false)}>Deny<span class="visually-hidden"> {who}</span></button>
							<button class="btn" type="button" aria-disabled={!!act.busy} onclick={() => decide(q, true)}>Approve<span class="visually-hidden"> {who}</span></button>
						</span>
					</span>
				</div>
			{/each}
		</div>
	</section>
{/if}

<style>
	.row {
		align-items: center;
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
	}
	.small {
		font-size: 13px;
	}
	.buttons {
		margin-top: 4px;
	}
</style>
