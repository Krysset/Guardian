<!-- AD12 Deleted accounts: accounts in their grace period. Restore one, or erase it now (type the username). -->
<script lang="ts">
	import { site } from '#lib/site.svelte.ts';
	import { goto } from '$app/navigation';
	import { api } from '#lib/api/client.ts';
	import { actions } from '#lib/actions.svelte.ts';
	import { askConfirm } from '#lib/confirm.svelte.ts';
	import Notice from '#lib/components/Notice.svelte';
	import Scroll from '#lib/components/Scroll.svelte';
	import { formatDate } from '#lib/format.ts';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
	const deleted = $derived(data.deleted);
	const act = actions();

	async function restore(id: string, name: string) {
		if (await act.run('deleted', () => api.post('/accounts/{account}/restore', { path: { account: id } }), { refresh: false }))
			goto(`/admin/accounts/${id}`, { state: { flash: `${name} is restored. They can sign in again.` } });
	}

	async function erase(id: string, name: string) {
		const ok = await askConfirm({
			title: `Erase ${name} now?`,
			message: `${name} and everything the account owns are erased now. This cannot be undone.`,
			confirm: 'Erase now',
			danger: true,
			typeToConfirm: name
		});
		if (ok) act.run('deleted', () => api.post('/accounts/{account}/erase', { path: { account: id }, body: { username: name } }), { ok: `${name} is erased.` });
	}
</script>

<svelte:head><title>Deleted accounts · Admin · {site.title}</title></svelte:head>

<div class="ph"><h1>Deleted accounts</h1><p>Accounts in their grace period. Restore one, or erase it now.</p></div>

<section class="card" aria-label="Deleted accounts">
	<Notice note={act.note} at="deleted" class="top" />
	{#if deleted.length}
		<Scroll label="Deleted accounts list">
			<table class="tbl cards">
				<caption class="visually-hidden">Deleted accounts</caption>
				<thead><tr><th>Username</th><th>Deleted</th><th>Erased on</th><th>Deleted by</th><th><span class="visually-hidden">Actions</span></th></tr></thead>
				<tbody>
					{#each deleted as d (d.id)}
						<tr>
							<th scope="row"><strong>{d.username}</strong></th>
							<td class="nowrap" data-label="Deleted">{formatDate(d.deleted_at)}</td>
							<td class="nowrap" data-label="Erased on">{formatDate(d.erase_after)}</td>
							<td data-label="By">{d.deleted_by_itself ? 'Themselves' : d.deleted_by_username || 'An erased account'}</td>
							<td class="end">
								<button class="btn alt sm" type="button" aria-disabled={!!act.busy} onclick={() => restore(d.id, d.username)}>Restore<span class="visually-hidden"> {d.username}</span></button>
								<button class="btn danger sm" type="button" aria-disabled={!!act.busy} onclick={() => erase(d.id, d.username)}>Erase now<span class="visually-hidden"> {d.username}</span></button>
							</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</Scroll>
		<p class="hint">Accounts are erased by themselves when their 30 days are up.</p>
	{:else}
		<p class="empty">No accounts are waiting to be erased.</p>
	{/if}
</section>
