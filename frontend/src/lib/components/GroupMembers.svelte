<!-- A group's members (AC6 for owners, AD5 for administrators): add one, change when a membership expires,
     remove one. Owners type an exact username or email and get only "Added" or the API's "No account has
     that username or email address."; administrators also get matching accounts as they type (`search`). -->
<script lang="ts">
	import { tick } from 'svelte';
	import { api, isCancelled, type Schema } from '#lib/api/client.ts';
	import { actions } from '#lib/actions.svelte.ts';
	import { askConfirm } from '#lib/confirm.svelte.ts';
	import { focusId } from '#lib/forms.ts';
	import { dateInput, endOfDay, formatDate, todayInput } from '#lib/format.ts';
	import Avatar from './Avatar.svelte';
	import Icon from './Icon.svelte';
	import Notice from './Notice.svelte';
	import Scroll from './Scroll.svelte';

	let {
		groupId,
		groupName,
		members,
		search = false,
		accountLinks = false
	}: { groupId: string; groupName: string; members: Schema<'GroupMember'>[]; search?: boolean; accountLinks?: boolean } = $props();

	const act = actions();
	const today = todayInput();
	let login = $state('');
	let expires = $state('');
	let editing = $state<string | null>(null);
	let editDate = $state('');
	let matches = $state<Schema<'Account'>[]>([]);
	let matchList: HTMLUListElement | undefined = $state();

	const memberIds = $derived(new Set(members.map((m) => m.account_id)));
	const expiresAt = () => (expires ? { expires_at: endOfDay(expires) } : {});

	// Suggestions: only the answer to what is typed now counts. A newer keystroke cancels the request before.
	let timer: ReturnType<typeof setTimeout> | undefined;
	let pending: AbortController | undefined;
	$effect(() => () => {
		clearTimeout(timer);
		pending?.abort();
	});

	function lookup() {
		if (!search) return;
		clearTimeout(timer);
		pending?.abort();
		const q = login.trim();
		if (q.length < 2) {
			matches = [];
			return;
		}
		timer = setTimeout(async () => {
			const ctl = (pending = new AbortController());
			try {
				const page = await api.get('/accounts', { query: { q, limit: 6 }, signal: ctl.signal });
				if (!ctl.signal.aborted) matches = page.items.filter((a) => !memberIds.has(a.id));
			} catch (e) {
				if (!isCancelled(e)) matches = [];
			}
		}, 200);
	}

	// Arrow keys move between the suggestions' Add buttons, and back to the field.
	function arrows(event: KeyboardEvent) {
		if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return;
		const buttons = [...(matchList?.querySelectorAll('button') ?? [])];
		if (!buttons.length) return;
		event.preventDefault();
		const at = buttons.indexOf(document.activeElement as HTMLButtonElement);
		const next = event.key === 'ArrowDown' ? at + 1 : at - 1;
		if (next < 0) document.getElementById('who')?.focus();
		else buttons[Math.min(next, buttons.length - 1)].focus();
	}

	async function added(username: string) {
		login = '';
		expires = '';
		matches = [];
		act.say('add', true, `Added ${username}.`);
	}

	async function add(event: SubmitEvent) {
		event.preventDefault();
		const typed = login.trim();
		if (!typed) {
			act.say('add', false, 'Type a username or an email address.');
			return focusId('who');
		}
		// With suggestions on screen, Enter adds the one that is meant: the only one, or the exact match.
		const exact = matches.find((a) => a.username.toLowerCase() === typed.toLowerCase() || a.email?.toLowerCase() === typed.toLowerCase());
		if (search && !exact && matches.length > 1) {
			act.say('add', false, 'Several accounts match. Pick one below.');
			await tick();
			matchList?.querySelector('button')?.focus();
			return;
		}
		const one = exact ?? (search && matches.length === 1 ? matches[0] : undefined);
		if (one) return addAccount(one);
		let username = typed;
		if (
			await act.run('add', async () => {
				const r = await api.post('/groups/{group}/members', { path: { group: groupId }, body: { login: typed, ...expiresAt() } });
				username = r.username ?? typed;
			})
		)
			added(username);
	}

	async function addAccount(account: Schema<'Account'>) {
		if (await act.run('add', () => api.put('/groups/{group}/members/{account}', { path: { group: groupId, account: account.id }, body: expiresAt() }))) {
			added(account.username);
			focusId('who');
		}
	}

	function openEditor(m: Schema<'GroupMember'>) {
		editing = m.account_id;
		editDate = dateInput(m.expires_at);
		focusId('exp-' + m.account_id);
	}

	async function closeEditor(accountId: string) {
		editing = null;
		await tick();
		document.getElementById('change-' + accountId)?.focus();
	}

	async function saveExpiry(event: SubmitEvent, m: Schema<'GroupMember'>) {
		event.preventDefault();
		if (
			await act.run('members', () => api.put('/groups/{group}/members/{account}', { path: { group: groupId, account: m.account_id }, body: editDate ? { expires_at: endOfDay(editDate) } : {} }), {
				ok: `${m.username}'s membership ${editDate ? `ends ${formatDate(endOfDay(editDate))}` : 'no longer expires'}.`
			})
		)
			closeEditor(m.account_id);
	}

	async function remove(accountId: string, name: string) {
		if (!(await askConfirm({ title: `Remove ${name} from ${groupName}?`, message: 'They lose what this group gives them in its apps at once.', confirm: 'Remove', danger: true }))) return;
		if (await act.run('members', () => api.delete('/groups/{group}/members/{account}', { path: { group: groupId, account: accountId } }), { ok: `${name} is removed.` }))
			focusId('members-h');
	}
</script>

<form class="card" onsubmit={add} novalidate aria-labelledby="add-h">
	<h2 class="sec-h" id="add-h">Add a member</h2>
	<p class="hint intro">Leave the expiry empty to keep them until they are removed.</p>
	<div class="filters">
		<div class="who">
			<label class="lbl" for="who">Username or email</label>
			<input
				class="in"
				id="who"
				bind:value={login}
				oninput={lookup}
				onkeydown={arrows}
				placeholder={search ? 'Search accounts' : 'Exact username or email'}
				autocomplete="off"
				autocapitalize="none"
				spellcheck="false"
				aria-describedby="who-hint"
			/>
		</div>
		<div class="when">
			<label class="lbl" for="exp">Expires <span class="opt">(optional)</span></label>
			<input class="in" id="exp" type="date" min={today} bind:value={expires} />
		</div>
		<button class="btn" type="submit" aria-disabled={!!act.busy}><Icon name="plus" />Add</button>
	</div>
	{#if search && matches.length}
		<!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
		<ul class="matches" aria-label="Matching accounts" bind:this={matchList} onkeydown={arrows}>
			{#each matches as a (a.id)}
				<li>
					<span><strong>{a.display_name || a.username}</strong> <span class="hint inline">{a.username}</span></span>
					<button class="btn alt sm" type="button" aria-disabled={!!act.busy} onclick={() => addAccount(a)}>Add<span class="visually-hidden"> {a.username}</span></button>
				</li>
			{/each}
		</ul>
	{/if}
	<p class="hint" id="who-hint">{search ? 'Matching accounts show as you type. Arrow keys move to them.' : 'Type it exactly. There are no suggestions.'}</p>
	<Notice note={act.note} at="add" />
</form>

<section class="card" aria-labelledby="members-h">
	<h2 class="sec-h" id="members-h" tabindex="-1">Members</h2>
	<p class="hint intro">{members.length === 1 ? '1 member' : `${members.length} members`}</p>
	<Notice note={act.note} at="members" class="top" />
	{#if members.length}
		<Scroll labelledby="members-h">
			<table class="tbl cards">
				<thead><tr><th>Member</th><th>Added</th><th>Expires</th><th><span class="visually-hidden">Actions</span></th></tr></thead>
				<tbody>
					{#each members as m (m.account_id)}
						<tr>
							<th scope="row">
								<span class="member">
									<Avatar name={m.display_name || m.username} />
									<span>
										{#if accountLinks}<a href="/admin/accounts/{m.account_id}">{m.display_name || m.username}</a>{:else}<strong>{m.display_name || m.username}</strong>{/if}
										<span class="hint block">{m.username}</span>
									</span>
								</span>
							</th>
							<td class="nowrap" data-label="Added">{formatDate(m.added_at)}</td>
							<td data-label={editing === m.account_id ? undefined : 'Expires'}>
								{#if editing === m.account_id}
									<form class="edit" onsubmit={(e) => saveExpiry(e, m)}>
										<label class="visually-hidden" for="exp-{m.account_id}">Expires for {m.username}</label>
										<input class="in small" id="exp-{m.account_id}" type="date" min={today} bind:value={editDate} aria-describedby="exp-hint-{m.account_id}" />
										<button class="btn sm" type="submit" aria-disabled={!!act.busy}>Save</button>
										<button class="btn alt sm" type="button" onclick={() => closeEditor(m.account_id)}>Cancel</button>
									</form>
									<span class="hint block" id="exp-hint-{m.account_id}">Leave empty for no expiry.</span>
								{:else}
									<span class="nowrap">{m.expires_at ? formatDate(m.expires_at) : 'Never'}</span>
									<button class="btn alt sm change" type="button" id="change-{m.account_id}" onclick={() => openEditor(m)}>Change<span class="visually-hidden"> expiry for {m.username}</span></button>
								{/if}
							</td>
							<td class="end"
								><button class="btn alt sm" type="button" aria-disabled={!!act.busy} onclick={() => remove(m.account_id, m.display_name || m.username)}
									>Remove<span class="visually-hidden"> {m.username}</span></button
								></td
							>
						</tr>
					{/each}
				</tbody>
			</table>
		</Scroll>
	{:else}
		<p class="empty">No members yet. Add someone above.</p>
	{/if}
</section>

<style>
	.who {
		flex: 2 1 260px;
	}
	.when {
		flex: 1 1 160px;
	}
	.matches {
		list-style: none;
		margin: 10px 0 0;
		padding: 6px;
		border: 1px solid var(--line);
		border-radius: 8px;
		background: var(--field);
	}
	.matches li {
		display: flex;
		justify-content: space-between;
		align-items: center;
		gap: 12px;
		padding: 6px 8px;
	}
	.matches strong {
		font-weight: 600;
	}
	.inline {
		margin: 0 0 0 6px;
	}
	.member {
		display: flex;
		gap: 10px;
		align-items: center;
	}
	.member strong {
		font-weight: 600;
	}
	.change {
		margin-left: 6px;
	}
	.edit {
		display: flex;
		gap: 6px;
		align-items: center;
		flex-wrap: wrap;
	}
	h2:focus {
		outline: none;
	}
</style>
