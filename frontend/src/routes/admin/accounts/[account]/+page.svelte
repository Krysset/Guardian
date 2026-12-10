<!-- AD2 Account: profile and email (masked until shown; an address set here counts as confirmed), access
     (sign out everywhere, a temporary password, two-factor reset with a reason, disable or enable), groups
     with expiry, recent activity, and delete or erase. A sign-up still waiting for its email confirmation can
     only be looked at: it confirms itself, or goes after 48 hours. -->
<script lang="ts">
	import { site } from '#lib/site.svelte.ts';
	import { goto } from '$app/navigation';
	import { tick } from 'svelte';
	import { api, ApiError, type Schema } from '#lib/api/client.ts';
	import { actions } from '#lib/actions.svelte.ts';
	import { askConfirm } from '#lib/confirm.svelte.ts';
	import ActivityTable from '#lib/components/ActivityTable.svelte';
	import Avatar from '#lib/components/Avatar.svelte';
	import Icon from '#lib/components/Icon.svelte';
	import ImageUpload from '#lib/components/ImageUpload.svelte';
	import LocaleZoneFields from '#lib/components/LocaleZoneFields.svelte';
	import Notice from '#lib/components/Notice.svelte';
	import PasswordField from '#lib/components/PasswordField.svelte';
	import Scroll from '#lib/components/Scroll.svelte';
	import { resetReasons, type ResetReason } from '#lib/events.ts';
	import { focusFirstInvalid, focusId } from '#lib/forms.ts';
	import { copyText, dateInput, endOfDay, formatDate, formatWhen, maskEmail, todayInput } from '#lib/format.ts';
	import { generatePassword } from '#lib/password.ts';
	import { changedFields, profileFields } from '#lib/profile.ts';
	import { accountStatus } from '#lib/status.ts';
	import { guardLeaving } from '#lib/unsaved.svelte.ts';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
	const account = $derived(data.account);
	const name = $derived(account.username);
	const status = $derived(accountStatus(account));
	const pending = $derived(account.status === 'pending');
	const act = actions();
	const path = $derived({ account: account.id });
	const today = todayInput();

	// What a two-factor reset removes, in words: "the authenticator app and 2 security keys".
	function twoFactorMethods(mfa: { totp?: boolean; security_keys?: unknown[] }) {
		const keys = mfa.security_keys?.length ?? 0;
		return [mfa.totp ? 'the authenticator app' : '', keys === 1 ? 'one security key' : keys ? `${keys} security keys` : ''].filter(Boolean).join(' and ');
	}
	const methods = $derived(twoFactorMethods(account.mfa));

	// Profile. An administrator also sets the address (it counts as confirmed). The page is made again for each
	// account (+layout.svelte), so the form starts from this account once.
	const fromAccount = (a: Schema<'Account'>) => ({ ...profileFields(a), email: a.email ?? '' });
	// svelte-ignore state_referenced_locally
	let saved = $state(fromAccount(data.account));
	// svelte-ignore state_referenced_locally
	let form = $state(fromAccount(data.account));
	let showEmail = $state(false);
	let usernameError = $state('');
	// The picture is uploaded on its own, at once, not with the form.
	// svelte-ignore state_referenced_locally
	let picture = $state(data.account.picture_url ?? '');
	const changes = $derived(changedFields(form, saved));
	const dirty = $derived(Object.keys(changes).length > 0);
	let leaving = false;
	guardLeaving(() => !leaving && (dirty || tempPassword !== ''));

	async function saveProfile(event: SubmitEvent) {
		event.preventDefault();
		if (!dirty || act.busy) return;
		usernameError = '';
		await act.run(
			'profile',
			async () => {
				try {
					const updated = await api.patch('/accounts/{account}', { path, body: changes, reason: `change ${name}'s username` });
					saved = fromAccount(updated);
					form = fromAccount(updated);
				} catch (e) {
					if (e instanceof ApiError && e.code === 'username_taken') {
						usernameError = e.message;
						focusId('un');
						throw new ApiError(409, 'cancelled', e.message);
					}
					throw e;
				}
			},
			{ ok: 'Saved.' }
		);
	}

	// Access
	let tempPassword = $state('');
	let tempPassword2 = $state('');
	let showTemp = $state(false);
	let generated = $state('');
	let pwErrors = $state<{ one?: string; two?: string }>({});
	let pwForm: HTMLFormElement | undefined = $state();

	async function generate() {
		tempPassword = tempPassword2 = generatePassword();
		showTemp = true;
		pwErrors = {};
		generated = (await copyText(tempPassword)) ? 'Generated and copied.' : 'Generated. Copy it from the field.';
	}
	// Reasons are picked from a fixed list, so nothing personal is typed into the audit log or the email.
	let reasons = $state<ResetReason[]>([]);
	let reasonError = $state('');

	async function signOutEverywhere() {
		if (!(await askConfirm({ title: `Sign ${name} out everywhere?`, message: 'Every session and app token ends. The account stays enabled.', confirm: 'Sign out everywhere' }))) return;
		act.run('signout', () => api.delete('/accounts/{account}/sessions', { path }), { ok: `${name} is signed out everywhere.` });
	}

	async function setPassword(event: SubmitEvent) {
		event.preventDefault();
		if (act.busy) return;
		pwErrors = tempPassword.length < 10 ? { one: 'Use at least 10 characters.' } : tempPassword !== tempPassword2 ? { two: "The passwords don't match." } : {};
		if (pwErrors.one || pwErrors.two) return focusFirstInvalid(pwForm);
		if (!(await askConfirm({ title: `Set a temporary password for ${name}?`, message: `${name} is signed out everywhere, and must choose a new password at the next sign-in.`, confirm: 'Set password' }))) return;
		const ok = await act.run('password', () => api.put('/accounts/{account}/password', { path, body: { new_password: tempPassword } }), {
			ok: `The temporary password is set. Give it to ${name}; they choose a new one at the next sign-in.`
		});
		if (ok) {
			tempPassword = tempPassword2 = generated = '';
			showTemp = false;
		}
	}

	async function resetTwoFactor(event: SubmitEvent) {
		event.preventDefault();
		if (act.busy) return;
		reasonError = reasons.length ? '' : 'Choose at least one reason.';
		if (reasonError) return focusId('reason-0');
		const told = account.email ? `, and ${name} gets an email with the reason` : '';
		if (!(await askConfirm({ title: `Reset ${name}'s two-factor?`, message: `${methods[0].toUpperCase()}${methods.slice(1)} and the recovery codes are removed${told}.`, confirm: 'Reset two-factor', danger: true })))
			return;
		if (await act.run('mfa', () => api.post('/accounts/{account}/mfa/reset', { path, body: { reasons } }), { ok: `Two-factor is reset. ${name} sets it up again at the next sign-in if it is required.` }))
			reasons = [];
	}

	async function setStatus(next: 'active' | 'disabled') {
		if (next === 'disabled' && !(await askConfirm({ title: `Disable ${name}?`, message: `${name} is signed out everywhere and cannot sign in until enabled again.`, confirm: 'Disable', danger: true }))) return;
		if (await act.run('status', () => api.patch('/accounts/{account}', { path, body: { status: next } }), { ok: next === 'disabled' ? `${name} is disabled.` : `${name} is enabled.` }))
			focusId(next === 'disabled' ? 'acct-enable' : 'acct-disable');
	}

	// Groups
	let addGroup = $state('');
	let addExpires = $state('');
	let editing = $state<string | null>(null);
	let editDate = $state('');
	const memberOf = $derived(new Set(account.groups.map((g) => g.group_id)));
	const addable = $derived(data.groups.filter((g) => !memberOf.has(g.id)));
	const groupBound = (id: string) => data.groups.find((g) => g.id === id)?.single_app;
	const groupName = (id: string) => data.groups.find((g) => g.id === id)?.display_name ?? 'the group';

	async function addToGroup(event: SubmitEvent) {
		event.preventDefault();
		if (!addGroup) {
			act.say('groups', false, 'Choose a group.');
			return focusId('ag');
		}
		const added = groupName(addGroup);
		if (
			await act.run('groups', () => api.put('/groups/{group}/members/{account}', { path: { group: addGroup, account: account.id }, body: addExpires ? { expires_at: endOfDay(addExpires) } : {} }), {
				ok: `${name} is added to ${added}.`
			})
		)
			addGroup = addExpires = '';
	}

	function openEditor(g: { group_id: string; expires_at?: string | null }) {
		editing = g.group_id;
		editDate = dateInput(g.expires_at);
		focusId('exp-' + g.group_id);
	}

	async function closeEditor(group: string) {
		editing = null;
		await tick();
		document.getElementById('change-' + group)?.focus();
	}

	async function saveExpiry(event: SubmitEvent, group: string) {
		event.preventDefault();
		if (
			await act.run('groups', () => api.put('/groups/{group}/members/{account}', { path: { group, account: account.id }, body: editDate ? { expires_at: endOfDay(editDate) } : {} }), {
				ok: editDate ? `The membership ends ${formatDate(endOfDay(editDate))}.` : 'The membership no longer expires.'
			})
		)
			closeEditor(group);
	}

	async function removeFromGroup(group: string, groupName: string) {
		if (!(await askConfirm({ title: `Remove ${name} from ${groupName}?`, message: 'They lose what this group gives them in its apps at once.', confirm: 'Remove', danger: true }))) return;
		if (await act.run('groups', () => api.delete('/groups/{group}/members/{account}', { path: { group, account: account.id } }), { ok: `${name} is removed from ${groupName}.` })) focusId('groups-h');
	}

	// Delete and erase
	async function remove() {
		if (!(await askConfirm({ title: `Delete ${name}?`, message: 'The account is signed out everywhere and erased after 30 days. You can restore it until then.', confirm: 'Delete', danger: true, typeToConfirm: name }))) return;
		if (await act.run('delete', () => api.delete('/accounts/{account}', { path }), { refresh: false })) {
			leaving = true;
			goto('/admin/deleted', { state: { flash: `${name} is deleted. You can restore the account here for 30 days.` } });
		}
	}

	async function erase() {
		if (
			!(await askConfirm({
				title: `Erase ${name} now?`,
				message: `${name} and everything the account owns are erased now. It skips the rest of the 30 days. This cannot be undone.`,
				confirm: 'Erase now',
				danger: true,
				typeToConfirm: name
			}))
		)
			return;
		if (await act.run('delete', () => api.post('/accounts/{account}/erase', { path, body: { username: name } }), { refresh: false })) {
			leaving = true;
			goto('/admin/accounts', { state: { flash: `${name} is erased.` } });
		}
	}
</script>

<svelte:head><title>{name} · Accounts · Admin · {site.title}</title></svelte:head>

<div class="ph">
	<p class="crumb"><a href="/admin/accounts">Accounts</a> / {name}</p>
	<div class="ph-title">
		<Avatar name={saved.display_name || name} {picture} size={52} />
		<div>
			<h1>{name}</h1>
			<div class="badges">
				<span class="badge {status.cls}">{status.text}</span>
				{#if account.has_password === false}<span class="badge">Passkeys only</span>{/if}
				{#if account.is_admin}<span class="badge">Administrator</span>{/if}
			</div>
		</div>
	</div>
	<p class="meta">Created {formatDate(account.created_at)} · last sign-in {account.last_login_at ? formatWhen(account.last_login_at, undefined, true) : 'never'}</p>
</div>

{#if pending}
	<p class="note warn">{name} signed up but has not confirmed their email address yet. Unconfirmed sign-ups are removed after 48 hours.</p>
{/if}

<form class="card" onsubmit={saveProfile} oninput={() => act.note?.at === 'profile' && act.note.ok && act.clear()} novalidate aria-labelledby="profile-h">
	<h2 class="sec-h" id="profile-h">Profile</h2>
	<div class="grid2 fields">
		<div><label class="lbl" for="dn">Display name</label><input class="in" id="dn" maxlength="128" bind:value={form.display_name} /></div>
		<div>
			<label class="lbl" for="un">Username</label>
			<input class="in" id="un" bind:value={form.username} autocapitalize="none" spellcheck="false" aria-invalid={usernameError ? 'true' : undefined} aria-describedby={usernameError ? 'un-err' : undefined} />
			{#if usernameError}<p class="err-t" id="un-err">{usernameError}</p>{/if}
		</div>
		<div><label class="lbl" for="gn">Given name</label><input class="in" id="gn" maxlength="128" bind:value={form.given_name} /></div>
		<div><label class="lbl" for="fn">Family name</label><input class="in" id="fn" maxlength="128" bind:value={form.family_name} /></div>
		<div>
			<label class="lbl" for="em" id="em-l">Email</label>
			{#if showEmail || !saved.email}
				<input class="in" id="em" type="email" bind:value={form.email} placeholder="name@example.com" aria-describedby="em-hint" />
			{:else}
				<div class="boxed" role="group" aria-labelledby="em-l">
					<span>{maskEmail(saved.email)}</span>
					<button class="btn alt sm" type="button" onclick={() => ((showEmail = true), focusId('em'))}><Icon name="eye" />Show<span class="visually-hidden"> and change the email address</span></button>
				</div>
			{/if}
			<p class="hint" id="em-hint">An email set here counts as confirmed. Empty removes it.</p>
		</div>
		<div class="wide">
			<span class="lbl">Picture</span>
			<ImageUpload
				bind:url={picture}
				label="Picture"
				fallback={name.slice(0, 1).toUpperCase()}
				preview={false}
				upload={async (file) => (await api.put('/accounts/{account}/picture', { path: { account: account.id }, file })).url}
				remove={() => api.delete('/accounts/{account}/picture', { path: { account: account.id } })}
			/>
		</div>
		<LocaleZoneFields bind:locale={form.locale} bind:zoneinfo={form.zoneinfo} savedLocale={saved.locale} savedZone={saved.zoneinfo} />
	</div>
	<div class="actions">
		<Notice note={act.note} at="profile" />
		<button class="btn alt" type="button" aria-disabled={!dirty} onclick={() => dirty && ((form = { ...saved }), (usernameError = ''))}>Discard changes</button>
		<button class="btn" type="submit" aria-disabled={!dirty || !!act.busy}>Save profile</button>
	</div>
</form>

<section class="card" aria-labelledby="access-h">
	<h2 class="sec-h" id="access-h">Access</h2>
	<div class="rows">
		<div class="row">
			<span><strong>Sign out everywhere</strong><span class="hint block">Ends all of {name}'s sessions and app tokens.</span></span>
			<button class="btn alt" type="button" aria-disabled={!!act.busy} onclick={signOutEverywhere}>Sign out everywhere</button>
			<Notice note={act.note} at="signout" class="wide" />
		</div>
		<form class="row stacked" bind:this={pwForm} onsubmit={setPassword} novalidate>
			<span><strong>Set a temporary password</strong><span class="hint block">{name} is signed out everywhere and must choose a new one at the next sign-in.</span></span>
			<div class="grid2 wide">
				<PasswordField id="tp" label="Temporary password" bind:value={tempPassword} bind:show={showTemp} error={pwErrors.one} hint="At least 10 characters." />
				<PasswordField id="tp2" label="Temporary password again" bind:value={tempPassword2} error={pwErrors.two} />
			</div>
			<div class="gen wide">
				<button class="btn alt" type="button" onclick={generate}>Generate</button>
				<span class="hint" role="status">{generated}</span>
				<button class="btn" type="submit" aria-disabled={!!act.busy}>Set password</button>
			</div>
			<Notice note={act.note} at="password" class="wide" />
		</form>
		{#if account.mfa.totp || (account.mfa.security_keys ?? []).length}
			<form class="row stacked" onsubmit={resetTwoFactor} novalidate>
				<span class="wide">
					<strong>Reset two-factor</strong>
					{#if account.has_password === false}
						<span class="hint block">{name} signs in with passkeys only, so their passkeys stay until they have a password. Set a temporary password above first.</span>
					{:else}
						<span class="hint block"
							>Removes {methods} and the recovery codes. {account.email ? `${name} gets an email with the reason.` : `${name} has no email address, so tell them yourself.`} Choose one or more reasons.</span
						>
					{/if}
				</span>
				<fieldset class="reason" aria-describedby={reasonError ? 'reason-err' : undefined}>
					<legend class="visually-hidden">Reason</legend>
					{#each Object.entries(resetReasons) as [code, label], i (code)}
						<label class="check"><input type="checkbox" id="reason-{i}" value={code} bind:group={reasons} disabled={account.has_password === false} />{label}</label>
					{/each}
				</fieldset>
				<button class="btn alt" type="submit" aria-disabled={account.has_password === false || !!act.busy}>Reset two-factor</button>
				{#if reasonError}<p class="err-t wide" id="reason-err" role="alert">{reasonError}</p>{/if}
				<Notice note={act.note} at="mfa" class="wide" />
			</form>
		{/if}
		<div class="row">
			{#if pending}
				<span><strong>Waiting for email confirmation</strong><span class="hint block">Nothing to enable yet: the account starts working once {name} opens the link we emailed.</span></span>
			{:else if account.status === 'active'}
				<span><strong>Disable the account</strong><span class="hint block">Disabling signs {name} out everywhere. You can enable it again.</span></span>
				<button class="btn danger" type="button" id="acct-disable" aria-disabled={!!act.busy} onclick={() => setStatus('disabled')}>Disable<span class="visually-hidden"> {name}</span></button>
			{:else}
				<span><strong>Enable the account</strong><span class="hint block">{name} can sign in again.</span></span>
				<button class="btn alt" type="button" id="acct-enable" aria-disabled={!!act.busy} onclick={() => setStatus('active')}>Enable<span class="visually-hidden"> {name}</span></button>
			{/if}
			<Notice note={act.note} at="status" class="wide" />
		</div>
	</div>
</section>

<section class="card" aria-labelledby="groups-h">
	<h2 class="sec-h" id="groups-h" tabindex="-1">Groups</h2>
	<Notice note={act.note} at="groups" class="top" />
	{#if account.groups.length}
		<Scroll class="list" labelledby="groups-h">
			<table class="tbl cards">
				<thead><tr><th>Group</th><th>Expires</th><th><span class="visually-hidden">Actions</span></th></tr></thead>
				<tbody>
					{#each account.groups as g (g.group_id)}
						<tr>
							<th scope="row"><a href="/admin/groups/{g.group_id}">{g.display_name}</a>{#if groupBound(g.group_id)}<span class="badge hl sm single">Single-app</span>{/if}</th>
							<td data-label={editing === g.group_id ? undefined : 'Expires'}>
								{#if editing === g.group_id}
									<form class="edit" onsubmit={(e) => saveExpiry(e, g.group_id)}>
										<label class="visually-hidden" for="exp-{g.group_id}">Expires in {g.display_name}</label>
										<input class="in small" id="exp-{g.group_id}" type="date" min={today} bind:value={editDate} aria-describedby="exp-hint-{g.group_id}" />
										<button class="btn sm" type="submit" aria-disabled={!!act.busy}>Save</button>
										<button class="btn alt sm" type="button" onclick={() => closeEditor(g.group_id)}>Cancel</button>
									</form>
									<span class="hint block" id="exp-hint-{g.group_id}">Leave empty for no expiry.</span>
								{:else}
									<span class="nowrap">{g.expires_at ? formatDate(g.expires_at) : 'Never'}</span>
								{/if}
							</td>
							<td class="end">
								{#if editing !== g.group_id}
									<button class="btn alt sm" type="button" id="change-{g.group_id}" onclick={() => openEditor(g)}>Change expiry<span class="visually-hidden"> in {g.display_name}</span></button>
									<button class="btn alt sm" type="button" aria-disabled={!!act.busy} onclick={() => removeFromGroup(g.group_id, g.display_name)}
										>Remove<span class="visually-hidden"> from {g.display_name}</span></button
									>
								{/if}
							</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</Scroll>
	{:else}
		<p class="hint">Not in any groups.</p>
	{/if}
	<form class="filters add" onsubmit={addToGroup} novalidate>
		<div class="grow2">
			<label class="lbl" for="ag">Add to a group</label>
			<select class="in" id="ag" bind:value={addGroup}>
				<option value="">Choose a group</option>
				{#each addable as g (g.id)}<option value={g.id}>{g.display_name}</option>{/each}
			</select>
		</div>
		<div class="grow1"><label class="lbl" for="ae">Expires <span class="opt">(optional)</span></label><input class="in" id="ae" type="date" min={today} bind:value={addExpires} /></div>
		<button class="btn alt" type="submit" aria-disabled={!!act.busy}><Icon name="plus" />Add</button>
	</form>
</section>

<ActivityTable entries={data.activity} auditHref="/admin/audit?username={encodeURIComponent(name)}" />

<section class="card danger-card" aria-labelledby="danger-h">
	<h2 class="sec-h" id="danger-h">Delete or erase</h2>
	<Notice note={act.note} at="delete" class="top" />
	<div class="rows">
		<div class="row">
			<span><strong>Delete {name}</strong><span class="hint block">Signs them out everywhere. The account is erased after 30 days; you can restore it until then.</span></span>
			<button class="btn danger" type="button" aria-disabled={!!act.busy} onclick={remove}>Delete<span class="visually-hidden"> {name}</span></button>
		</div>
		<div class="row">
			<span><strong>Erase now</strong><span class="hint block">Skips the 30 days. This cannot be undone.</span></span>
			<button class="btn danger" type="button" aria-disabled={!!act.busy} onclick={erase}>Erase now<span class="visually-hidden"> {name}</span></button>
		</div>
	</div>
</section>

<style>
	.meta {
		font-size: 14px;
	}
	.fields,
	.rows {
		margin-top: 14px;
	}
	.note.warn {
		margin: 0;
	}
	.row > :global(.wide),
	.row > .wide {
		flex: 1 1 100%;
	}
	.row.stacked {
		align-items: flex-start;
	}
	.row.stacked > span:first-child {
		flex: 1 1 100%;
	}
	.gen {
		display: flex;
		gap: 12px;
		align-items: center;
		flex-wrap: wrap;
	}
	.gen .hint {
		margin: 0 auto 0 0;
	}
	.reason {
		margin: 0;
		padding: 0;
		border: 0;
		display: flex;
		flex-wrap: wrap;
		gap: 8px 20px;
		flex: 1 1 320px;
	}
	.check {
		display: inline-flex;
		align-items: center;
		gap: 8px;
		font-size: 14px;
	}
	.edit {
		display: flex;
		gap: 6px;
		align-items: center;
		flex-wrap: wrap;
	}
	.single {
		margin-left: 8px;
	}
	.add {
		margin-top: 16px;
	}
	.grow2 {
		flex: 2 1 220px;
	}
	.grow1 {
		flex: 1 1 150px;
	}
	h2:focus {
		outline: none;
	}
</style>
