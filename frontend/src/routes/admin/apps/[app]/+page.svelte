<!-- AD8 App: what to copy into the app (client id, discovery URL, issuer), its settings, who may sign in, the
     secret (rotated with a grace period, shown once in AD10), recent activity, and disable or delete. An app
     admin gets the same page without what only administrators do: choosing the app's admins, the machine API,
     the audit log link and delete; they link only groups they own. -->
<script lang="ts">
	import { site } from '#lib/site.svelte.ts';
	import { goto } from '$app/navigation';
	import { api, type Schema } from '#lib/api/client.ts';
	import { actions } from '#lib/actions.svelte.ts';
	import { askConfirm } from '#lib/confirm.svelte.ts';
	import AccessFields from '#lib/components/AccessFields.svelte';
	import ActivityTable from '#lib/components/ActivityTable.svelte';
	import AppLogo from '#lib/components/AppLogo.svelte';
	import AppSettings, { type AppSettingsValue } from '#lib/components/AppSettings.svelte';
	import CopyField from '#lib/components/CopyField.svelte';
	import Notice from '#lib/components/Notice.svelte';
	import SecretDialog from '#lib/components/SecretDialog.svelte';
	import UriList from '#lib/components/UriList.svelte';
	import { focusId } from '#lib/forms.ts';
	import { guardLeaving } from '#lib/unsaved.svelte.ts';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
	const app = $derived(data.app);
	const act = actions();
	// The logo is uploaded on its own, at once (AppSettings), not with the form.
	// svelte-ignore state_referenced_locally
	let logo = $state(data.app.logo_url ?? '');
	const isAdmin = $derived(data.me.is_admin);
	const name = $derived(app.pretty_name);
	const issuer = location.origin;
	const confidential = $derived(app.client_type === 'confidential');

	type Editable = AppSettingsValue & { pretty_name: string; redirect_uris: string[]; owner_group_id: string };
	const fromApp = (a: Schema<'App'>): Editable => ({
		pretty_name: a.pretty_name,
		description: a.description,
		homepage_url: a.homepage_url ?? '',
		redirect_uris: [...a.redirect_uris],
		post_logout_redirect_uris: [...a.post_logout_redirect_uris],
		backchannel_logout_uris: [...(a.backchannel_logout_uris ?? [])],
		...(a.client_type === 'public' ? { refresh_mode: a.refresh_mode === 'none' ? 'none' : 'rotating' } : {}),
		is_first_party: a.is_first_party,
		access_token_ttl_seconds: a.access_token_ttl_seconds,
		scopes: [...(a.scopes ?? ['openid'])],
		require_mfa: a.require_mfa ?? false,
		...(a.client_type === 'public' ? {} : { require_pkce: a.require_pkce ?? true }),
		signing_alg: a.signing_alg,
		owner_group_id: a.owner_group_id ?? ''
	});
	const accessOf = (a: Schema<'App'>) => ({
		rule: a.access_rule,
		groupIds: [...a.group_ids],
		machine: a.machine_api,
		details: a.member_details,
		requestable: a.requestable
	});

	// The page is made again for each app (+layout.svelte), so the forms start from this app once.
	// svelte-ignore state_referenced_locally
	let form = $state(fromApp(data.app));
	// svelte-ignore state_referenced_locally
	let savedForm = $state(JSON.stringify(fromApp(data.app)));
	// svelte-ignore state_referenced_locally
	let access = $state(accessOf(data.app));
	// svelte-ignore state_referenced_locally
	let savedAccess = $state(JSON.stringify(accessOf(data.app)));
	// Whether a group has owners (other than the administrators' group) who would decide requests for
	// access: linked groups say so themselves; a group just picked is judged from the group list.
	const adminGroupId = $derived(data.groups.find((g) => g.key === 'guardian-admins')?.id);
	const managed = (id: string) => {
		const linked = app.linked_groups.find((g) => g.id === id);
		if (linked) return linked.managed;
		const g = data.groups.find((g) => g.id === id);
		return !!g && !g.is_system && !!g.owner_group_id && g.owner_group_id !== adminGroupId;
	};
	const noDecidingOwners = $derived(!access.groupIds.some(managed));
	const settingsDirty = $derived(JSON.stringify(form) !== savedForm);
	const accessDirty = $derived(JSON.stringify(access) !== savedAccess);
	guardLeaving(() => settingsDirty || accessDirty);

	let redirectList: { commit: () => boolean } | undefined = $state();
	let settingsForm: { commit: () => boolean } | undefined = $state();

	async function saveSettings(event: SubmitEvent) {
		event.preventDefault();
		if (act.busy || !(redirectList?.commit() ?? true) || !(settingsForm?.commit() ?? true)) return;
		if (!settingsDirty) return;
		if (!form.pretty_name.trim()) {
			act.say('settings', false, 'The display name cannot be empty.');
			return focusId('pn');
		}
		if (!form.redirect_uris.length) return act.say('settings', false, 'Keep at least one redirect URI.');
		await act.run(
			'settings',
			async () => {
				const updated = await api.patch('/apps/{app}', {
					path: { app: app.id },
					body: (({ owner_group_id, ...rest }) => ({
						...rest,
						pretty_name: form.pretty_name.trim(),
						description: form.description.trim(),
						...(isAdmin ? { owner_group_id } : {})
					}))(form),
					reason: `change ${name}'s settings`
				});
				form = fromApp(updated);
				savedForm = JSON.stringify(form);
			},
			{ ok: 'Saved.' }
		);
	}

	async function saveAccess(event: SubmitEvent) {
		event.preventDefault();
		if (act.busy || !accessDirty) return;
		await act.run(
			'access',
			async () => {
				const updated = await api.put('/apps/{app}/access', {
					path: { app: app.id },
					body: {
						access_rule: access.rule,
						group_ids: access.groupIds,
						requestable: access.requestable,
						...(confidential && isAdmin ? { machine_api: access.machine, member_details: access.machine && access.details } : {})
					}
				});
				access = accessOf(updated);
				savedAccess = JSON.stringify(access);
			},
			{ ok: 'Saved.' }
		);
	}

	// Credentials
	let grace = $state(3600);
	let secret = $state<{ value: string; until: string | null } | null>(null);
	const graceWords: Record<number, string> = { 3600: '1 hour', 86400: '1 day', 604800: '7 days' };

	async function rotate() {
		const ok = await askConfirm({
			title: `Create a new secret for ${name}?`,
			message: grace
				? `The old secret keeps working for ${graceWords[grace] ?? `${grace} seconds`}, so you can update ${name} first.`
				: `The old secret stops working at once: ${name} cannot sign people in until it has the new one.`,
			confirm: 'Create a new secret',
			danger: !grace
		});
		if (!ok) return;
		await act.run(
			'credentials',
			async () => {
				const r = await api.post('/apps/{app}/secret', { path: { app: app.id }, body: { grace_seconds: grace } });
				secret = { value: r.client_secret, until: grace ? new Date(Date.now() + grace * 1000).toISOString() : null };
			},
			{ refresh: false }
		);
	}

	async function setEnabled(enabled: boolean) {
		if (!enabled && !(await askConfirm({ title: `Disable ${name}?`, message: 'Nobody can sign in to it or refresh their tokens until you enable it again.', confirm: 'Disable', danger: true }))) return;
		if (await act.run('danger', () => api.patch('/apps/{app}', { path: { app: app.id }, body: { enabled } }), { ok: enabled ? `${name} is enabled.` : `${name} is disabled.` }))
			focusId(enabled ? 'app-disable' : 'app-enable');
	}

	async function remove() {
		if (!(await askConfirm({ title: `Delete ${name}?`, message: 'Its secrets, tokens and consents are removed, and nobody can sign in to it. This cannot be undone.', confirm: 'Delete', danger: true, typeToConfirm: app.name }))) return;
		if (await act.run('danger', () => api.delete('/apps/{app}', { path: { app: app.id } }), { refresh: false })) {
			savedForm = JSON.stringify(form);
			savedAccess = JSON.stringify(access);
			goto('/admin/apps', { state: { flash: `${name} is deleted.` } });
		}
	}
</script>

<svelte:head><title>{name} · Apps · Admin · {site.title}</title></svelte:head>

<div class="ph">
	<p class="crumb"><a href="/admin/apps">{isAdmin ? 'Apps' : 'Your apps'}</a> / {name}</p>
	<div class="ph-title">
		<AppLogo name={name} logo={logo} size={52} />
		<div>
			<h1>{name}</h1>
			<div class="badges">
				{#if app.enabled}<span class="badge ok">Enabled</span>{:else}<span class="badge mute">Disabled</span>{/if}
				<span class="badge">{confidential ? 'With a secret' : 'Without a secret'}</span>
				<span class="badge">{app.access_rule === 'anyone' ? 'Anyone with an account' : 'Linked groups only'}</span>
			</div>
		</div>
	</div>
</div>

<section class="card" aria-labelledby="setup-h">
	<h2 class="sec-h" id="setup-h">Setup</h2>
	<p class="hint intro">Copy these into {name}'s OpenID Connect settings.</p>
	<div class="grid2">
		<CopyField label="Client id" value={app.client_id} />
		<CopyField label="Issuer" value={issuer} />
		<div class="wide"><CopyField label="Discovery URL" value="{issuer}/.well-known/openid-configuration" /></div>
	</div>
</section>

<form class="card" onsubmit={saveSettings} oninput={() => act.note?.at === 'settings' && act.note.ok && act.clear()} novalidate aria-labelledby="settings-h">
	<h2 class="sec-h" id="settings-h">Settings</h2>
	<p class="hint intro">The key <code>{app.name}</code> never changes.</p>
	<div class="grid2">
		<div><label class="lbl" for="pn">Display name</label><input class="in" id="pn" maxlength="128" bind:value={form.pretty_name} /></div>
		<div></div>
		<div class="wide"><UriList bind:this={redirectList} id="ru" label="Redirect URIs" bind:uris={form.redirect_uris} required readonly={!isAdmin} hint={!isAdmin ? `Where ${name} receives people after they sign in.` : confidential ? `Where ${name} receives people after they sign in.` : `Where ${name} receives people after they sign in. A native app can use http://127.0.0.1/… (any port) or its own scheme, such as com.example.app:/callback.`} /></div>
	</div>
	<div class="more"><AppSettings bind:this={settingsForm} bind:value={form} scopes={data.scopes} appName={name} locked={!isAdmin} publicApp={!confidential} appId={app.id} bind:logo /></div>
	<div class="owner">
		{#if isAdmin}
			<label class="lbl" for="og">App admins</label>
			<select class="in" id="og" bind:value={form.owner_group_id}>
				<option value="">None: only Guardian administrators</option>
				{#each data.groups as g (g.id)}<option value={g.id}>Members of {g.display_name}</option>{/each}
			</select>
			<p class="hint">They can change these settings, who may sign in (linking only groups they own), the secret, and disable {name}. They see its activity, without IP addresses.</p>
		{:else}
			<span class="lbl">App admins</span>
			<p class="hint">You and the other members of your group. Only a Guardian administrator can change this, delete {name} or turn its machine API on.</p>
		{/if}
	</div>
	<div class="actions">
		<Notice note={act.note} at="settings" />
		<button class="btn" type="submit" aria-disabled={!settingsDirty || !!act.busy}>Save settings</button>
	</div>
</form>

<form class="card" onsubmit={saveAccess} novalidate aria-labelledby="access-h">
	<h2 class="sec-h" id="access-h">Access</h2>
	<p class="hint intro">Who may sign in to {name}, and which groups it is told about.</p>
	<AccessFields bind:rule={access.rule} bind:groupIds={access.groupIds} groups={data.groups} appId={app.id} appName={name} linked={app.linked_groups} ownOnly={!isAdmin} lockedLinks={!isAdmin && app.member_details} />
	<!-- Only with "Linked groups only": open to anyone, there is nothing to ask for. Turning it off withdraws the
	     requests waiting for a decision. -->
	{#if access.rule === 'groups'}
		<label class="switch">
			<span
				><strong>People can ask for access</strong><span class="hint block"
					>From the page that refuses them {name}, and from their Requests page. The owners of its linked groups decide (and Guardian administrators), and choose the group to add them to.</span
				></span
			>
			<input type="checkbox" bind:checked={access.requestable} />
		</label>
		{#if access.requestable && noDecidingOwners}
			<p class="note warn heads-up" role="status">
				{access.groupIds.length
					? `No group linked to ${name} has owners of its own, so only Guardian administrators will see and decide its requests.`
					: `${name} has no linked groups yet, so requests can only be denied. Guardian administrators see them; link a group to approve them.`}
			</p>
		{/if}
	{/if}
	{#if confidential && isAdmin}
		<label class="switch machine">
			<span><strong>Machine API</strong><span class="hint block">{name} may read its linked groups and their members with its own credentials.</span></span>
			<input type="checkbox" bind:checked={access.machine} />
		</label>
		{#if access.machine}
			<label class="switch">
				<span
					><strong>Members' details</strong><span class="hint block"
						>{name} also gets the email and profile of members who have never signed in to it. Without this, it sees only their username, display name and groups until they do.</span
					></span
				>
				<input type="checkbox" bind:checked={access.details} />
			</label>
		{/if}
	{/if}
	<div class="actions">
		<Notice note={act.note} at="access" />
		<button class="btn" type="submit" aria-disabled={!accessDirty || !!act.busy}>Save access</button>
	</div>
</form>

{#if confidential}
	<section class="card" aria-labelledby="cred-h">
		<h2 class="sec-h" id="cred-h">Credentials</h2>
		<p class="hint intro">The secret is only shown when it is created.</p>
		<div class="rotate">
			<div>
				<label class="lbl" for="gr">Keep the old secret working for</label>
				<select class="in" id="gr" bind:value={grace}>
					<option value={0}>No time: stop it now</option>
					<option value={3600}>1 hour</option>
					<option value={86400}>1 day</option>
					<option value={604800}>7 days</option>
				</select>
			</div>
			<button class="btn alt" type="button" aria-disabled={!!act.busy} onclick={rotate}>Create a new secret</button>
		</div>
		<Notice note={act.note} at="credentials" />
	</section>
{/if}

<ActivityTable entries={data.activity} auditHref={isAdmin ? `/admin/audit?app=${app.id}` : undefined} />

<section class="card danger-card" aria-labelledby="danger-h">
	<h2 class="sec-h" id="danger-h">{isAdmin ? 'Disable or delete' : 'Disable'}</h2>
	<Notice note={act.note} at="danger" class="top" />
	<div class="rows">
		<div class="row">
			{#if app.enabled}
				<span><strong>Disable {name}</strong><span class="hint block">Nobody can sign in or refresh until you enable it again.</span></span>
				<button class="btn danger" type="button" id="app-disable" aria-disabled={!!act.busy} onclick={() => setEnabled(false)}>Disable<span class="visually-hidden"> {name}</span></button>
			{:else}
				<span><strong>Enable {name}</strong><span class="hint block">People who may sign in to it can do so again.</span></span>
				<button class="btn alt" type="button" id="app-enable" aria-disabled={!!act.busy} onclick={() => setEnabled(true)}>Enable<span class="visually-hidden"> {name}</span></button>
			{/if}
		</div>
		{#if isAdmin}
			<div class="row">
				<span><strong>Delete {name}</strong><span class="hint block">Removes its secrets, tokens and consents. You type its key, {app.name}, to confirm.</span></span>
				<button class="btn danger" type="button" aria-disabled={!!act.busy} onclick={remove}>Delete<span class="visually-hidden"> {name}</span></button>
			</div>
		{/if}
	</div>
</section>

{#if secret}
	<SecretDialog appName={name} secret={secret.value} oldUntil={secret.until} done={() => (secret = null)} />
{/if}

<style>
	.owner {
		margin-top: 20px;
		max-width: 520px;
	}
	code {
		font-size: 14px;
	}
	.more {
		margin-top: 18px;
	}
	.switch {
		margin-top: 20px;
	}
	.rotate {
		display: flex;
		gap: 12px;
		align-items: flex-end;
		flex-wrap: wrap;
	}
	.rotate > div {
		flex: 0 1 280px;
	}
	@media (max-width: 760px) {
		.ph-title :global(img),
		.ph-title :global(.tile) {
			width: 40px;
			height: 40px;
		}
	}
	.heads-up {
		margin: 8px 0 0;
	}
</style>
