<!-- AD6 New group: the display name, the key (suggested from the name, checked as typed; it never changes),
     an optional owner group, and "Is this group for one app only?" with neither answer chosen; Yes asks for
     the app. With ?copy=<id> it copies a group (A29): every field starts from the original and can be
     changed, and the members and their expiry dates come along; app links do not. -->
<script lang="ts">
	import { site } from '#lib/site.svelte.ts';
	import { goto } from '$app/navigation';
	import { api, ApiError } from '#lib/api/client.ts';
	import { actions } from '#lib/actions.svelte.ts';
	import Notice from '#lib/components/Notice.svelte';
	import { focusFirstInvalid, focusId } from '#lib/forms.ts';
	import { guardLeaving } from '#lib/unsaved.svelte.ts';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
	const act = actions();

	// The page is made again for each group copied (+layout.svelte), so the copy's source is fixed here.
	// svelte-ignore state_referenced_locally
	const source = data.source;
	let key = $state(source ? `${source.key}-copy`.slice(0, 63) : '');
	let displayName = $state(source ? `${source.display_name} (copy)`.slice(0, 128) : '');
	let description = $state(source?.description ?? '');
	let owner = $state(source?.owner_group_id ?? '');
	let oneApp = $state<'' | 'yes' | 'no'>('');
	let app = $state('');
	let errors = $state<{ key?: string; name?: string; oneApp?: string; app?: string }>({});
	let formEl: HTMLFormElement | undefined = $state();
	let created = false;
	guardLeaving(() => !created && !source && Boolean(displayName.trim() || description.trim()));

	// The key follows the display name ("Test group" → "test-group") until it is typed in by hand; clearing it
	// makes it follow again.
	let keyEdited = false;
	function suggestKey(name: string): string {
		return name
			.normalize('NFD')
			.replace(/[\u0300-\u036f]/g, '')
			.toLowerCase()
			.replace(/[^a-z0-9]+/g, '-')
			.replace(/^-+/, '')
			.slice(0, 63)
			.replace(/-+$/, '');
	}
	function nameTyped() {
		if (!keyEdited) key = suggestKey(displayName);
	}

	const keyOk = $derived(/^[a-z0-9][a-z0-9._-]{1,62}$/.test(key));
	const taken = $derived(data.groups.some((g) => g.key === key));
	// Any app may be chosen, enabled or not; an app may have several single-app groups.
	const apps = $derived([...data.apps].sort((a, b) => a.pretty_name.localeCompare(b.pretty_name)));

	async function create(event: SubmitEvent) {
		event.preventDefault();
		if (act.busy) return;
		const e: typeof errors = {};
		if (!keyOk) e.key = 'Use 2–63 lowercase letters, digits, dots, dashes or underscores, starting with a letter or digit.';
		else if (taken) e.key = 'A group already has that key.';
		if (!displayName.trim()) e.name = 'Give the group a name people will see.';
		if (!source) {
			if (!oneApp) e.oneApp = 'Choose Yes or No.';
			else if (oneApp === 'yes' && !app) e.app = 'Choose the app.';
		}
		errors = e;
		if (Object.keys(e).length) return e.oneApp && !e.key && !e.name ? focusId('one-yes') : focusFirstInvalid(formEl);
		const fields = {
			key,
			display_name: displayName.trim(),
			...(description.trim() ? { description: description.trim() } : {}),
			...(owner ? { owner_group_id: owner } : {})
		};
		let id = '';
		const ok = await act.run(
			'create',
			async () => {
				try {
					const g = source
						? await api.post('/groups/{group}/copy', { path: { group: source.id }, body: fields, reason: 'copy a group with an owner group' })
						: await api.post('/groups', { body: { ...fields, ...(oneApp === 'yes' ? { bound_app_id: app } : {}) }, reason: 'create a group with an owner group' });
					id = g.id;
				} catch (err) {
					if (err instanceof ApiError && err.status === 409) {
						errors = { key: err.message };
						focusFirstInvalid(formEl);
						throw new ApiError(409, 'cancelled', err.message);
					}
					throw err;
				}
			}
		);
		if (ok) {
			created = true;
			goto(`/admin/groups/${id}`, { state: { flash: source ? `${fields.display_name} is created, with the same members.` : `${fields.display_name} is created. Add its members below.` } });
		}
	}
</script>

<svelte:head><title>{source ? 'Copy group' : 'New group'} · Groups · Admin · {site.title}</title></svelte:head>

{#if source}
	<div class="ph">
		<p class="crumb"><a href="/admin/groups">Groups</a> / <a href="/admin/groups/{source.id}">{source.display_name}</a> / Copy</p>
		<h1>Copy {source.display_name}</h1>
		<p>A new group with the same {source.member_count === 1 ? 'member' : `${source.member_count} members`} and their expiry dates. Change anything below first.</p>
	</div>
{:else}
	<div class="ph"><p class="crumb"><a href="/admin/groups">Groups</a> / New</p><h1>New group</h1></div>
{/if}

<form class="card" bind:this={formEl} onsubmit={create} novalidate aria-labelledby="group-h">
	<h2 class="sec-h" id="group-h">Group</h2>
	<div class="grid2 fields">
		<div>
			<label class="lbl" for="nn">Display name</label>
			<input class="in" id="nn" maxlength="128" bind:value={displayName} oninput={nameTyped} aria-invalid={errors.name ? 'true' : undefined} aria-describedby={errors.name ? 'nn-err' : undefined} />
			{#if errors.name}<p class="err-t" id="nn-err">{errors.name}</p>{/if}
		</div>
		<div>
			<label class="lbl" for="nk">Key</label>
			<input class="in" id="nk" bind:value={key} oninput={() => (keyEdited = key !== '')} autocomplete="off" autocapitalize="none" spellcheck="false" aria-invalid={errors.key ? 'true' : undefined} aria-describedby="nk-rule nk-hint" />
			{#if errors.key}<p class="err-t" id="nk-rule">{errors.key}</p>
			{:else}<p class="hint rule" id="nk-rule" class:ok={key && keyOk && !taken} class:bad={key && (!keyOk || taken)}>
					{key && taken ? 'A group already has that key.' : 'Lowercase letters, digits, dots, dashes and underscores.'}
				</p>{/if}
			<p class="hint" id="nk-hint"><strong>Never changes.</strong> Used as an identifier for apps.</p>
		</div>
		<div>
			<label class="lbl" for="nd">Description <span class="opt">(optional)</span></label>
			<textarea class="in" id="nd" maxlength="1024" rows="3" bind:value={description}></textarea>
		</div>
		<div>
			<label class="lbl" for="no">Owner group <span class="opt">(optional)</span></label>
			<select class="in" id="no" bind:value={owner}>
				<option value="">None: only administrators</option>
				{#each data.groups as g (g.id)}<option value={g.id}>{g.display_name}</option>{/each}
			</select>
			<p class="hint">Its members can add and remove members of this group.</p>
		</div>
	</div>

	{#if source}
		<p class="hint copy-note">The copy is linked to no app. Link it on an app's page, or bind it to one app from its own page.</p>
	{:else}
	<fieldset class="one-app" aria-describedby={errors.oneApp ? 'oa-err' : undefined}>
		<legend class="lbl">Is this group for one app only?</legend>
		<div class="choices">
			<label class="radio"><input type="radio" id="one-yes" name="one" value="yes" bind:group={oneApp} /><span><strong>Yes</strong><span class="hint block">It is bound to that app for good and can't be linked to any other.</span></span></label>
			<label class="radio"><input type="radio" name="one" value="no" bind:group={oneApp} /><span><strong>No</strong><span class="hint block">It can be linked to any number of apps.</span></span></label>
		</div>
		{#if errors.oneApp}<p class="err-t" id="oa-err">{errors.oneApp}</p>{/if}
		{#if oneApp === 'yes'}
			<div class="which">
				<label class="lbl" for="na">Which app?</label>
				<select class="in" id="na" bind:value={app} aria-invalid={errors.app ? 'true' : undefined} aria-describedby="na-hint">
					<option value="">Choose an app</option>
					{#each apps as a (a.id)}<option value={a.id}>{a.pretty_name}</option>{/each}
				</select>
				{#if errors.app}<p class="err-t" id="na-hint">{errors.app}</p>{:else}<p class="hint" id="na-hint">The group is linked to it, so its members can sign in to it.</p>{/if}
			</div>
		{/if}
	</fieldset>
	{/if}

	<div class="actions">
		<Notice note={act.note} at="create" />
		<a class="btn alt" href={source ? `/admin/groups/${source.id}` : '/admin/groups'}>Cancel</a>
		<button class="btn" type="submit" aria-disabled={!!act.busy}>{source ? 'Create copy' : 'Create'}</button>
	</div>
</form>

<style>
	.fields {
		margin-top: 14px;
	}
	.rule.ok {
		color: var(--ok);
	}
	.rule.bad {
		color: var(--danger);
	}
	.one-app {
		border: 0;
		padding: 0;
		margin: 22px 0 0;
	}
	.which {
		margin-top: 16px;
		max-width: 420px;
	}
	.copy-note {
		margin: 20px 0 0;
	}
</style>
