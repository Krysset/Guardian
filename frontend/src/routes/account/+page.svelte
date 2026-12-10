<!-- AC1 Profile: picture (uploaded to Guardian), names, username, language and time zone, and the email address (masked until
     shown). The username and the email address are protected changes (AC8). -->
<script lang="ts">
	import { site } from '#lib/site.svelte.ts';
	import { api, ApiError } from '#lib/api/client.ts';
	import { actions } from '#lib/actions.svelte.ts';
	import { askConfirm } from '#lib/confirm.svelte.ts';
	import Avatar from '#lib/components/Avatar.svelte';
	import Icon from '#lib/components/Icon.svelte';
	import ImageUpload from '#lib/components/ImageUpload.svelte';
	import LocaleZoneFields from '#lib/components/LocaleZoneFields.svelte';
	import Notice from '#lib/components/Notice.svelte';
	import { focusFirstInvalid, focusId } from '#lib/forms.ts';
	import { formatWhen, maskEmail } from '#lib/format.ts';
	import { changedFields, profileFields, type ProfileFields } from '#lib/profile.ts';
	import { guardLeaving } from '#lib/unsaved.svelte.ts';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
	const me = $derived(data.me);
	const act = actions();

	// The form starts from the account and stays as edited until saved or discarded.
	// svelte-ignore state_referenced_locally
	let saved = $state(profileFields(data.me));
	// svelte-ignore state_referenced_locally
	let form = $state(profileFields(data.me));
	let fieldError = $state<Partial<Record<keyof ProfileFields, string>>>({});
	// The picture is uploaded on its own, at once, not with the form.
	// svelte-ignore state_referenced_locally
	let picture = $state(data.me.picture_url ?? '');
	let formEl: HTMLFormElement | undefined = $state();

	const changes = $derived(changedFields(form, saved));
	const dirty = $derived(Object.keys(changes).length > 0);
	guardLeaving(() => dirty);

	function validate(): boolean {
		const f: typeof fieldError = {};
		if (!/^[A-Za-z0-9._-]{3,64}$/.test(form.username.trim())) f.username = 'Use 3–64 letters, digits, dots, dashes or underscores.';
		fieldError = f;
		return Object.keys(f).length === 0;
	}

	async function save(event: SubmitEvent) {
		event.preventDefault();
		if (!dirty || act.busy) return;
		if (!validate()) return focusFirstInvalid(formEl);
		await act.run(
			'profile',
			async () => {
				try {
					const account = await api.patch('/me', { body: changes, reason: 'change your username' });
					saved = profileFields(account);
					form = profileFields(account);
				} catch (e) {
					// A taken username is said at the field, not again at the buttons.
					if (e instanceof ApiError && e.status === 409) {
						fieldError = { username: e.message };
						focusFirstInvalid(formEl);
						throw new ApiError(409, 'cancelled', e.message);
					}
					throw e;
				}
			},
			{ ok: 'Saved.' }
		);
	}

	function discard() {
		if (!dirty) return;
		form = { ...saved };
		fieldError = {};
		act.clear();
	}

	// The email address: masked until shown; add or change it (a link to confirm), remove it, or cancel a change.
	const mail = actions();
	let showEmail = $state(false);
	let editingEmail = $state(false);
	let newEmail = $state('');
	let emailError = $state('');
	const settings = $derived(me.email_settings);

	function openEmail() {
		editingEmail = !editingEmail;
		emailError = '';
		if (editingEmail) focusId('new-email');
	}

	async function sendLink(address = newEmail.trim()) {
		emailError = '';
		if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(address)) {
			emailError = 'Enter an email address such as name@example.com.';
			return focusId('new-email');
		}
		const ok = await mail.run('email', () => api.put('/me/email', { body: { email: address }, reason: 'change your email address' }), {
			ok: `We sent a link to ${address}. Open it to confirm the address.`
		});
		if (ok) {
			editingEmail = false;
			newEmail = '';
		}
	}

	async function removeEmail() {
		const ok = await askConfirm({
			title: 'Remove your email address?',
			message: "Without one you can't reset a forgotten password yourself, and apps can't email you.",
			confirm: 'Remove',
			danger: true
		});
		if (ok && (await mail.run('email', () => api.delete('/me/email', { reason: 'remove your email address' }), { ok: 'Your email address is removed.' }))) showEmail = false;
	}
</script>

<svelte:head><title>Profile · {site.title}</title></svelte:head>

<div class="ph"><h1>Profile</h1><p>Apps you allow to see your profile get these details.</p></div>

<form class="stack" bind:this={formEl} onsubmit={save} oninput={() => act.note?.ok && act.clear()} novalidate>
	<section class="card" aria-labelledby="about-h">
		<h2 class="sec-h" id="about-h">About you</h2>
		<div class="about">
			<Avatar name={form.display_name || form.username} {picture} size={88} />
			<div class="fields">
				<div class="wide">
					<span class="lbl">Picture</span>
					<ImageUpload
						bind:url={picture}
						label="Picture"
						fallback=""
						preview={false}
						upload={async (file) => (await api.put('/me/picture', { file })).url}
						remove={() => api.delete('/me/picture')}
					/>
				</div>
				<div class="wide">
					<label class="lbl" for="dn">Display name</label>
					<input class="in" id="dn" maxlength="128" bind:value={form.display_name} autocomplete="nickname" />
				</div>
				<div>
					<label class="lbl" for="gn">Given name</label>
					<input class="in" id="gn" maxlength="128" bind:value={form.given_name} autocomplete="given-name" />
				</div>
				<div>
					<label class="lbl" for="fn">Family name</label>
					<input class="in" id="fn" maxlength="128" bind:value={form.family_name} autocomplete="family-name" />
				</div>
			</div>
		</div>
	</section>

	<section class="card" aria-labelledby="ue-h">
		<h2 class="sec-h" id="ue-h">Username and email</h2>
		<p class="hint intro">Changing either asks you to confirm it's you first.</p>
		<div class="grid2">
			<div>
				<label class="lbl" for="un">Username</label>
				<input class="in" id="un" bind:value={form.username} autocomplete="username" autocapitalize="none" spellcheck="false" aria-invalid={fieldError.username ? 'true' : undefined} aria-describedby="un-hint" />
				{#if fieldError.username}<p class="err-t" id="un-hint">{fieldError.username}</p>
				{:else}<p class="hint" id="un-hint">3–64 letters, digits, dots, dashes or underscores.</p>{/if}
			</div>
			<div>
				<span class="lbl" id="email-l">Email</span>
				{#if me.email}
					<div class="boxed" role="group" aria-labelledby="email-l">
						<span>{showEmail ? me.email : maskEmail(me.email)}</span>
						<button class="btn alt sm" type="button" aria-label="Show email address" aria-pressed={showEmail} onclick={() => (showEmail = !showEmail)}
							><Icon name={showEmail ? 'eye-off' : 'eye'} />{showEmail ? 'Hide' : 'Show'}</button
						>
					</div>
					<div class="email-actions">
						<span class="badge ok">Confirmed</span>
						{#if settings.enabled}<button class="link-btn" type="button" aria-expanded={editingEmail} onclick={openEmail}>Change</button>{/if}
						{#if !settings.required}<button class="link-btn" type="button" onclick={removeEmail}>Remove</button>{/if}
					</div>
				{:else}
					<div class="boxed"><span class="none">No email address</span></div>
					{#if settings.enabled}
						<div class="email-actions"><button class="link-btn" type="button" aria-expanded={editingEmail} onclick={openEmail}>Add one</button></div>
					{:else}
						<p class="hint">Email is off here, so an address can't be confirmed. An administrator can set one.</p>
					{/if}
				{/if}
				{#if settings.pending}
					<div class="note pending">
						<strong>{settings.pending}</strong> is waiting for confirmation{settings.pending_until ? ` until ${formatWhen(settings.pending_until, undefined, true)}` : ''}.
						<span class="email-actions">
							<button class="link-btn" type="button" onclick={() => sendLink(settings.pending ?? '')}>Send the link again</button>
							<button class="link-btn" type="button" onclick={() => mail.run('email', () => api.delete('/me/email/pending'), { ok: 'The change is cancelled.' })}
								>Cancel the change</button
							>
						</span>
					</div>
				{/if}
				{#if editingEmail}
					<!-- Inside the profile form, so not a form itself: Enter sends the link instead of saving the profile. -->
					<div class="email-edit">
						<label class="lbl" for="new-email">{me.email ? 'New address' : 'Email address'}</label>
						<input
							class="in"
							id="new-email"
							type="email"
							bind:value={newEmail}
							autocomplete="email"
							aria-invalid={emailError ? 'true' : undefined}
							aria-describedby="new-email-hint"
							onkeydown={(e) => {
								if (e.key === 'Enter') {
									e.preventDefault();
									sendLink();
								}
							}}
						/>
						{#if emailError}<p class="err-t" id="new-email-hint" role="alert">{emailError}</p>
						{:else}<p class="hint" id="new-email-hint">We send a link to it.{me.email ? ' It replaces the current address only when you open it.' : ''}</p>{/if}
						<div class="email-actions">
							<button class="btn sm" type="button" aria-disabled={mail.busy === 'email'} onclick={() => sendLink()}>Send link</button>
							<button class="btn alt sm" type="button" onclick={() => ((editingEmail = false), (emailError = ''))}>Cancel</button>
						</div>
					</div>
				{/if}
				<Notice note={mail.note} at="email" />
			</div>
		</div>
	</section>

	<section class="card" aria-labelledby="lt-h">
		<h2 class="sec-h" id="lt-h">Language and time</h2>
		<p class="hint intro">Apps use these to show dates and text the way you expect.</p>
		<div class="grid2">
			<LocaleZoneFields bind:locale={form.locale} bind:zoneinfo={form.zoneinfo} savedLocale={saved.locale} savedZone={saved.zoneinfo} offerDeviceZone />
		</div>
	</section>

	<div class="actions">
		<Notice note={act.note} at="profile" />
		<button class="btn alt" type="button" onclick={discard} aria-disabled={!dirty || !!act.busy}>Discard changes</button>
		<button class="btn" type="submit" aria-disabled={!dirty || !!act.busy}>{act.busy === 'profile' ? 'Saving…' : 'Save'}</button>
	</div>
</form>

<style>
	.stack {
		display: flex;
		flex-direction: column;
		gap: 20px;
	}
	.stack > .actions {
		margin-top: 0;
	}
	.about {
		display: flex;
		gap: 24px;
		flex-wrap: wrap;
		align-items: flex-start;
		margin-top: 18px;
	}
	.fields {
		flex: 1 1 320px;
		display: grid;
		grid-template-columns: repeat(2, minmax(0, 1fr));
		gap: 18px;
	}
	.boxed .none {
		color: var(--mute);
	}
	.email-actions {
		display: flex;
		align-items: center;
		gap: 12px;
		margin-top: 10px;
		flex-wrap: wrap;
		font-size: 14px;
	}
	.pending {
		margin-top: 12px;
	}
	.pending .email-actions {
		margin-top: 6px;
	}
	.email-edit {
		margin-top: 14px;
	}
	@media (max-width: 760px) {
		.fields {
			grid-template-columns: minmax(0, 1fr);
		}
	}
</style>
