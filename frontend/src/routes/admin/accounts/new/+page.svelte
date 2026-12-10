<!-- AD3 New account: username, a first password typed twice, and an optional email address (counts as
     confirmed). The person chooses their own password at the first sign-in. -->
<script lang="ts">
	import { site } from '#lib/site.svelte.ts';
	import { goto } from '$app/navigation';
	import { api, ApiError } from '#lib/api/client.ts';
	import { actions } from '#lib/actions.svelte.ts';
	import Notice from '#lib/components/Notice.svelte';
	import PasswordField from '#lib/components/PasswordField.svelte';
	import { focusFirstInvalid } from '#lib/forms.ts';
	import { copyText } from '#lib/format.ts';
	import { generatePassword } from '#lib/password.ts';
	import { guardLeaving } from '#lib/unsaved.svelte.ts';

	const act = actions();
	let username = $state('');
	let email = $state('');
	let password = $state('');
	let password2 = $state('');
	let showPassword = $state(false);
	let generated = $state('');
	let errors = $state<{ username?: string; email?: string; password?: string; password2?: string }>({});
	let formEl: HTMLFormElement | undefined = $state();
	let created = false;
	guardLeaving(() => !created && Boolean(username.trim() || email.trim() || password));

	// Fills both fields with a random password, shows it and copies it, so it can be handed over.
	async function generate() {
		password = password2 = generatePassword();
		showPassword = true;
		generated = (await copyText(password)) ? 'Generated and copied.' : 'Generated. Copy it from the field.';
	}

	async function create(event: SubmitEvent) {
		event.preventDefault();
		if (act.busy) return;
		const e: typeof errors = {};
		if (!/^[A-Za-z0-9._-]{3,64}$/.test(username.trim())) e.username = 'Use 3–64 letters, digits, dots, dashes or underscores.';
		if (email.trim() && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) e.email = 'Enter an email address such as name@example.com, or leave it empty.';
		if (password.length < 10) e.password = 'Use at least 10 characters.';
		else if (password !== password2) e.password2 = "The passwords don't match.";
		errors = e;
		if (Object.keys(e).length) return focusFirstInvalid(formEl);
		let id = '';
		const ok = await act.run(
			'create',
			async () => {
				try {
					id = (await api.post('/accounts', { body: { username: username.trim(), password, ...(email.trim() ? { email: email.trim() } : {}) } })).id;
				} catch (err) {
					// Said at the field, not again at the buttons.
					if (err instanceof ApiError && (err.code === 'email_taken' || err.code === 'username_taken')) {
						errors = err.code === 'email_taken' ? { email: err.message } : { username: err.message };
						focusFirstInvalid(formEl);
						throw new ApiError(err.status, 'cancelled', err.message);
					}
					throw err;
				}
			}
		);
		if (ok) {
			created = true;
			goto(`/admin/accounts/${id}`, { state: { flash: `${username.trim()} is created. Give them the password; they choose their own at the first sign-in.` } });
		}
	}
</script>

<svelte:head><title>New account · Accounts · Admin · {site.title}</title></svelte:head>

<div class="ph">
	<p class="crumb"><a href="/admin/accounts">Accounts</a> / New</p>
	<h1>New account</h1>
	<p>The person chooses their own password at the first sign-in.</p>
</div>

<form class="card" bind:this={formEl} onsubmit={create} novalidate aria-labelledby="acct-h">
	<h2 class="sec-h" id="acct-h">Account</h2>
	<div class="grid2 fields">
		<div>
			<label class="lbl" for="nu">Username</label>
			<input class="in" id="nu" bind:value={username} autocomplete="off" autocapitalize="none" spellcheck="false" aria-invalid={errors.username ? 'true' : undefined} aria-describedby="nu-hint" />
			{#if errors.username}<p class="err-t" id="nu-hint">{errors.username}</p>
			{:else}<p class="hint" id="nu-hint">3–64 letters, digits, dots, dashes or underscores.</p>{/if}
		</div>
		<div>
			<label class="lbl" for="ne">Email <span class="opt">(optional)</span></label>
			<input class="in" id="ne" type="email" bind:value={email} placeholder="name@example.com" autocomplete="off" aria-invalid={errors.email ? 'true' : undefined} aria-describedby="ne-hint" />
			{#if errors.email}<p class="err-t" id="ne-hint">{errors.email}</p>
			{:else}<p class="hint" id="ne-hint">Counts as confirmed.</p>{/if}
		</div>
		<PasswordField id="p1" label="First password" bind:value={password} bind:show={showPassword} error={errors.password} hint="At least 10 characters." />
		<PasswordField id="p2" label="First password again" bind:value={password2} error={errors.password2} />
	</div>
	<div class="gen">
		<button class="btn alt" type="button" onclick={generate}>Generate</button>
		<p class="hint" role="status">{generated || 'Or type one.'} Give it to the person yourself.</p>
	</div>
	<div class="actions">
		<Notice note={act.note} at="create" />
		<a class="btn alt" href="/admin/accounts">Cancel</a>
		<button class="btn" type="submit" aria-disabled={!!act.busy}>Create</button>
	</div>
</form>

<style>
	.fields {
		margin-top: 14px;
	}
	.gen {
		display: flex;
		gap: 12px;
		align-items: center;
		flex-wrap: wrap;
		margin-top: 14px;
	}
	.gen .hint {
		margin: 0;
	}
</style>
