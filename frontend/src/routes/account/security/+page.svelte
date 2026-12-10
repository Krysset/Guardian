<!-- AC2 Security: the password (or passkeys only, U22), the authenticator app, security keys and passkeys, and the recovery codes.
     Every change here is protected (AC8), except renaming a key. -->
<script lang="ts">
	import { site } from '#lib/site.svelte.ts';
	import { tick } from 'svelte';
	import { api } from '#lib/api/client.ts';
	import { actions } from '#lib/actions.svelte.ts';
	import { askConfirm } from '#lib/confirm.svelte.ts';
	import Icon from '#lib/components/Icon.svelte';
	import Notice from '#lib/components/Notice.svelte';
	import PasswordField from '#lib/components/PasswordField.svelte';
	import RecoveryCodes from '#lib/components/RecoveryCodes.svelte';
	import { focusFirstInvalid, focusId } from '#lib/forms.ts';
	import { formatDate, formatWhen, messageOf } from '#lib/format.ts';
	import { guardLeaving } from '#lib/unsaved.svelte.ts';
	import { createKey, keyError, keysSupported, useKey } from '#lib/webauthn.ts';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
	const mfa = $derived(data.me.mfa);
	const keys = $derived(mfa.security_keys ?? []);
	// How many two-factor methods there are: an account that must use two-factor keeps at least one.
	const methods = $derived((mfa.totp ? 1 : 0) + keys.length);
	const isOn = $derived(methods > 0);
	const lastRequired = $derived(Boolean(mfa.required) && methods === 1);
	// An account without a password signs in with passkeys only, and keeps its last key. Any key may do: the
	// server checks that it signs in on its own (synced passkeys and keys that keep the account on the device).
	const hasPassword = $derived(data.me.has_password !== false);
	const lastKey = $derived(!hasPassword && keys.length === 1);

	// One message at a time on this page: the next action, anywhere, replaces it.
	const act = actions();

	// Password
	let password = $state('');
	let password2 = $state('');
	let pwError = $state<{ password?: string; password2?: string }>({});
	let pwForm: HTMLFormElement | undefined = $state();

	// Passkeys only: sign in with a passkey on its own, the way it will from now on, then the password goes.
	async function removePassword() {
		if (!keys.length || !keysSupported()) return;
		const ok = await askConfirm({
			title: 'Sign in with passkeys only?',
			message:
				keys.length === 1
					? `Your password is removed, and “${keys[0].name}” is then your only way to sign in. If you lose it, ${data.me.email ? 'you need a reset link sent to your email address' : 'only an administrator can help, as you have no email address'}. Add a second passkey first if you can.`
					: 'Your password is removed. You then sign in with one of your passkeys, and can set a password again at any time.',
			confirm: 'Remove password',
			danger: keys.length === 1
		});
		if (!ok) return;
		await act.run(
			'pw',
			async () => {
				const begun = await api.post('/me/password/remove', {});
				const credential = await useKey(begun.options).catch((e) => {
					throw new Error(keyError(e) ?? messageOf(e));
				});
				await api.post('/me/password/remove/finish', { body: { token: begun.token, credential } });
			},
			{ ok: 'Your password is removed. You sign in with a passkey from now on.' }
		);
	}

	async function changePassword(event: SubmitEvent) {
		event.preventDefault();
		const e: typeof pwError = {};
		if (password.length < 10) e.password = 'Use at least 10 characters.';
		else if (password !== password2) e.password2 = "The passwords don't match.";
		pwError = e;
		if (Object.keys(e).length) return focusFirstInvalid(pwForm);
		const ok = await act.run('pw', () => api.put('/me/password', { body: { new_password: password }, reason: hasPassword ? 'change your password' : 'set a password' }), {
			ok: hasPassword ? 'Your password is changed. Your other sessions are signed out.' : 'Your password is set. Your other sessions are signed out.'
		});
		if (ok) password = password2 = '';
	}

	// Authenticator app: start (secret and QR code), confirm a code, then save the recovery codes.
	type Setup =
		| { step: 'scan'; token: string; secret: string; qr: string }
		| { step: 'codes'; token: string; codes: string[]; kind: 'totp' | 'key' | 'renew' }
		| { step: 'name' };
	let setup = $state<Setup | null>(null);
	let code = $state('');
	let stepError = $state('');

	// Two-factor is on only once the codes are saved: leaving half-way asks first.
	const halfWay = $derived(setup !== null && setup.step !== 'name' && !(setup.step === 'codes' && setup.kind === 'renew'));
	guardLeaving(() =>
		halfWay
			? {
					title: "Two-factor isn't on yet",
					message: `Leave now and it stays off. Remove the ${site.title} entry from your authenticator app, and set it up again later.`,
					confirm: 'Leave anyway'
				}
			: setup?.step === 'codes'
	);

	async function startSetup() {
		stepError = '';
		await act.run(
			'mfa',
			async () => {
				const r = await api.post('/me/mfa/totp', { reason: 'set up an authenticator app' });
				setup = { step: 'scan', token: r.setup_token, secret: r.secret, qr: r.qr_code };
				code = '';
			},
			{ refresh: false }
		);
		if (setup?.step === 'scan') focusId('totp-code');
	}

	async function confirmCode(event: SubmitEvent) {
		event.preventDefault();
		if (setup?.step !== 'scan' || act.busy) return;
		stepError = '';
		if (!/^\d{6}$/.test(code.replace(/\s/g, ''))) {
			stepError = 'Enter the 6-digit code your app shows.';
			return focusId('totp-code');
		}
		const token = setup.token;
		await act.run(
			'step',
			async () => {
				try {
					const r = await api.post('/me/mfa/totp/confirm', { body: { setup_token: token, code: code.replace(/\s/g, '') } });
					setup = { step: 'codes', token: r.setup_token, codes: r.recovery_codes, kind: 'totp' };
				} catch (e) {
					stepError = messageOf(e);
					focusId('totp-code');
				}
			},
			{ refresh: false }
		);
	}

	async function cancelSetup() {
		if (halfWay && setup?.step === 'codes' && !(await askConfirm({ title: "Two-factor isn't on yet", message: `Stop now and it stays off. Remove the ${site.title} entry from your authenticator app.`, confirm: 'Stop', danger: true })))
			return;
		const renewing = setup?.step === 'codes' && setup.kind === 'renew';
		setup = null;
		stepError = '';
		if (renewing) act.say('mfa', true, 'Your old recovery codes still work.');
	}

	async function renewCodes() {
		const ok = await askConfirm({
			title: 'Make new recovery codes?',
			message: 'Your current codes keep working until you have saved the new ones.',
			confirm: 'Make new codes'
		});
		if (!ok) return;
		await act.run(
			'mfa',
			async () => {
				const r = await api.post('/me/mfa/recovery-codes', { reason: 'make new recovery codes' });
				setup = { step: 'codes', token: r.setup_token, codes: r.recovery_codes, kind: 'renew' };
			},
			{ refresh: false }
		);
	}

	async function finishCodes(answer: string) {
		if (setup?.step !== 'codes') return;
		const body = { setup_token: setup.token, recovery_code: answer };
		const renewing = setup.kind === 'renew';
		if (renewing) await api.post('/me/mfa/recovery-codes/finish', { body });
		else await api.post('/me/mfa/finish', { body });
		setup = null;
		// Two-factor being on is said by the status note itself; renewed codes need their own word.
		await act.run('mfa', async () => {}, { ok: renewing ? 'Your new recovery codes are in place. The old ones no longer work.' : 'Two-factor is on.' });
	}

	// Removing the last method turns two-factor off and takes the recovery codes with it: say so plainly.
	function removalWarning(what: string) {
		return methods === 1
			? { title: 'Turn off two-factor?', message: `This removes ${what} and your recovery codes, your last way back in without your password. Signing in then needs only your password.`, confirm: 'Turn off', danger: true }
			: { title: `Remove ${what}?`, message: 'Your other two-factor methods and your recovery codes stay.', confirm: 'Remove', danger: true };
	}

	async function removeApp() {
		if (lastRequired) return;
		if (!(await askConfirm(removalWarning('your authenticator app')))) return;
		const last = methods === 1;
		await act.run('mfa', () => api.delete('/me/mfa/totp', { reason: 'remove your authenticator app' }), { ok: last ? 'Two-factor is off.' : 'The authenticator app is removed.' });
	}

	// Security keys and passkeys: name it, the browser's dialog, then (for the first method) the recovery codes.
	let keyName = $state('');

	function askName() {
		if (!keysSupported()) return;
		act.clear();
		stepError = '';
		keyName = '';
		setup = { step: 'name' };
		focusId('key-name');
	}

	async function addKey(event: SubmitEvent) {
		event.preventDefault();
		stepError = '';
		if (keyName.trim().length > 64) {
			stepError = 'Use at most 64 characters.';
			return focusId('key-name');
		}
		await act.run(
			'step',
			async () => {
				try {
					const begun = await api.post('/me/mfa/keys', { reason: 'add a security key' });
					const credential = await createKey(begun.options);
					const r = await api.post('/me/mfa/keys/finish', { body: { setup_token: begun.setup_token, credential, name: keyName.trim() } });
					if ('recovery_codes' in r && r.recovery_codes) {
						setup = { step: 'codes', token: r.setup_token ?? '', codes: r.recovery_codes, kind: 'key' };
					} else {
						setup = null;
						act.say('mfa', true, 'Security key added.');
					}
				} catch (e) {
					stepError = keyError(e) ?? messageOf(e);
				}
			}
		);
	}

	let renaming = $state<string | null>(null);
	let newName = $state('');
	let renameError = $state('');

	function startRename(id: string, name: string) {
		renaming = id;
		newName = name;
		renameError = '';
		focusId('rn-' + id);
	}

	async function stopRename(id: string) {
		renaming = null;
		await tick();
		document.getElementById('rename-' + id)?.focus();
	}

	async function rename(event: SubmitEvent, id: string) {
		event.preventDefault();
		if (!newName.trim() || newName.trim().length > 64) {
			renameError = 'Give the key a name of at most 64 characters.';
			return focusId('rn-' + id);
		}
		if (await act.run('mfa', () => api.patch('/me/mfa/keys/{key}', { path: { key: id }, body: { name: newName.trim() } }), { ok: 'The key is renamed.' })) stopRename(id);
	}

	async function removeKey(id: string, name: string) {
		if (lastRequired || lastKey) return;
		const warning = !hasPassword && keys.length === 2 ? { ...removalWarning(`“${name}”`), message: 'You then have one passkey left, and no password. Add another passkey so losing one does not lock you out.' } : removalWarning(`“${name}”`);
		if (!(await askConfirm(warning))) return;
		const last = methods === 1;
		await act.run('mfa', () => api.delete('/me/mfa/keys/{key}', { path: { key: id }, reason: 'remove a security key' }), { ok: last ? 'Two-factor is off.' : `“${name}” is removed.` });
	}
</script>

<svelte:head><title>Security · {site.title}</title></svelte:head>

<div class="ph"><h1>Security</h1><p>How you sign in, and how to get back in if you lose something.</p></div>

<form class="card" bind:this={pwForm} onsubmit={changePassword} novalidate aria-labelledby="pw-h">
	<h2 class="sec-h" id="pw-h">Password</h2>
	{#if hasPassword}
		<p class="hint intro">{hasPassword ? 'Changing it' : 'Setting one'} signs you out everywhere else.</p>
	{:else}
		<div class="note intro"><strong>You sign in with a passkey.</strong> Your account has no password. Set one if you want to sign in without your passkeys too.</div>
	{/if}
	<input class="visually-hidden" type="text" autocomplete="username" value={data.me.username} readonly tabindex="-1" aria-hidden="true" />
	<div class="grid2">
		<PasswordField id="np" label="New password" bind:value={password} error={pwError.password} hint="At least 10 characters. Use one you use nowhere else." />
		<PasswordField id="np2" label="New password again" bind:value={password2} error={pwError.password2} />
	</div>
	<div class="actions">
		<Notice note={act.note} at="pw" />
		<button class="btn" type="submit" aria-disabled={act.busy === 'pw'}>{hasPassword ? 'Change password' : 'Set password'}</button>
	</div>
	{#if hasPassword}
		<div class="row passless">
			<span class="what">
				<span class="logo-t"><Icon name="key" /></span>
				<span>
					<strong>Sign in with passkeys only</strong>
					<span class="hint block">{keys.length ? 'Remove your password; your browser asks for a passkey first.' : 'Add a passkey below first.'}</span>
				</span>
			</span>
			<button class="btn alt" type="button" onclick={removePassword} aria-disabled={!!act.busy || !keys.length || !keysSupported()}>Remove password</button>
		</div>
	{/if}
</form>

<section class="card" aria-labelledby="mfa-h">
	<h2 class="sec-h" id="mfa-h">Two-factor</h2>
	<p class="hint intro">{hasPassword ? 'A second step after your password.' : 'Your passkeys, and other ways to confirm it’s you.'}</p>
	<Notice note={act.note} at="mfa" class="top" />

	{#if setup?.step === 'scan'}
		<form class="setup" onsubmit={confirmCode} novalidate>
			<ol>
				<li>
					Scan this with your authenticator app.
					<img class="qr" src={setup.qr} alt="QR code for your authenticator app" width="200" height="200" />
					<span class="hint">Can't scan it? Type this key instead: <code class="key">{setup.secret.replace(/(.{4})/g, '$1 ').trim()}</code></span>
				</li>
				<li>
					<label for="totp-code">Enter the code it shows.</label>
					<div class="answer">
						<input bind:value={code} class="in code" id="totp-code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" aria-invalid={stepError ? 'true' : undefined} aria-describedby={stepError ? 'totp-err' : undefined} />
						<button class="btn" type="submit" aria-disabled={!!act.busy}>Continue</button>
						<button class="btn alt" type="button" onclick={cancelSetup}>Cancel</button>
					</div>
					{#if stepError}<p class="err-t" id="totp-err" role="alert">{stepError}</p>{/if}
				</li>
			</ol>
		</form>
	{:else if setup?.step === 'codes'}
		<RecoveryCodes codes={setup.codes} finish={finishCodes} cancel={cancelSetup} />
	{:else if setup?.step === 'name'}
		<form class="setup" onsubmit={addKey} novalidate>
			<label class="lbl" for="key-name">Name it, so you can tell your keys apart</label>
			<div class="answer">
				<input bind:value={keyName} class="in name" id="key-name" maxlength="64" placeholder="Security key" autocomplete="off" aria-invalid={stepError ? 'true' : undefined} aria-describedby={stepError ? 'key-err' : 'key-hint'} />
				<button class="btn" type="submit" aria-disabled={!!act.busy}><Icon name="key" />Add</button>
				<button class="btn alt" type="button" onclick={cancelSetup}>Cancel</button>
			</div>
			{#if stepError}<p class="err-t" id="key-err" role="alert">{stepError}</p>
			{:else}<p class="hint" id="key-hint">Your browser then asks you to touch the key, or to save a passkey on this device or your phone.</p>{/if}
		</form>
	{:else}
		{#if isOn}
			<div class="note">
				<strong>Two-factor is on.</strong>
				{#if mfa.required}{mfa.required_reason}{/if}
			</div>
		{:else if mfa.required}
			<div class="note warn"><strong>Two-factor is off, but you need it.</strong> {mfa.required_reason}</div>
		{:else}
			<div class="note"><strong>Two-factor is off.</strong> Turn it on so a stolen password is not enough to sign in.</div>
		{/if}
		<div class="row">
			<span class="what">
				<span class="logo-t"><Icon name="shield" /></span>
				<span>
					<strong>Authenticator app</strong>
					<span class="hint block">{mfa.totp ? `Set up ${formatDate(mfa.totp_added_at)}` : 'Not set up'}</span>
				</span>
			</span>
			{#if mfa.totp}
				<span class="buttons">
					<button class="btn alt" type="button" onclick={startSetup} aria-disabled={!!act.busy}>Replace<span class="visually-hidden"> the authenticator app</span></button>
					<button class="btn alt" type="button" onclick={removeApp} aria-disabled={lastRequired} aria-describedby={lastRequired ? 'keep-one' : undefined}
						>Remove<span class="visually-hidden"> the authenticator app</span></button
					>
				</span>
			{:else}
				<button class="btn alt" type="button" onclick={startSetup} aria-disabled={!!act.busy}>Set up<span class="visually-hidden"> an authenticator app</span></button>
			{/if}
		</div>
		{#each keys as k (k.id)}
			<div class="row">
				{#if renaming === k.id}
					<form class="rename" onsubmit={(e) => rename(e, k.id)} novalidate>
						<label class="visually-hidden" for="rn-{k.id}">New name for {k.name}</label>
						<input class="in" id="rn-{k.id}" bind:value={newName} maxlength="64" autocomplete="off" aria-invalid={renameError ? 'true' : undefined} aria-describedby={renameError ? 'rn-err' : undefined} />
						<button class="btn" type="submit" aria-disabled={!!act.busy}>Save</button>
						<button class="btn alt" type="button" onclick={() => stopRename(k.id)}>Cancel</button>
						{#if renameError}<p class="err-t wide-err" id="rn-err" role="alert">{renameError}</p>{/if}
					</form>
				{:else}
					<span class="what">
						<span class="logo-t"><Icon name="key" /></span>
						<span>
							<strong>{k.name}</strong>
							<span class="hint block">{k.passkey ? 'Passkey' : 'Security key'} · added {formatDate(k.created_at)}{k.last_used_at ? ` · last used ${formatWhen(k.last_used_at)}` : ''}</span>
						</span>
					</span>
					<span class="buttons">
						<button class="btn alt" type="button" id="rename-{k.id}" onclick={() => startRename(k.id, k.name)}>Rename<span class="visually-hidden"> {k.name}</span></button>
						<button class="btn alt" type="button" onclick={() => removeKey(k.id, k.name)} aria-disabled={lastRequired || lastKey} aria-describedby={lastKey ? 'keep-key' : lastRequired ? 'keep-one' : undefined}
							>Remove<span class="visually-hidden"> {k.name}</span></button
						>
					</span>
				{/if}
			</div>
		{/each}
		<div class="row">
			<span class="what">
				<span class="logo-t"><Icon name="key" /></span>
				<span>
					<strong>{keys.length ? 'Add another security key or passkey' : 'Security keys and passkeys'}</strong>
					<span class="hint block">{keysSupported() ? 'A passkey also signs you in without your password.' : "This browser can't use security keys."}</span>
				</span>
			</span>
			<button class="btn alt" type="button" onclick={askName} aria-disabled={!!act.busy || !keysSupported()}><Icon name="plus" />Add<span class="visually-hidden"> a security key or passkey</span></button>
		</div>
		{#if isOn}
			<div class="row">
				<span class="what">
					<span class="logo-t"><Icon name="audit" /></span>
					<span>
						<strong>Recovery codes</strong>
						<span class="hint block">{mfa.recovery_codes_left ?? 0} of 10 left. Each works once.</span>
					</span>
				</span>
				<button class="btn alt" type="button" onclick={renewCodes} aria-disabled={!!act.busy}>Make new codes</button>
			</div>
		{/if}
		{#if lastRequired}<p class="hint" id="keep-one">You must keep one two-factor method. Add another before removing this one.</p>{/if}
		{#if lastKey}<p class="hint" id="keep-key">You have no password, so you keep your last passkey.</p>{/if}
	{/if}
</section>

<style>
	.passless {
		margin-top: 18px;
		border-top: 1px solid var(--line);
	}
	.note {
		margin-bottom: 8px;
	}
	.what {
		display: flex;
		gap: 12px;
		align-items: center;
	}
	.logo-t {
		width: 36px;
		height: 36px;
		border-radius: 9px;
		background: var(--tile);
		display: grid;
		place-items: center;
		color: var(--accent);
		flex: none;
	}
	.setup ol {
		margin: 0;
		padding-left: 20px;
		display: flex;
		flex-direction: column;
		gap: 18px;
	}
	.setup li > span,
	.qr {
		display: block;
		margin-top: 10px;
	}
	.qr {
		background: #fff;
		padding: 8px;
		border-radius: 8px;
	}
	.key {
		font: 500 14px var(--mono);
		color: var(--ink);
	}
	.answer {
		display: flex;
		gap: 10px;
		flex-wrap: wrap;
		margin-top: 8px;
	}
	.code {
		font: 500 18px var(--mono);
		letter-spacing: 0.2em;
		max-width: 10em;
	}
	.name {
		flex: 1 1 220px;
		max-width: 320px;
	}
	.rename {
		display: flex;
		gap: 10px;
		flex-wrap: wrap;
		width: 100%;
	}
	.rename .in {
		flex: 1 1 200px;
		max-width: 320px;
	}
	.wide-err {
		flex-basis: 100%;
	}
	/* On a phone the buttons go under the row's text, lined up with it (past the icon). */
	@media (max-width: 760px) {
		.row > .buttons,
		.row > .btn {
			margin-left: 48px;
		}
	}
</style>
