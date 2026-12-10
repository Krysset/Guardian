<!-- AD9 New app: name and display name, type (with or without a secret), redirect URIs, who may sign in, and
     the other settings folded away. An app with a secret shows it once (AD10), then opens its page (AD8). -->
<script lang="ts">
	import { site } from '#lib/site.svelte.ts';
	import { goto } from '$app/navigation';
	import { api, ApiError } from '#lib/api/client.ts';
	import { actions } from '#lib/actions.svelte.ts';
	import Notice from '#lib/components/Notice.svelte';
	import { focusFirstInvalid } from '#lib/forms.ts';
	import { guardLeaving } from '#lib/unsaved.svelte.ts';
	import AccessFields from '#lib/components/AccessFields.svelte';
	import AppSettings, { type AppSettingsValue } from '#lib/components/AppSettings.svelte';
	import SecretDialog from '#lib/components/SecretDialog.svelte';
	import Icon from '#lib/components/Icon.svelte';
	import UriList from '#lib/components/UriList.svelte';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
	const act = actions();

	let name = $state('');
	let displayName = $state('');
	let type = $state<'confidential' | 'public'>('confidential');
	let redirects = $state<string[]>([]);
	let rule = $state<'groups' | 'anyone'>('groups');
	let groupIds = $state<string[]>([]);
	let settings = $state<AppSettingsValue>({
		description: '',
		homepage_url: '',
		post_logout_redirect_uris: [],
		backchannel_logout_uris: [],
		refresh_mode: 'rotating',
		is_first_party: false,
		access_token_ttl_seconds: 300,
		scopes: ['openid', 'profile', 'email', 'groups'],
		require_mfa: false,
		require_pkce: true,
		signing_alg: 'RS256'
	});
	let errors = $state<{ name?: string; display?: string; redirects?: string }>({});
	let created = $state<{ id: string; name: string; secret: string } | null>(null);
	let registered = false;
	let formEl: HTMLFormElement | undefined = $state();
	let redirectList: { commit: () => boolean } | undefined = $state();
	let settingsForm: { commit: () => boolean } | undefined = $state();
	let moreOpen = $state(false);
	guardLeaving(() => !registered && Boolean(name || displayName.trim() || redirects.length));

	const nameOk = $derived(/^[a-z0-9][a-z0-9_-]{1,62}$/.test(name));
	const taken = $derived(data.names.includes(name));
	const shownName = $derived(displayName.trim() || 'the app');

	async function register(event: SubmitEvent) {
		event.preventDefault();
		if (act.busy) return;
		// An address typed but not added yet counts; a wrong one is said at its field.
		if (!redirectList?.commit()) return;
		if (!settingsForm?.commit()) {
			moreOpen = true;
			return;
		}
		const e: typeof errors = {};
		if (!nameOk) e.name = 'Use 2–63 lowercase letters, digits, dashes or underscores, starting with a letter or digit.';
		else if (taken) e.name = 'An app already has that key.';
		if (!displayName.trim()) e.display = 'Give the app a name people will see.';
		if (!redirects.length) e.redirects = 'Add at least one redirect URI.';
		errors = e;
		if (Object.keys(e).length) return focusFirstInvalid(formEl);
		const optional = (v: string) => (v.trim() ? v.trim() : undefined);
		let r: Awaited<ReturnType<typeof api.post<'/apps'>>> | undefined;
		const ok = await act.run('register', async () => {
			try {
				r = await api.post('/apps', {
				body: {
					name,
					pretty_name: displayName.trim(),
					client_type: type,
					redirect_uris: redirects,
					access_rule: rule,
					group_ids: groupIds,
					description: optional(settings.description),
					homepage_url: optional(settings.homepage_url),
					post_logout_redirect_uris: settings.post_logout_redirect_uris,
					backchannel_logout_uris: settings.backchannel_logout_uris,
					...(type === 'public' ? { refresh_mode: settings.refresh_mode } : {}),
					is_first_party: settings.is_first_party,
					access_token_ttl_seconds: settings.access_token_ttl_seconds,
					scopes: settings.scopes,
					require_mfa: settings.require_mfa,
					...(type === 'public' ? {} : { require_pkce: settings.require_pkce }),
					signing_alg: settings.signing_alg
				},
				reason: 'register an app'
			});
			} catch (err) {
				if (err instanceof ApiError && err.status === 409) {
					errors = { name: err.message };
					focusFirstInvalid(formEl);
					throw new ApiError(409, 'cancelled', err.message);
				}
				throw err;
			}
		});
		if (!ok || !r) return;
		registered = true;
		if (r.client_secret) created = { id: r.app.id, name: r.app.pretty_name, secret: r.client_secret };
		else goto(`/admin/apps/${r.app.id}`, { state: { flash: `${r.app.pretty_name} is registered.` } });
	}
</script>

<svelte:head><title>New app · Apps · Admin · {site.title}</title></svelte:head>

<div class="ph"><p class="crumb"><a href="/admin/apps">Apps</a> / New</p><h1>New app</h1></div>

<form class="stack" bind:this={formEl} onsubmit={register} novalidate>
	<section class="card" aria-labelledby="about-h">
		<h2 class="sec-h" id="about-h">About the app</h2>
		<div class="grid2 fields">
			<div>
				<label class="lbl" for="an">Key</label>
				<input class="in" id="an" bind:value={name} autocomplete="off" autocapitalize="none" spellcheck="false" aria-invalid={errors.name ? 'true' : undefined} aria-describedby="an-hint" />
				{#if errors.name}<p class="err-t" id="an-hint">{errors.name}</p>
				{:else}<p class="hint" id="an-hint">Lowercase letters, digits, dashes and underscores. <strong>Never changes.</strong> Apps and the audit log use it.</p>{/if}
			</div>
			<div>
				<label class="lbl" for="adn">Display name</label>
				<input class="in" id="adn" maxlength="128" bind:value={displayName} aria-invalid={errors.display ? 'true' : undefined} aria-describedby="adn-hint" />
				{#if errors.display}<p class="err-t" id="adn-hint">{errors.display}</p>{:else}<p class="hint" id="adn-hint">What people see on Home and the consent page.</p>{/if}
			</div>
		</div>
		<fieldset class="type">
			<legend class="lbl">Type</legend>
			<div class="choices">
				<label class="radio"><input type="radio" name="ty" value="confidential" bind:group={type} /><span><strong>With a secret</strong><span class="hint block">A server-side app that can keep a secret.</span></span></label>
				<label class="radio"
					><input type="radio" name="ty" value="public" bind:group={type} /><span
						><strong>Without a secret</strong><span class="hint block">A browser or mobile app. It can't keep a secret, so each sign-in is protected with a one-time check (PKCE) instead.</span></span
					></label
				>
			</div>
		</fieldset>
		<div class="redirects">
			<UriList bind:this={redirectList} id="ru" label="Redirect URIs" bind:uris={redirects} hint={type === 'public' ? `Where ${shownName} receives people after they sign in. A native app can use http://127.0.0.1/… (any port) or its own scheme, such as com.example.app:/callback.` : `Where ${shownName} receives people after they sign in.`} />
			{#if errors.redirects}<p class="err-t" role="alert">{errors.redirects}</p>{/if}
		</div>
	</section>

	<section class="card" aria-labelledby="access-h">
		<h2 class="sec-h" id="access-h">Access</h2>
		<div class="fields"><AccessFields bind:rule bind:groupIds groups={data.groups} appName={shownName} /></div>
	</section>

	<details class="card" bind:open={moreOpen}>
		<summary><span class="sec-h inline">More settings</span><Icon name="chevron" /> <span class="hint">Homepage, sign-out redirects, back-channel sign-out, consent, two-factor, token lifetime, scopes</span></summary>
		<div class="fields"><AppSettings bind:this={settingsForm} bind:value={settings} scopes={data.scopes} appName={shownName} publicApp={type === 'public'} /></div>
	</details>

	<div class="actions">
		<Notice note={act.note} at="register" />
		<a class="btn alt" href="/admin/apps">Cancel</a>
		<button class="btn" type="submit" aria-disabled={!!act.busy}>Register</button>
	</div>
</form>

{#if created}
	<SecretDialog appName={created.name} secret={created.secret} done={() => goto(`/admin/apps/${created?.id}`)} />
{/if}

<style>
	.stack {
		display: flex;
		flex-direction: column;
		gap: 20px;
	}
	.fields {
		margin-top: 14px;
	}
	.type {
		border: 0;
		padding: 0;
		margin: 20px 0 0;
	}
	.redirects {
		margin-top: 20px;
	}
	.stack > .actions {
		margin-top: 0;
	}
	.inline {
		display: inline;
	}
	summary :global(svg) {
		vertical-align: -3px;
		margin-left: 6px;
		color: var(--mute);
		transition: transform 0.15s;
	}
	details[open] summary :global(svg) {
		transform: rotate(90deg);
	}
	summary .hint {
		display: block;
		margin: 6px 0 0;
	}
</style>
