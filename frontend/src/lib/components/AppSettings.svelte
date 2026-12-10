<!-- The settings an app has besides its name and access: shown on AD8, and folded away on AD9. -->
<script lang="ts" module>
	import { site } from '#lib/site.svelte.ts';
	export type AppSettingsValue = {
		description: string;
		homepage_url: string;
		post_logout_redirect_uris: string[];
		backchannel_logout_uris: string[];
		refresh_mode?: 'rotating' | 'none'; // apps without a secret only
		is_first_party: boolean;
		access_token_ttl_seconds: number;
		scopes: string[];
		require_mfa: boolean;
		require_pkce?: boolean; // apps with a secret only: those without always need PKCE
		signing_alg: 'RS256' | 'ES256' | 'ML-DSA-87';
	};

	const ttlChoices: [number, string][] = [
		[60, '1 minute'],
		[300, '5 minutes (recommended)'],
		[900, '15 minutes'],
		[3600, '1 hour']
	];
</script>

<script lang="ts">
	import UriList from './UriList.svelte';
	import ImageUpload from './ImageUpload.svelte';
	import { api } from '#lib/api/client.ts';

	let {
		value = $bindable(),
		scopes,
		appName = 'the app',
		locked = false,
		publicApp = false,
		appId = '',
		logo = $bindable('')
	}: {
		value: AppSettingsValue;
		scopes: { name: string; description: string }[];
		appName?: string;
		locked?: boolean;
		publicApp?: boolean;
		/** The app, once it exists: its logo is uploaded on its own, at once. */
		appId?: string;
		logo?: string;
	} = $props();

	const choices = $derived(ttlChoices.some(([s]) => s === value.access_token_ttl_seconds) ? ttlChoices : [...ttlChoices, [value.access_token_ttl_seconds, `${value.access_token_ttl_seconds} seconds`] as [number, string]]);

	function toggleScope(name: string, on: boolean) {
		value.scopes = on ? [...value.scopes, name] : value.scopes.filter((s) => s !== name);
	}

	let logoutList: { commit: () => boolean } | undefined = $state();
	let backchannelList: { commit: () => boolean } | undefined = $state();
	/** Adds the addresses typed but not added yet; false when one of them is not valid. */
	export function commit(): boolean {
		return (logoutList?.commit() ?? true) && (backchannelList?.commit() ?? true);
	}
</script>

{#if locked}<p class="note locked">Settings that are greyed out can only be changed by a Guardian administrator.</p>{/if}

<div class="grid2">
	<div>
		<label class="lbl" for="as-desc">Description <span class="opt">(optional)</span></label>
		<textarea class="in" id="as-desc" maxlength="1024" rows="3" bind:value={value.description} aria-describedby="as-desc-hint"></textarea>
		<p class="hint" id="as-desc-hint">Shown on Home.</p>
	</div>
	<div>
		<label class="lbl" for="as-home">Homepage <span class="opt">(optional)</span></label>
		<input class="in" id="as-home" type="url" bind:value={value.homepage_url} placeholder="https://…" aria-describedby="as-home-hint" />
		<p class="hint" id="as-home-hint">Where Home opens the app. Without one it is not on Home.</p>
	</div>
	<div class="wide">
		<span class="lbl">Logo</span>
		{#if appId}
			<ImageUpload
				bind:url={logo}
				label="Logo"
				fallback={appName.slice(0, 1).toUpperCase()}
				upload={async (file) => (await api.put('/apps/{app}/logo', { path: { app: appId }, file })).url}
				remove={() => api.delete('/apps/{app}/logo', { path: { app: appId } })}
			/>
		{:else}
			<p class="hint">Upload a logo once the app is created. Until then Home and the consent page show its initial.</p>
		{/if}
	</div>
	<div>
		<label class="lbl" for="as-ttl">Token lifetime</label>
		<select class="in" id="as-ttl" bind:value={value.access_token_ttl_seconds}>
			{#each choices as [seconds, label] (seconds)}<option value={seconds}>{label}</option>{/each}
		</select>
		<p class="hint">Also how long {appName} may show outdated groups.</p>
	</div>
	<div>
		<label class="lbl" for="as-alg">Token signing</label>
		<select class="in" id="as-alg" bind:value={value.signing_alg}>
			<option value="RS256">RS256 (works with every app)</option>
			<option value="ES256">ES256 (smaller and faster)</option>
			<option value="ML-DSA-87">ML-DSA-87 (post-quantum, about 6.7 KB tokens)</option>
		</select>
		<p class="hint">Choose ES256 or ML-DSA-87 only if {appName} supports it. A change applies to the next sign-in or refresh.</p>
	</div>
	<div class="wide">
		<UriList bind:this={logoutList} id="as-logout" label="Sign-out redirect URIs" bind:uris={value.post_logout_redirect_uris} readonly={locked} hint="Where {appName} may send people after signing out. Optional." />
	</div>
	{#if publicApp}
		<div>
			<label class="lbl" for="as-refresh">Staying signed in</label>
			<select class="in" id="as-refresh" bind:value={value.refresh_mode}>
				<option value="rotating">Refresh tokens (recommended)</option>
				<option value="none">No refresh tokens</option>
			</select>
			<p class="hint">A new refresh token at every use. Without them, {appName} sends people through sign-in again whenever its token runs out.</p>
		</div>
	{/if}
	<div class="wide">
		<UriList
			bind:this={backchannelList}
			id="as-bc"
			label="Back-channel sign-out URIs"
			bind:uris={value.backchannel_logout_uris}
			readonly={locked}
			max={10}
			hint="Let {site.title} sign people out of {appName} at once. Several servers sharing {appName} can each have one (up to 10)."
		/>
	</div>
</div>

<div class="switches">
	<label class="switch">
		<span><strong>Skip the consent page</strong><span class="hint block">For apps you run yourself.</span></span>
		<input type="checkbox" bind:checked={value.is_first_party} disabled={locked} />
	</label>
	<label class="switch">
		<span><strong>Require two-factor</strong><span class="hint block">Signing in to {appName} asks for a code, or sets two-factor up first.</span></span>
		<input type="checkbox" bind:checked={value.require_mfa} disabled={locked} />
	</label>
	{#if !publicApp && value.require_pkce !== undefined}
		<label class="switch">
			<span
				><strong>Require PKCE</strong><span class="hint block"
					>Recommended. Turn it off only for an app whose OIDC library cannot send PKCE: its sign-ins then rely on the ID token's nonce.</span
				></span
			>
			<input type="checkbox" bind:checked={value.require_pkce} disabled={locked} />
		</label>
	{/if}
</div>

<fieldset class="scopes">
	<legend class="lbl">Scopes {appName} may ask for</legend>
	{#each scopes as s (s.name)}
		<label class="scope">
			<input type="checkbox" checked={value.scopes.includes(s.name)} disabled={locked || s.name === 'openid'} onchange={(e) => toggleScope(s.name, e.currentTarget.checked)} />
			<span><code>{s.name}</code><span class="hint block">{s.name === 'openid' ? 'Always on: needed to sign in.' : s.description}</span></span>
		</label>
	{/each}
</fieldset>

<style>
	.locked {
		margin: 0 0 18px;
	}
	.scopes {
		border: 0;
		padding: 0;
		margin: 20px 0 0;
		display: grid;
		grid-template-columns: repeat(auto-fill, minmax(230px, 1fr));
		gap: 10px 18px;
	}
	.scopes legend {
		margin-bottom: 8px;
	}
	.scope {
		display: flex;
		gap: 10px;
		align-items: flex-start;
		cursor: pointer;
	}
	.scope input {
		margin-top: 3px;
	}
	code {
		font: 500 14px var(--mono);
	}
</style>
