<!-- AC3 Sessions: where the account is signed in. IP addresses are partly hidden until shown. Signing out
     a session is a protected change (AC8). -->
<script lang="ts">
	import { site } from '#lib/site.svelte.ts';
	import { api } from '#lib/api/client.ts';
	import { actions } from '#lib/actions.svelte.ts';
	import { askConfirm } from '#lib/confirm.svelte.ts';
	import Icon from '#lib/components/Icon.svelte';
	import Notice from '#lib/components/Notice.svelte';
	import Scroll from '#lib/components/Scroll.svelte';
	import { formatLastActive, formatWhen, maskIP } from '#lib/format.ts';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
	const sessions = $derived(data.sessions);
	const others = $derived(sessions.filter((s) => !s.current).length);
	const act = actions();

	let shown = $state<Record<string, boolean>>({});

	function signOut(id: string, browser: string) {
		act.run('sessions', () => api.delete('/me/sessions/{session}', { path: { session: id }, reason: 'sign out a session' }), { ok: `${browser} is signed out.` });
	}

	async function signOutOthers() {
		const ok = await askConfirm({
			title: 'Sign out everywhere else?',
			message: `${others === 1 ? 'One other session ends' : `${others} other sessions end`}, and the apps used there must sign in again. This device stays signed in.`,
			confirm: 'Sign out everywhere else'
		});
		if (ok) act.run('sessions', () => api.delete('/me/sessions', { reason: 'sign out everywhere else' }), { ok: 'You are signed out everywhere else.' });
	}
</script>

<svelte:head><title>Sessions · {site.title}</title></svelte:head>

<div class="ph"><h1>Sessions</h1><p>Where your account is signed in.</p></div>

<section class="card" aria-labelledby="sessions-h">
	<h2 class="sec-h" id="sessions-h">Signed in</h2>
	<Scroll class="list" labelledby="sessions-h">
		<table class="tbl cards">
			<thead><tr><th>Browser and system</th><th>IP address</th><th>Signed in</th><th>Last active</th><th><span class="visually-hidden">Actions</span></th></tr></thead>
			<tbody>
				{#each sessions as s (s.id)}
					<tr>
						<th scope="row"><strong>{s.browser}</strong>{#if s.current}<span class="badge ok sm here">This device</span>{/if}</th>
						<td>
							<span class="ip">
								<code>{shown[s.id] ? s.ip_address || 'Unknown' : maskIP(s.ip_address)}</code>
								{#if s.ip_address}
									<button class="btn alt sm eye" type="button" aria-label="Show IP address of {s.browser}" aria-pressed={!!shown[s.id]} onclick={() => (shown[s.id] = !shown[s.id])}
										><Icon name={shown[s.id] ? 'eye-off' : 'eye'} size={16} /></button
									>
								{/if}
							</span>
						</td>
						<td class="nowrap" data-label="Signed in">{formatWhen(s.created_at)}</td>
						<td class="nowrap" data-label="Last active">{formatLastActive(s.last_seen_at)}</td>
						<td class="end">
							{#if !s.current}<button class="btn alt sm" type="button" aria-disabled={!!act.busy} onclick={() => signOut(s.id, s.browser)}
									>Sign out<span class="visually-hidden"> {s.browser}</span></button
								>{/if}
						</td>
					</tr>
				{/each}
			</tbody>
		</table>
	</Scroll>
	<Notice note={act.note} at="sessions" />
	<div class="foot">
		{#if others > 0}
			<span class="hint">Don't recognise one? Sign it out and change your password.</span>
			<button class="btn alt" type="button" aria-disabled={!!act.busy} onclick={signOutOthers}>Sign out everywhere else</button>
		{:else}
			<span class="hint">Only this device is signed in.</span>
		{/if}
	</div>
</section>

<style>
	.here {
		margin-left: 8px;
	}
	.ip {
		display: inline-flex;
		gap: 6px;
		align-items: center;
		white-space: nowrap;
	}
	.eye {
		height: 26px;
		padding: 0 6px;
	}
	.foot {
		display: flex;
		justify-content: space-between;
		align-items: center;
		gap: 16px;
		margin-top: 18px;
		flex-wrap: wrap;
	}
	.foot .hint {
		margin: 0;
	}
</style>
