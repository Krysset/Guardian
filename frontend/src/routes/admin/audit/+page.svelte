<!-- AD11 Audit log: every entry, newest first, filtered by event and by account (an exact username: what it
     did and what was done to it), or by app from an app's page. A row opens to show all its details. -->
<script lang="ts">
	import { site } from '#lib/site.svelte.ts';
	import { goto } from '$app/navigation';
	import { navigating, page } from '$app/state';
	import type { Schema } from '#lib/api/client.ts';
	import Pager from '#lib/components/Pager.svelte';
	import Scroll from '#lib/components/Scroll.svelte';
	import { eventGroups, eventWords, summary, who } from '#lib/events.ts';
	import { formatDays, formatWhen } from '#lib/format.ts';
	import { listUrl, pages } from '#lib/paging.ts';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();

	// The box follows the address; Show changes the address.
	let username = $state('');
	$effect.pre(() => {
		username = data.username;
	});
	let open = $state<number | null>(null);

	const entries = $derived(data.page.items);
	const filtered = $derived(Boolean(data.event || data.username || data.app));
	const nav = $derived(pages(new URL(page.url.href), data.page.next_cursor));
	const loading = $derived(navigating.to?.route.id === page.route.id);

	function refilter(params: Record<string, string>) {
		open = null;
		goto(listUrl(new URL(page.url.href), params), { reset: false });
	}

	function byUser(event: SubmitEvent) {
		event.preventDefault();
		refilter({ username: username.trim() });
	}

	function clear() {
		refilter({ event: '', username: '', app: '' });
	}

	const idOf = (v: unknown) => (typeof v === 'string' && /^[0-9a-f-]{36}$/.test(v) ? v : '');
	function links(e: Schema<'AuditEntry'>) {
		const m = (e.metadata ?? {}) as Record<string, unknown>;
		const out: { label: string; text: string; href?: string }[] = [];
		if (e.actor_account_id) out.push({ label: 'Done by', text: e.actor_username || 'An erased account', href: e.actor_username ? `/admin/accounts/${e.actor_account_id}` : undefined });
		const target = idOf(m.target) || idOf(m.account);
		if (target && target !== e.actor_account_id) out.push({ label: 'Account', text: e.target_username || 'An erased account', href: e.target_username ? `/admin/accounts/${target}` : undefined });
		const app = e.actor_app_id || idOf(m.app);
		if (app) out.push({ label: 'App', text: e.app_name || (typeof m.name === 'string' ? `${m.name} (deleted)` : 'A deleted app'), href: e.app_name ? `/admin/apps/${app}` : undefined });
		const group = idOf(m.group);
		if (group) out.push({ label: 'Group', text: e.group_name || (typeof m.key === 'string' ? `${m.key} (deleted)` : 'A deleted group'), href: e.group_name ? `/admin/groups/${group}` : undefined });
		if (e.ip_address) out.push({ label: 'IP address', text: e.ip_address });
		return out;
	}
</script>

<svelte:head><title>Audit log · Admin · {site.title}</title></svelte:head>

<div class="ph"><h1>Audit log</h1><p>Everything that happened in {site.title}, newest first. Entries are kept for {formatDays(data.overview!.audit_retention_days)}.</p></div>

<section class="card">
	<div class="filters">
		<div class="event">
			<label class="lbl" for="ev">Event</label>
			<select class="in" id="ev" value={data.event} onchange={(e) => refilter({ event: e.currentTarget.value })}>
				<option value="">All events</option>
				{#each eventGroups as g (g.label)}
					<optgroup label={g.label}>
						{#each g.types as t (t)}<option value={t}>{eventWords(t)}</option>{/each}
					</optgroup>
				{/each}
			</select>
		</div>
		<form class="user" onsubmit={byUser}>
			<label class="lbl" for="un">Account</label>
			<div class="field-btn">
				<input class="in" id="un" type="search" bind:value={username} placeholder="Exact username" autocomplete="off" autocapitalize="none" spellcheck="false" aria-describedby="un-hint" />
				<button class="btn alt" type="submit">Show</button>
			</div>
		</form>
	</div>
	<p class="hint" id="un-hint">An account shows what it did and what was done to it.</p>
	{#if filtered}
		<div class="chips">
			{#if data.app}<span class="badge">App: {data.appName}</span>{/if}
			{#if data.username}<span class="badge">Account: {data.username}</span>{/if}
			{#if data.event}<span class="badge">Event: {eventWords(data.event)}</span>{/if}
			<button class="link-btn" type="button" onclick={clear}>Clear filters</button>
		</div>
	{/if}

	{#if data.unknownUser}
		<p class="empty" role="alert">No account has the username “{data.username}”.</p>
	{:else if entries.length}
		<Scroll class="list" {loading} label="Audit log entries">
			<table class="tbl audit">
				<caption class="visually-hidden">Audit log entries</caption>
				<thead><tr><th>When</th><th>Event</th><th>Who</th><th class="ip">IP address</th><th>About</th><th><span class="visually-hidden">Details</span></th></tr></thead>
				<tbody>
					{#each entries as e (e.id)}
						<tr class:open={open === e.id}>
							<td class="nowrap">{formatWhen(e.occurred_at)}</td>
							<td>{eventWords(e.event_type, e.metadata)}</td>
							<td>{who(e)}</td>
							<td class="ip mono">{e.ip_address ?? ''}</td>
							<td class="about">{summary(e)}</td>
							<td class="end">
								<button class="btn alt sm" type="button" aria-expanded={open === e.id} aria-controls="d{e.id}" onclick={() => (open = open === e.id ? null : e.id)}>
									Details<span class="visually-hidden">: {eventWords(e.event_type, e.metadata)}, {formatWhen(e.occurred_at)}</span>
								</button>
							</td>
						</tr>
						{#if open === e.id}
							<tr class="detail" id="d{e.id}">
								<td colspan="6">
									<dl>
										<dt>Time</dt><dd>{new Date(e.occurred_at).toLocaleString()} <span class="mute">({e.occurred_at})</span></dd>
										<dt>Event</dt><dd><code>{e.event_type}</code></dd>
										{#each links(e) as l (l.label)}
											<dt>{l.label}</dt><dd>{#if l.href}<a href={l.href}>{l.text}</a>{:else}{l.text}{/if}</dd>
										{/each}
										<dt>Entry</dt><dd><code>{e.id}</code></dd>
									</dl>
									{#if Object.keys(e.metadata ?? {}).length}
										<p class="lbl">Recorded details</p>
										<pre>{JSON.stringify(e.metadata, null, 2)}</pre>
									{/if}
								</td>
							</tr>
						{/if}
					{/each}
				</tbody>
			</table>
		</Scroll>
		<Pager label={data.cursor ? (nav.before ? `Page ${nav.before + 1}` : 'Older entries') : 'Newest'} previous={nav.previous} next={nav.next} />
	{:else}
		<p class="empty">{filtered ? 'No entries match.' : 'Nothing has happened yet.'}</p>
	{/if}
</section>

<style>
	.filters {
		display: flex;
		gap: 12px;
		flex-wrap: wrap;
		align-items: flex-start;
	}
	.filters > * {
		margin: 0;
	}
	.event {
		flex: 1 1 240px;
	}
	.user {
		flex: 2 1 300px;
	}
	.field-btn {
		display: flex;
		gap: 8px;
	}
	.field-btn .in {
		flex: 1;
		min-width: 0;
	}
	#un-hint {
		margin: 8px 0 0;
	}
	.chips {
		margin-top: 14px;
	}
	pre {
		font-family: var(--mono);
	}
	.mono {
		font-size: 13px;
	}
	.about {
		color: var(--mute);
	}
	tr.open td {
		border-bottom-color: transparent;
	}
	.detail td {
		background: var(--sel);
	}
	dl {
		display: grid;
		grid-template-columns: max-content 1fr;
		gap: 6px 18px;
		margin: 4px 0 0;
	}
	dt {
		color: var(--mute);
	}
	dd {
		margin: 0;
		overflow-wrap: anywhere;
	}
	.mute {
		color: var(--mute);
	}
	pre {
		margin: 6px 0 0;
		padding: 12px 14px;
		border: 1px solid var(--line);
		border-radius: 8px;
		font-size: 13px;
		white-space: pre-wrap;
		overflow-wrap: anywhere;
	}
	/* On a phone each entry is a small card: when and what on top, who and about below, details under it. */
	@media (max-width: 760px) {
		:global(.scroll:has(> .audit)) {
			overflow: visible;
		}
		.tbl,
		.tbl tbody {
			display: block;
		}
		.tbl thead {
			display: none;
		}
		.tbl tr {
			display: grid;
			grid-template-columns: 1fr auto;
			column-gap: 12px;
			padding: 12px 0;
			border-bottom: 1px solid var(--line);
		}
		.tbl td {
			display: block;
			padding: 0;
			border: 0;
		}
		.tbl td:nth-child(1) {
			grid-column: 1;
			color: var(--mute);
			font-size: 14px;
		}
		.tbl td:nth-child(2) {
			grid-column: 1;
			font-weight: 600;
		}
		.tbl td:nth-child(3),
		.tbl td.about {
			grid-column: 1;
		}
		.ip {
			display: none !important;
		}
		.tbl td.end {
			grid-column: 2;
			grid-row: 1 / span 4;
			align-self: center;
		}
		.tbl tr.open {
			border-bottom: 0;
		}
		.tbl tr.detail {
			display: block;
			padding: 0 0 12px;
		}
		.tbl tr.detail td {
			padding: 12px 14px;
			border-radius: 8px;
		}
	}
</style>
