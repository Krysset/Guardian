<!-- AD1 Accounts: search, filter by status, page through; open one (AD2) or create one (AD3). Email addresses
     are masked: they show in full on the account's own page. The search, the filter and the page are in the
     address (paging.ts). -->
<script lang="ts">
	import { site } from '#lib/site.svelte.ts';
	import { goto } from '$app/navigation';
	import { navigating, page } from '$app/state';
	import Icon from '#lib/components/Icon.svelte';
	import Pager from '#lib/components/Pager.svelte';
	import Scroll from '#lib/components/Scroll.svelte';
	import { formatWhen, maskEmail } from '#lib/format.ts';
	import { listUrl, pages } from '#lib/paging.ts';
	import { accountStatus } from '#lib/status.ts';
	import { _pageSize as pageSize } from './+page.ts';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();

	// The box follows the address (the side nav's Accounts link clears it); typing changes the address.
	let q = $state('');
	$effect.pre(() => {
		q = data.q;
	});
	let timer: ReturnType<typeof setTimeout> | undefined;
	$effect(() => () => clearTimeout(timer));

	const accounts = $derived(data.page.items);
	const total = $derived(data.page.total);
	const nav = $derived(pages(new URL(page.url.href), data.page.next_cursor));
	const first = $derived(nav.before * pageSize + 1);
	const loading = $derived(navigating.to?.route.id === page.route.id);

	function search() {
		clearTimeout(timer);
		timer = setTimeout(() => {
			// Only while still on this page: a click elsewhere in the meantime wins.
			if (page.url.pathname !== '/admin/accounts') return;
			goto(listUrl(new URL(page.url.href), { q: q.trim() }), { replace: true, reset: false });
		}, 250);
	}

	function filter(event: Event) {
		goto(listUrl(new URL(page.url.href), { status: (event.currentTarget as HTMLSelectElement).value }), { reset: false });
	}
</script>

<svelte:head><title>Accounts · Admin · {site.title}</title></svelte:head>

<div class="page-head">
	<div class="ph"><h1>Accounts</h1><p>{total === 1 ? '1 account' : `${total} accounts`}{data.q || data.status ? ' found' : ''}</p></div>
	<a class="btn" href="/admin/accounts/new"><Icon name="plus" />New account</a>
</div>

<section class="card" aria-label="Accounts">
	<div class="filters">
		<div class="search">
			<label class="lbl" for="q">Search</label>
			<input class="in" id="q" type="search" bind:value={q} oninput={search} placeholder="Username, name or email" autocomplete="off" />
		</div>
		<div class="status">
			<label class="lbl" for="sf">Status</label>
			<select class="in" id="sf" value={data.status} onchange={filter}>
				<option value="">All</option>
				<option value="active">Active</option>
				<option value="must_change_password">Must choose a new password</option>
				<option value="pending">Waiting for email confirmation</option>
				<option value="disabled">Disabled</option>
			</select>
		</div>
	</div>

	{#if accounts.length}
		<Scroll class="list" {loading} label="Accounts list">
			<table class="tbl cards">
				<caption class="visually-hidden">Accounts</caption>
				<thead><tr><th>Username</th><th>Display name</th><th>Email</th><th>Status</th><th>Last sign-in</th></tr></thead>
				<tbody>
					{#each accounts as a (a.id)}
						{@const badge = accountStatus(a)}
						<tr>
							<th scope="row"><a href="/admin/accounts/{a.id}">{a.username}</a></th>
							<td>{a.display_name ?? ''}</td>
							<td>{a.email ? maskEmail(a.email) : ''}</td>
							<td><span class="badge {badge.cls}">{badge.text}</span></td>
							<td class="nowrap" data-label="Last sign-in">{a.last_login_at ? formatWhen(a.last_login_at) : 'Never'}</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</Scroll>
		<Pager label="{first}–{first + accounts.length - 1} of {total}" previous={nav.previous} next={nav.next} />
	{:else}
		<p class="empty">{data.q || data.status ? 'No accounts match.' : 'No accounts yet.'}</p>
	{/if}
</section>

<style>
	.search {
		flex: 3 1 280px;
	}
	.status {
		flex: 1 1 160px;
	}
</style>
