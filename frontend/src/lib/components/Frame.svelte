<!-- F2, the management UI frame: the top bar (logo to Home, the area switch for administrators and app admins, the signed-in
     username, Sign out), the area's navigation, and the page. Home has no area navigation. The admin area
     passes its warning (A23) as `banner`. -->
<script lang="ts" module>
	import { site } from '#lib/site.svelte.ts';
	import type { IconName } from './Icon.svelte';

	export type NavItem = { href: string; label: string; icon: IconName };

	// Where the Admin link goes: the admin area for administrators, their apps for app admins, nowhere
	// (no area switch) for everyone else.
	export function adminHref(me: { is_admin: boolean; app_admin: boolean }): string | undefined {
		return me.is_admin ? '/admin' : me.app_admin ? '/admin/apps' : undefined;
	}
</script>

<script lang="ts">
	import { tick, type Snippet } from 'svelte';
	import { afterNavigate } from '$app/navigation';
	import { navigating, page } from '$app/state';
	import Icon from './Icon.svelte';

	let {
		area,
		nav = [],
		username,
		admin,
		banner,
		children
	}: {
		area: 'home' | 'account' | 'admin';
		nav?: NavItem[];
		username: string;
		admin: string | undefined;
		banner?: Snippet;
		children: Snippet;
	} = $props();

	const areaLabel = $derived(area === 'admin' ? 'Admin' : 'Account');

	// The area's start page is current only on itself; other items also on the pages below them. While a
	// page is opening, its item is current at once.
	function current(href: string): boolean {
		const path = (navigating.to?.url ?? page.url).pathname.replace(/\/$/, '');
		return href === `/${area}` ? path === href : path === href || path.startsWith(href + '/');
	}

	// After moving to another page, the keyboard starts in the page, not at the logo again. (The page's title
	// is read out by SvelteKit's announcer.) A page opened from outside starts at the top as usual.
	let main: HTMLElement | undefined = $state();
	afterNavigate(({ type }) => {
		if (type !== 'enter' && !document.querySelector('dialog[open]')) tick().then(() => main?.focus({ preventScroll: true }));
	});

	// On a phone the signed-in name and Sign out sit behind the account's initial (a small menu), so the top bar
	// stays one row; the side navigation is one row that scrolls sideways, with the current page in view.
	let menuOpen = $state(false);
	let menu: HTMLElement | undefined = $state();
	let sideNav: HTMLElement | undefined = $state();
	$effect(() => {
		if (!menuOpen) return;
		const close = (e: Event) => {
			if (e instanceof KeyboardEvent ? e.key === 'Escape' : !menu?.contains(e.target as Node)) menuOpen = false;
		};
		document.addEventListener('pointerdown', close);
		document.addEventListener('keydown', close);
		return () => {
			document.removeEventListener('pointerdown', close);
			document.removeEventListener('keydown', close);
		};
	});
	afterNavigate(() => {
		menuOpen = false;
		sideNav?.querySelector('[aria-current="page"]')?.scrollIntoView({ inline: 'center', block: 'nearest' });
	});

	// Slow pages show a thin bar under the top bar; fast ones never flash it.
	let slow = $state(false);
	$effect(() => {
		if (!navigating.to) {
			slow = false;
			return;
		}
		const t = setTimeout(() => (slow = true), 150);
		return () => clearTimeout(t);
	});
</script>

<a class="skip btn" href="#main">Skip to content</a>

<header class="top">
	<a class="brand" href="/">
		<img src="/static/favicon" alt="" width="28" height="28" />
		<span>{site.title}</span>
	</a>
	{#if admin}
		<nav class="area" aria-label="Area">
			<a href="/account" aria-current={area === 'account' ? 'page' : undefined}>Account</a>
			<a href={admin} aria-current={area === 'admin' ? 'page' : undefined}>Admin</a>
		</nav>
	{/if}
	<span class="who">
		<span>Signed in as <strong>{username}</strong></span>
		<a class="btn alt signout" href="/logout" data-sveltekit-reload>Sign out</a>
	</span>
	<span class="me" bind:this={menu}>
		<button class="initial" type="button" aria-expanded={menuOpen} aria-controls="me-menu" onclick={() => (menuOpen = !menuOpen)}
			><span aria-hidden="true">{username.charAt(0).toUpperCase()}</span><span class="visually-hidden">Signed in as {username}</span></button
		>
		{#if menuOpen}
			<span class="pop" id="me-menu">
				<span>Signed in as <strong>{username}</strong></span>
				<a class="btn alt" href="/logout" data-sveltekit-reload>Sign out</a>
			</span>
		{/if}
	</span>
</header>

{#if slow}<div class="loading" aria-hidden="true"></div>{/if}

{@render banner?.()}

<div class="wrap">
	{#if nav.length}
		<nav class="side" aria-label={areaLabel} bind:this={sideNav}>
			{#each nav as item (item.href)}
				<a class="nav" href={item.href} aria-current={current(item.href) ? 'page' : undefined}>
					<Icon name={item.icon} />{item.label}
				</a>
			{/each}
		</nav>
	{/if}
	<main class="main" class:narrow={!nav.length} id="main" tabindex="-1" bind:this={main} aria-busy={slow || undefined}>
		{#if page.state.flash}<p class="ok-msg flash" role="status">{page.state.flash}</p>{/if}
		{@render children()}
	</main>
</div>

<style>
	.top {
		display: flex;
		align-items: center;
		gap: 20px;
		flex-wrap: wrap;
		padding: 0 28px;
		min-height: 60px;
		position: sticky;
		top: 0;
		z-index: 2;
		background: var(--glass);
		-webkit-backdrop-filter: var(--blur);
		backdrop-filter: var(--blur);
		border-bottom: 1px solid var(--gline);
		box-shadow: 0 6px 24px -14px rgba(10, 30, 30, 0.5);
	}
	.brand {
		display: flex;
		align-items: center;
		gap: 10px;
		text-decoration: none;
		color: var(--ink);
		font: 600 18px Figtree, system-ui, sans-serif;
	}
	.area {
		display: flex;
		gap: 4px;
	}
	.area a {
		padding: 6px 12px;
		border-radius: 6px;
		text-decoration: none;
		color: var(--mute);
		font-weight: 500;
		font-size: 15px;
	}
	.area a:hover {
		color: var(--ink);
	}
	.area a[aria-current='page'] {
		background: var(--sel);
		color: var(--ink);
	}
	.who {
		margin-left: auto;
		display: flex;
		align-items: center;
		gap: 14px;
		font-size: 14px;
	}
	.signout {
		height: 34px;
		padding: 0 12px;
	}
	.wrap {
		max-width: 1180px;
		margin: 0 auto;
		padding: 28px;
		display: flex;
		flex-wrap: wrap;
		gap: 28px;
		box-sizing: border-box;
	}
	.side {
		flex: 0 0 232px;
		max-width: 232px;
		align-self: flex-start;
		display: flex;
		flex-direction: column;
		gap: 2px;
		padding: 10px;
		box-sizing: border-box;
		border-radius: 10px;
		background: var(--glass);
		-webkit-backdrop-filter: var(--blur);
		backdrop-filter: var(--blur);
		border: 1px solid var(--gline);
	}
	.nav {
		display: flex;
		align-items: center;
		gap: 12px;
		padding: 9px 12px;
		border-radius: 6px;
		color: var(--ink);
		text-decoration: none;
		font-weight: 500;
		font-size: 15px;
		white-space: nowrap;
	}
	.nav:hover {
		background: color-mix(in srgb, var(--accent) 10%, transparent);
		color: var(--ink);
	}
	.nav[aria-current='page'] {
		background: var(--sel);
		color: var(--link);
		font-weight: 600;
	}
	.nav[aria-current='page']::after {
		content: '';
		margin-left: auto;
		width: 7px;
		height: 7px;
		transform: rotate(45deg);
		background: var(--hl);
	}
	.main {
		flex: 999 1 560px;
		min-width: 0;
		display: flex;
		flex-direction: column;
		gap: 20px;
	}
	.main.narrow {
		max-width: 960px;
		margin: 0 auto;
	}
	.main:focus {
		outline: none;
	}
	.flash {
		margin: 0;
	}
	.skip {
		position: absolute;
		left: 12px;
		top: -80px;
		z-index: 10;
	}
	.skip:focus {
		top: 10px;
	}
	.loading {
		position: sticky;
		top: 60px;
		z-index: 2;
		height: 2px;
		margin-bottom: -2px;
		background: linear-gradient(90deg, transparent, var(--accent), transparent) 0 0 / 40% 100% no-repeat;
		animation: loading 1.1s linear infinite;
	}
	@keyframes loading {
		from {
			background-position: -40% 0;
		}
		to {
			background-position: 140% 0;
		}
	}
	@media (prefers-reduced-motion: reduce) {
		.loading {
			animation: none;
			background: var(--accent);
			opacity: 0.6;
		}
	}
	.me {
		display: none;
		position: relative;
		margin-left: auto;
	}
	.initial {
		width: 36px;
		height: 36px;
		border-radius: 50%;
		border: 1px solid var(--gline);
		background: var(--tile);
		color: var(--ink);
		font: 700 15px Figtree, system-ui, sans-serif;
		cursor: pointer;
	}
	.initial[aria-expanded='true'] {
		border-color: var(--accent);
	}
	.pop {
		position: absolute;
		right: 0;
		top: calc(100% + 8px);
		z-index: 3;
		display: flex;
		flex-direction: column;
		gap: 10px;
		width: max-content;
		max-width: 260px;
		padding: 12px;
		border-radius: 10px;
		border: 1px solid var(--gline);
		background: var(--surface);
		box-shadow: 0 12px 30px rgba(0, 0, 0, 0.5);
		font-size: 14px;
		color: var(--mute);
		overflow-wrap: anywhere;
	}
	.pop strong {
		color: var(--ink);
	}
	@media (max-width: 760px) {
		.top {
			flex-wrap: nowrap;
			gap: 10px;
			min-height: 56px;
			padding: 0 14px;
		}
		.brand {
			font-size: 17px;
			gap: 8px;
		}
		.area {
			margin-left: auto;
		}
		.area a {
			padding: 5px 10px;
			font-size: 14px;
		}
		.who {
			display: none;
		}
		.me {
			display: block;
			margin-left: auto;
		}
		.area ~ .me {
			margin-left: 0;
		}
		.loading {
			top: 56px;
		}
		/* One row of sections that scrolls sideways; the fade at its end says there are more. */
		.side {
			flex: 1 1 100%;
			max-width: none;
			flex-direction: row;
			gap: 6px;
			overflow-x: auto;
			scrollbar-width: none;
			margin: -4px -16px 0;
			border: 0;
			border-radius: 0;
			background: none;
			-webkit-backdrop-filter: none;
			backdrop-filter: none;
			padding: 2px 16px;
			-webkit-mask-image: linear-gradient(90deg, #000 85%, transparent);
			mask-image: linear-gradient(90deg, #000 85%, transparent);
		}
		.side::-webkit-scrollbar {
			display: none;
		}
		.nav {
			flex: 0 0 auto;
			gap: 7px;
			padding: 7px 12px;
			border-radius: 18px;
			font-size: 14px;
			background: var(--glass);
			-webkit-backdrop-filter: var(--blur);
			backdrop-filter: var(--blur);
			border: 1px solid var(--gline);
		}
		.nav[aria-current='page'] {
			border-color: color-mix(in srgb, var(--accent) 45%, transparent);
		}
		.nav[aria-current='page']::after {
			display: none;
		}
		.wrap {
			padding: 16px;
			gap: 16px;
		}
	}
</style>
