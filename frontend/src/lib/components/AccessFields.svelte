<!-- Who may sign in to an app: the rule, and the linked groups as chips with "Link a group". Groups bound to
     another app cannot be picked. For an app admin, `groups` holds only the groups they own: the others that
     are linked are named from `linked` and cannot be unlinked here. With `lockedLinks` (an app that gets its
     members' details, seen by an app admin) the links are shown but only Guardian administrators change them. -->
<script lang="ts">
	import type { Schema } from '#lib/api/client.ts';

	let {
		rule = $bindable(),
		groupIds = $bindable([]),
		groups,
		appId = '',
		appName = 'the app',
		linked = [],
		ownOnly = false,
		lockedLinks = false
	}: {
		rule: 'groups' | 'anyone';
		groupIds?: string[];
		groups: Schema<'Group'>[];
		appId?: string;
		appName?: string;
		linked?: { id: string; display_name: string }[];
		ownOnly?: boolean;
		lockedLinks?: boolean;
	} = $props();

	// Choosing a group links it at once: nothing is left half-picked when the form is sent.
	let picking = $state('');
	const byId = $derived(new Map(groups.map((g) => [g.id, g])));
	const linkedName = $derived(new Map(linked.map((g) => [g.id, g.display_name])));
	// A single-app group may only be linked to its own app; one whose app was deleted, to none.
	const pickable = $derived(
		groups.filter((g) => !groupIds.includes(g.id) && !g.is_system && (!g.single_app || (g.bound_app_id && g.bound_app_id === appId)))
	);

	function link() {
		if (picking && !groupIds.includes(picking)) groupIds = [...groupIds, picking];
		picking = '';
	}
</script>

<fieldset class="choices rule">
	<legend class="visually-hidden">Who may sign in</legend>
	<label class="radio"
		><input type="radio" name="rule" value="groups" bind:group={rule} /><span
			><strong>Linked groups only</strong><span class="hint block" id="rule-groups">{groupIds.length ? 'Everyone else is refused at sign-in.' : 'Nobody can sign in until a group is linked.'}</span></span
		></label
	>
	<label class="radio"
		><input type="radio" name="rule" value="anyone" bind:group={rule} /><span
			><strong>Anyone with an account</strong><span class="hint block" id="rule-anyone">Linked groups only decide what {appName} sees.</span></span
		></label
	>
</fieldset>

<span class="lbl" id="linked-l">Linked groups</span>
<div class="chips" aria-labelledby="linked-l">
	{#each groupIds as id (id)}
		{@const g = byId.get(id)}
		{@const label = g?.display_name ?? linkedName.get(id) ?? 'A group'}
		<span class="chip">
			{label}
			{#if g?.single_app}<span class="badge tiny">Bound to {appName}</span>{/if}
			{#if lockedLinks}
				<!-- shown, not changed -->
			{:else if g || !ownOnly}
				<button type="button" aria-label="Unlink {label}" onclick={() => (groupIds = groupIds.filter((x) => x !== id))}>✕</button>
			{:else}
				<span class="badge tiny" title="Only its owners or an administrator can unlink it">Not yours</span>
			{/if}
		</span>
	{:else}
		<span class="hint none">None linked.</span>
	{/each}
</div>
{#if lockedLinks}
	<p class="hint">{appName} gets its members' details, so only a Guardian administrator links or unlinks its groups.</p>
{:else}
	<div class="pick">
		<label class="visually-hidden" for="link-group">Group to link</label>
		<select class="in" id="link-group" bind:value={picking} onchange={link}>
			<option value="">Link a group…</option>
			{#each pickable as g (g.id)}<option value={g.id}>{g.display_name}</option>{/each}
		</select>
	</div>
	<p class="hint">{ownOnly ? 'You can link the groups you own. ' : ''}Groups bound to another app can't be picked.</p>
{/if}

<style>
	.rule {
		margin: 0 0 18px;
	}
	.badge.tiny {
		font-size: 11px;
		padding: 0 6px;
		color: var(--hl);
	}
	.none {
		margin: 0;
	}
	.pick {
		margin-top: 12px;
		max-width: 460px;
	}
</style>
