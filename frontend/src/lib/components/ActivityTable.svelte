<!-- Recent activity on an account's or an app's page (AD2, AD8): the latest audit entries about it, in the
     audit log's words, with a link to all of them. -->
<script lang="ts">
	import type { Schema } from '#lib/api/client.ts';
	import { eventWords, who } from '#lib/events.ts';
	import { formatWhen } from '#lib/format.ts';
	import Scroll from './Scroll.svelte';

	let { entries, auditHref }: { entries: Schema<'AuditEntry'>[]; auditHref?: string } = $props();
</script>

<section class="card" aria-labelledby="activity-h">
	<div class="sec-head">
		<h2 class="sec-h" id="activity-h">Recent activity</h2>
		{#if auditHref}<a href={auditHref}>Open in the audit log</a>{/if}
	</div>
	{#if entries.length}
		<Scroll class="list" labelledby="activity-h">
			<table class="tbl cards">
				<thead><tr><th>When</th><th>Event</th><th>Who</th></tr></thead>
				<tbody>
					{#each entries as e (e.id)}
						<tr><td class="nowrap">{formatWhen(e.occurred_at)}</td><td>{eventWords(e.event_type, e.metadata)}</td><td data-label="By">{who(e)}</td></tr>
					{/each}
				</tbody>
			</table>
		</Scroll>
	{:else}
		<p class="empty">Nothing yet.</p>
	{/if}
</section>
