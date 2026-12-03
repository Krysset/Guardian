<!-- The language and time zone selects of a profile (AC1, AD2). The lists offer the common choices and the
     values saved now, so an unusual saved value is never lost. -->
<script lang="ts">
	import { browserZone, localeOptions, zoneOptions } from '#lib/locales.ts';

	let {
		locale = $bindable(),
		zoneinfo = $bindable(),
		savedLocale,
		savedZone,
		offerDeviceZone = false
	}: {
		locale: string;
		zoneinfo: string;
		savedLocale: string;
		savedZone: string;
		/** Offer "Use this device's" time zone: on the person's own profile. */
		offerDeviceZone?: boolean;
	} = $props();

	const locales = $derived(localeOptions(savedLocale));
	const zones = $derived(zoneOptions(savedZone));
</script>

<div>
	<label class="lbl" for="lc">Language</label>
	<select class="in" id="lc" bind:value={locale}>
		<option value="">Not set</option>
		{#each locales as l (l.tag)}<option value={l.tag}>{l.name} · {l.tag}</option>{/each}
	</select>
</div>
<div>
	<label class="lbl" for="tz">Time zone</label>
	<select class="in" id="tz" bind:value={zoneinfo}>
		<option value="">Not set</option>
		{#each zones as z (z)}<option value={z}>{z}</option>{/each}
	</select>
	{#if offerDeviceZone && zoneinfo !== browserZone}
		<p class="hint"><button class="link-btn" type="button" onclick={() => (zoneinfo = browserZone)}>Use this device's: {browserZone}</button></p>
	{/if}
</div>
