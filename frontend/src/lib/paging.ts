// Lists with filters and pages (AD1, AD11) keep all of it in the address: the filters, the page's cursor, and
// the cursors of the pages before it (`prev`, repeated). So the back button steps back through pages and
// filters, a reload stays on the same page, and a link shows the same view.

/** The list's address with some parameters changed; an empty value or list removes the parameter. Changing a
 *  filter starts again at the first page. */
export function listUrl(url: URL, changes: Record<string, string | string[]>, keepPage = false): URL {
	const next = new URL(url.href);
	if (!keepPage) {
		next.searchParams.delete('cursor');
		next.searchParams.delete('prev');
	}
	for (const [k, v] of Object.entries(changes)) {
		next.searchParams.delete(k);
		for (const value of Array.isArray(v) ? v : [v]) if (value) next.searchParams.append(k, value);
	}
	return next;
}

/** Where Previous and Next go from this page of the list (undefined where there is no such page). */
export function pages(url: URL, nextCursor: string | null | undefined) {
	const cursor = url.searchParams.get('cursor') ?? '';
	// The first page has no cursor: it is written as "_" among the earlier pages.
	const prev = url.searchParams.getAll('prev');
	const back = prev.at(-1);
	return {
		/** How many pages come before this one. */
		before: prev.length,
		previous: cursor ? listUrl(url, { cursor: back && back !== '_' ? back : '', prev: prev.slice(0, -1) }, true).href : undefined,
		next: nextCursor ? listUrl(url, { cursor: nextCursor, prev: [...prev, cursor || '_'] }, true).href : undefined
	};
}
