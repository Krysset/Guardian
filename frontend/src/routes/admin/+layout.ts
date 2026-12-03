import { error, redirect } from '@sveltejs/kit';
import { api, loadFailed } from '#lib/api/client.ts';
import type { LayoutLoad } from './$types';

// The admin area is for Guardian administrators, and for app admins its apps pages only (their own apps);
// the API enforces this too, this only spares others a page that would fail. The overview's figures are
// loaded once for the whole area: the start page shows them, and every page needs the number of
// administrators for the one-administrator warning (A23). They are asked for at once, alongside /me, and
// used only for an administrator: anyone else's request is refused (403) and dropped.
export const load: LayoutLoad = async ({ parent, fetch, depends, url }) => {
	depends('guardian:overview');
	const overview = api.get('/overview', {}, fetch);
	overview.catch(() => {});
	const { me } = await parent();
	if (!me.is_admin) {
		if (!me.app_admin) error(403, 'The admin area is for Guardian administrators and app admins.');
		if (!/^\/admin\/apps(\/(?!new$)[^/]+)?\/?$/.test(url.pathname)) redirect(307, '/admin/apps');
		return { overview: undefined };
	}
	try {
		return { overview: await overview };
	} catch (e) {
		loadFailed(e);
	}
};
