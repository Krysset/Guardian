import { api, loadFailed } from '#lib/api/client.ts';
import type { PageLoad } from './$types';

// AC10 needs the requests the user decides (with the groups they may approve each into), their own requests,
// and the apps they may ask for.
export const load: PageLoad = async ({ fetch }) => {
	try {
		const [toDecide, mine] = await Promise.all([api.get('/access-requests', {}, fetch), api.get('/me/access-requests', {}, fetch)]);
		return { toDecide: toDecide.items, mine };
	} catch (e) {
		loadFailed(e);
	}
};
