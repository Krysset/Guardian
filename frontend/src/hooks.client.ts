// Errors that are not the API's (a bug in a page, a browser that refuses something): never SvelteKit's bare
// "Internal Error". The console keeps the details for whoever debugs it. Errors from the API (thrown with
// error() in loadFailed) and SvelteKit's own (a 404) keep their words.
import type { HandleClientError } from '@sveltejs/kit/hooks';

export const handleError: HandleClientError = ({ kind, error }) => {
	if (kind !== 'unknown') return;
	console.error(error);
	return { message: 'Something went wrong on this page. Try again.' };
};
