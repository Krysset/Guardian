import { site } from '#lib/site.svelte.ts';
// The management UI's client for Guardian's API (/api/v1, described by docs/openapi.yaml). The types come
// from schema.d.ts, generated with `npm run api`; regenerate it whenever openapi.yaml changes.
//
// Every call shares three behaviours:
// - 401 (not signed in, or the session ended): while opening a page, the browser goes to the sign-in page and
//   comes back to that page. For a change, the page stays (with what was typed): a dialog offers to sign in
//   again in a new tab, and the change can then be sent again.
// - 403 mfa_required (an administrator's or owner's rights, from a session without two-factor): the browser
//   goes to /mfa/stepup, which asks for a code and comes back here.
// - 403 reauth_required (a protected change): the "Confirm it's you" dialog (AC8) opens; once the user
//   confirms, the call is sent again. Cancelling rejects with ApiError code "cancelled".
// - Any other failure rejects with an ApiError carrying the API's error code, message (for people), detail
//   (for developers) and the request's trace id; messageOf in format.ts turns it into what to show.

import { error } from '@sveltejs/kit';
import { navigating } from '$app/state';
import { askConfirm } from '#lib/confirm.svelte.ts';
import type { paths } from './schema.d.ts';
import { confirmIdentity } from '#lib/reauth.svelte.ts';
import { messageOf } from '#lib/format.ts';

type Method = 'get' | 'post' | 'put' | 'patch' | 'delete';
type PathsWith<M extends Method> = {
	[P in keyof paths]: paths[P] extends Record<M, infer O> ? (O extends undefined | never ? never : P) : never;
}[keyof paths];
type Op<P extends keyof paths, M extends Method> = NonNullable<paths[P][M & keyof paths[P]]>;

type JSONContent<T> = T extends { content: { 'application/json': infer B } } ? B : never;
type BodyOf<O> = O extends { requestBody: infer R } ? JSONContent<R> : O extends { requestBody?: infer R } ? JSONContent<NonNullable<R>> : never;
type ResultOf<O> = O extends { responses: infer R }
	? R extends { 200: infer S }
		? JSONContent<S>
		: R extends { 201: infer S }
			? JSONContent<S>
			: R extends { 202: infer S }
				? JSONContent<S>
				: void
	: never;
type PathParams<O> = O extends { parameters: { path: infer P } } ? (P extends undefined | never ? never : P) : never;
type QueryParams<O> = O extends { parameters: { query?: infer Q } } ? Q : never;

export type Options<O> = {
	path?: PathParams<O>;
	query?: QueryParams<O>;
	body?: BodyOf<O>;
	/** A file sent as the request body itself (an image upload), with its own type. */
	file?: Blob;
	/** What the change is, for the "Confirm it's you" dialog: "change your email address". */
	reason?: string;
	/** Aborts the request (a newer search replaced it); it then rejects as cancelled. */
	signal?: AbortSignal;
};

/** A failed API call. code is the API's error code (reauth_required, last_admin, ...) or "cancelled";
 *  detail says what exactly was wrong (for developers); traceId is the reference for Guardian's logs. */
export class ApiError extends Error {
	constructor(
		readonly status: number,
		readonly code: string,
		message: string,
		readonly detail = '',
		readonly traceId = ''
	) {
		super(message);
	}
}

/** The person closed the "Confirm it's you" dialog: nothing went wrong, so nothing is shown. */
export function isCancelled(e: unknown): boolean {
	return e instanceof ApiError && e.code === 'cancelled';
}

const base = '/api/v1';

function url(template: string, path?: Record<string, unknown>, query?: Record<string, unknown>): string {
	let p = template.replace(/\{(\w+)\}/g, (_, name: string) => {
		const v = path?.[name];
		if (v === undefined) throw new Error(`missing path parameter ${name} for ${template}`);
		return encodeURIComponent(String(v));
	});
	if (query) {
		const q = new URLSearchParams();
		for (const [k, v] of Object.entries(query)) {
			if (v !== undefined && v !== null && v !== '') q.set(k, String(v));
		}
		const s = q.toString();
		if (s) p += '?' + s;
	}
	return base + p;
}

/** Sends the browser to a sign-in page that brings it back: to the page being opened, if one is, else to the
 *  current page. The promise never settles: the page is being left, so nothing renders an error meanwhile. */
function leaveFor(path: string, extra = ''): Promise<never> {
	const to = navigating.to?.url ?? location;
	location.assign(path + '?return_to=' + encodeURIComponent(to.pathname + to.search) + extra);
	return new Promise(() => {});
}

/** The session ended. Opening a page: sign in again and come back to it. Making a change: keep the page and
 *  what was typed, offer to sign in again in another tab, and fail this attempt so it can be sent again. */
async function signedOut(method: Method): Promise<never> {
	if (method === 'get') return leaveFor('/login', '&reason=expired');
	const open = await askConfirm({
		title: 'You were signed out',
		message: 'Your change is not saved. Sign in again in a new tab, then come back here and try again. What you typed stays on this page.',
		confirm: 'Sign in in a new tab'
	});
	if (open) window.open('/login?reason=expired', '_blank', 'noopener');
	throw new ApiError(401, 'signed_out', 'You were signed out. Sign in again in another tab, then try again.');
}

async function send(method: Method, template: string, opts: Options<unknown>, fetcher: typeof fetch): Promise<unknown> {
	const init: RequestInit = {
		method: method.toUpperCase(),
		headers: { Accept: 'application/json' },
		credentials: 'same-origin',
		signal: opts.signal
	};
	if (opts.body !== undefined) {
		init.headers = { ...init.headers, 'Content-Type': 'application/json' };
		init.body = JSON.stringify(opts.body);
	} else if (opts.file !== undefined) {
		init.headers = { ...init.headers, 'Content-Type': opts.file.type || 'application/octet-stream' };
		init.body = opts.file;
	}
	const target = url(template, opts.path as unknown as Record<string, unknown>, opts.query as unknown as Record<string, unknown>);

	for (let attempt = 0; ; attempt++) {
		let res: Response;
		try {
			res = await fetcher(target, init);
		} catch (e) {
			if (opts.signal?.aborted || (e instanceof DOMException && e.name === 'AbortError')) throw new ApiError(0, 'cancelled', 'Cancelled');
			throw new ApiError(0, 'network', `${site.title} can't be reached. Check your connection and try again.`);
		}
		if (res.ok) {
			if (res.status === 204) return undefined;
			const traceId = res.headers.get('X-Trace-Id') ?? '';
			// Only Guardian's own JSON is an answer: a proxy's or portal's page in its place, or an answer cut
			// off, is a failure with a message, not data the page would trip over.
			const unreadable = () => new ApiError(502, 'bad_response', `${site.title} sent an answer this page could not read. Try again.`, '', traceId);
			if (!(res.headers.get('Content-Type') ?? '').includes('application/json')) throw unreadable();
			try {
				return await res.json();
			} catch (e) {
				if (opts.signal?.aborted) throw new ApiError(0, 'cancelled', 'Cancelled');
				throw unreadable();
			}
		}
		let code = 'server_error';
		let message = 'Something went wrong. Try again.';
		let detail = '';
		let traceId = res.headers.get('X-Trace-Id') ?? '';
		try {
			const e = (await res.json()) as { error?: string; message?: string; detail?: string; trace_id?: string };
			code = e.error ?? code;
			message = e.message ?? message;
			detail = e.detail ?? '';
			traceId = e.trace_id || traceId;
		} catch {
			// not a JSON error (a proxy's page, say): keep the generic message
		}
		if (res.status === 401) return signedOut(method);
		if (res.status === 403 && code === 'mfa_required') return leaveFor('/mfa/stepup');
		if (res.status === 403 && code === 'reauth_required' && attempt === 0) {
			if (await confirmIdentity(opts.reason ?? 'make this change')) continue;
			throw new ApiError(403, 'cancelled', 'Cancelled');
		}
		throw new ApiError(res.status, code, message, detail, traceId);
	}
}

function caller<M extends Method>(method: M) {
	return <P extends PathsWith<M>>(path: P, opts: Options<Op<P, M>> = {}, fetcher: typeof fetch = fetch) =>
		send(method, path as string, opts as Options<unknown>, fetcher) as Promise<ResultOf<Op<P, M>>>;
}

/** Typed calls: api.get('/me'), api.patch('/me', { body: { display_name: 'Link' } }). */
export const api = {
	get: caller('get'),
	post: caller('post'),
	put: caller('put'),
	patch: caller('patch'),
	delete: caller('delete')
};

/** The JSON shape of a schema in openapi.yaml: Schema<'Me'>. */
export type Schema<N extends keyof import('./schema.d.ts').components['schemas']> =
	import('./schema.d.ts').components['schemas'][N];

/** Turns a failed call in a load function into SvelteKit's error page, with the reference of a server error. */
export function loadFailed(e: unknown): never {
	if (e instanceof ApiError) {
		error(e.status || 500, { message: e.status >= 500 ? e.message : messageOf(e), reference: e.status >= 500 ? e.traceId : undefined });
	}
	throw e;
}
