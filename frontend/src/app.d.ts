// See https://svelte.dev/docs/kit/types#app.d.ts
// for information about these interfaces
declare global {
	namespace App {
		interface Error {
			message: string;
			/** The failed request's trace id, for an administrator to find it in Guardian's logs. */
			reference?: string;
		}
		// interface Locals {}
		// interface PageData {}
		interface PageState {
			/** A one-time confirmation shown under the page's title after a create, delete or restore. */
			flash?: string;
		}
		// interface Platform {}
	}
}

export {};
