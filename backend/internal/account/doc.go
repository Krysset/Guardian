// Package account holds the rules about accounts that the sign-in pages (package web) and the API (package
// api) share, so each is written once and both follow it: usernames and passwords and sign-up, the second
// factor (checking codes and keys, setting them up, recovery codes), confirming it's you again, email
// confirmation, requests for access to apps, notifications and their summaries, and what an app is told it
// will see. It renders nothing: web turns these into pages, api into JSON.
//
// Changes go through package store; those that change who may sign in or do what pass their audit entry to
// it (store.AuditEvent), so both commit together.
package account
