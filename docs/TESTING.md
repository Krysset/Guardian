# Testing Guardian

> **Status (2026-12-17):** 400 tests, all passing with `-race -shuffle=on` against PostgreSQL 16 and Go 1.27, none skipped; earlier also with
> `-shuffle=on -count=3`. Every requirement that is done has at least one test (generated table below). The whole
> suite takes about 30 seconds with `-race`.
> When something fails, read the message first: it may be a bug in the test, not in Guardian.

## Running

Unit tests need nothing:

```
go mod download
go test ./...        # database tests skip themselves
```

Database and end-to-end tests need a PostgreSQL database **dedicated to testing**. They truncate every table, so
they refuse to run unless the database name ends in `_test` and you opt in explicitly:

```
createdb guardian_test
export GUARDIAN_TEST_DB=1 DB_HOST=localhost DB_PORT=5432 DB_USER=postgres DB_PASSWORD=... DB_NAME=guardian_test
go test -race -count=1 ./...
```

Each test process takes a Postgres advisory lock, so packages can run in parallel without `-p 1`. A test's
reported time therefore includes waiting for that lock: measure one package alone before calling a test slow.
The end-to-end tests hash passwords with 1 MiB instead of 64 MiB (`auth.UseCheapHashesInTests`), since
hundreds of hashes under the race detector were most of their run; `internal/auth` keeps the real parameters.
CI: `.github/workflows/backend.yml` (at the repository root) runs everything against a Postgres service container and builds the image.

The management UI (`frontend/`) has no automated tests in the repository (the owner's choice, 2026-11-21):
`npm run check` type-checks it against the API types generated from `docs/openapi.yaml`, and each change is
checked in a real browser (Playwright, at desktop and phone width) before it is handed over. Its requirements
count as covered by the API and end-to-end tests of the same behaviour.

### The OpenID Foundation conformance suite

`.github/workflows/conformance.yml` runs the suite (`SUITE_TAG`, pinned) against a Guardian built from the
commit, with the plans a certification would use: OIDC Basic, Config and Form Post Basic (discovery, static
clients), RP-initiated logout and back-channel logout. It runs on every release tag (the release waits for
it), on Mondays on main, and by hand from the Actions tab; the results are kept as the run's artifact. A push
whose newest commit message contains `[conformance]` runs it on any branch, and only it: the backend,
frontend and chart jobs skip that push (a tag never skips them).

- The suite's own images run beside Guardian in one Compose project (`conformance/docker-compose.yml`), with
  Guardian at `https://guardian.test` behind a TLS proxy. `conformance/certs.sh` makes a throwaway authority
  that signs Guardian's certificate and one for the suite's address, which Guardian trusts so its
  back-channel logouts reach the suite.
- `backend/tools/conformance` makes the test account and two apps with secrets (without PKCE, which the
  suite's OIDC plans never send, M10), and writes the suite's configuration: the client secrets, and the
  browser steps that fill Guardian's sign-in page, confirm its sign-out page, and capture the pages the
  suite asks to see (the broken-link page, the sign-in page again for `prompt=login` and `max_age`).
- `conformance/expected-failures.json` and `expected-skips.json` list what is accepted, each with its reason.
  The run fails on anything else, and also on an entry that no longer happens, so the lists stay current.
  `--verbose` prints a ready entry for each new failure; add one only with a reason that holds for a
  certification too.

Locally: the same commands as the workflow, with Docker; the suite's page is then at
`https://localhost.emobix.co.uk:8443/` (that name points at 127.0.0.1).

## Layers

| Layer | Where | Needs DB | What it proves |
|---|---|---|---|
| Unit | `internal/config`, `internal/auth`, `internal/server`, `internal/httpx`, `internal/web`, `internal/oidc`, `internal/internalapi`, `internal/backup` (file format), `cmd/guardian` (backup command line), and request validation in `internal/api` | no | argon2 hashing and malformed-hash rejection, key encryption, JWT signing and forgery rejection (alg none, wrong key, unknown kid), PKCE (RFC 7636 vector), client IP and trusted-proxy handling, open-redirect guards, CSRF and Origin checks, claim release per scope, every sign-in page rendering with escaping, security headers and no inline styles or scripts, static files and their caching, request validation (unknown fields refused, one error shape), metrics labelling, discovery document, `docs/openapi.yaml` matching the router route for route, the backup file's checksum catching truncation and damage |
| Database | `internal/store/*_test.go` | yes | migrations through goose (recorded once, safe when replicas start together), the schema script (idempotent, never overwrites edits, safe under concurrent startup), groups (membership and expiry, app links, the access rule, owners, single-app groups, the last-administrator rule also under concurrency), session idle and absolute timeouts, immediate revocation, single-use codes (also under concurrency), stable refresh tokens (bound to their app and session, safe under parallel use), the machine API's visibility rules, account administration (disabling, admin-set passwords, search and paging), app edits and secret rotation, the audit log, rate-limit counters, client secrets, cleanup job, the counts behind /metrics; in `internal/backup`, backup and restore against a real database |
| End to end | `e2e/*_test.go` | yes | the real public and internal routers over HTTP: the sign-in pages driven like a browser without JavaScript (sign-up, sign-in by username or email, temporary passwords, switching account, Home, error pages), SSO, signed access tokens, stable refresh tokens and their re-checks, session timeouts, revocation, logout everywhere, back-channel logout delivery, consent, rate limits, CSRF, the `/api/v1` admin and self-service routes, metrics (what they count, and that nothing about a person reaches a label), signing per app (RS256 or ES256); the sample app (`sampleapp/`, below) against Guardian; and after the run, that the server logged no email or IP address |
| Sample app | `sampleapp/`, driven by `e2e/sampleapp_test.go` | yes (through the e2e tests) | that an app written from `docs/INTEGRATION.md` alone works with Guardian: sign-in, groups to permissions, its own API checking access tokens, refresh (and Guardian being unreachable), back-channel logout, two-factor for one action, sign-out. Its own test checks that it imports nothing of Guardian's |

## Requirements and their tests

Every requirement in `docs/USERS.md` that is done is named by at least one test, in the test's doc comment
(`Covers: V1, U3`). `TestEveryDoneRequirementHasATest` (`backend/requirements_test.go`) fails when one is not,
or when a test names an id that is not a requirement, and generates this table. Regenerate it with
`UPDATE_REQUIREMENTS=1 go test -run TestEveryDoneRequirementHasATest .` in `backend`.

<!-- requirements:start (generated by backend/requirements_test.go; do not edit by hand) -->

| Id | Status | Tests |
|---|---|---|
| V1 | done | `TestE2ESignInWithEmailAddress`, `TestE2ESignInsPerAccountAreLimited`, `TestE2ESingleSignOnAndLogoutEverywhere`, `TestLoginPageStructure` |
| V2 | done | `TestClientIPBelievesOnlyTrustedProxies`, `TestE2EAbuseProtection`, `TestE2EAnswersAndCountersKeepPersonalDataIn`, `TestE2EGuessingFromManyAddressesMakesTheAccountAskForAPuzzle`, `TestE2EIPv6AddressesCountPerBlock`, `TestE2ELoginThrottlingAndNoUserEnumeration`, `TestE2ERefusedSignInsAreCheapAndTellNothing`, `TestLimitAddressGroupsIPv6PerBlock`, `TestLoginAttemptsAreCountedTogether` |
| V3 | done | `TestCommonPasswordsAreRecognised`, `TestE2EAbuseProtection`, `TestE2EAnAddressGetsFewConfirmationEmails`, `TestE2ECommonPasswordsAreRefused`, `TestE2EEmailOffAndEmailRequired`, `TestE2ESignUpEndsTheBrowsersOldSession`, `TestE2ESignUpIsOpenButRateLimited`, `TestE2ESignUpPageCreatesAnAccountAndSignsItIn`, `TestE2ESignUpValidation`, `TestE2ESignUpWithAnEmailWaitsForItsConfirmation`, `TestPurgedSignUpsLeaveNoPersonalDataInTheAuditLog`, `TestSignupPageStructure` |
| V4 | done | `TestE2EAuthorizeRequestValidation`, `TestE2EBodiesAreLimited`, `TestE2ECSRFProtections`, `TestE2EEveryFormRefusesAPostWithoutItsToken`, `TestE2EPagesRoutingAndStaticFiles`, `TestErrorPagesNeverShowDetails` |
| V5 | done | `TestE2EAResetFormWithoutALiveLinkHashesNothing`, `TestE2EAResetLinkGivesAPasskeyBack`, `TestE2EPasswordResetByEmail`, `TestE2EPasswordResetIsLimitedPerNetwork`, `TestE2EResetLinksAndTheLastFactor`, `TestE2EResetLinksEndWhenTheAccountChanges` |
| V6 | done | `TestE2EAConfirmationLinkOpenedElsewhereDoesNotSignIn`, `TestE2ESignUpWithAnEmailWaitsForItsConfirmation`, `TestE2ETheFirstAccountToConfirmAnAddressGetsIt` |
| V7 | done | `TestE2EGuessingCodesIsCappedAndTheOwnerIsTold`, `TestE2ESecurityKeyIsASecondFactor`, `TestE2ETwoFactorAttemptsAreLimitedAndCanBeCancelled`, `TestE2ETwoFactorThroughTheAPIAndAtSignIn` |
| V8 | done | `TestE2EPasskeyOfARemovedKeyIsRefused`, `TestE2EPasskeySignsInWithoutAPassword` |
| V9 | done | `TestE2EGuessingFromManyAddressesMakesTheAccountAskForAPuzzle`, `TestE2EProofOfWorkOnTheFormsBotsLike` |
| U1 | done | `TestConsentPageListsScopesAndEscapesHiddenRequest`, `TestE2EAConsentPostIsCheckedAgain`, `TestE2EConsentFlowForThirdPartyApps`, `TestE2EConsentIsNotReplacedWhenTheEarlierOneCannotBeRead`, `TestE2ETheSignInPageNamesTheApp` |
| U2 | done | `TestE2EAppAccessRuleDecidesWhoMaySignIn` |
| U3 | done | `TestE2EAnAdminSetPasswordEndsSessionsAndMustBeChanged`, `TestE2ETemporaryPasswordMustBeReplacedBeforeSignIn`, `TestE2ETheNewPasswordComesBeforeTheTwoFactorSetup` |
| U4 | done | `TestE2EAWrongPasswordKeepsTheQRCode`, `TestE2EAdministratorsAndOwnersMustUseTwoFactor`, `TestE2EAppsThatRequireTwoFactor`, `TestE2ERequiredSetupWithASecurityKey`, `TestE2ETheNewPasswordComesBeforeTheTwoFactorSetup` |
| U5 | done | `TestE2ERPInitiatedLogout`, `TestE2ERefreshFollowsTheAppAndConsent`, `TestE2ESingleSignOnAndLogoutEverywhere` |
| U6 | done | `TestE2ESignOutToSwitchAccountContinuesTheSignIn`, `TestSignedInPageOffersLogoutForm` |
| U7 | done | `TestE2EAccountSelfServiceAPI`, `TestE2EProfilePicturesAreHostedByGuardian`, `TestE2EUploadsAreLimited`, `TestE2EUserTextInEmailsIsPlain`, `TestImagesAreLimitedByTheMemoryTheyTake`, `TestProfileChangesAreValidated`, `TestUploadsAreReencoded` |
| U8 | done | `TestE2EChangingYourUsername` |
| U9 | done | `TestAnAddressIsAlwaysAConfirmedOne`, `TestE2EChangingTheEmailAddress`, `TestE2EMyEmailAddress` |
| U10 | done (the current password is replaced by "Confirm it's you", U16) | `TestE2EAccountSelfServiceAPI`, `TestE2ECommonPasswordsAreRefused`, `TestPasswordChangesEndTheRightSessions` |
| U11 | done | `TestE2EFactorsChangeOnlyFromATwoFactorSession`, `TestE2EKeysConfirmItsYouAndFollowTheRemovalRules`, `TestE2EPasskeyOfARemovedKeyIsRefused`, `TestE2EPasskeySignsInWithoutAPassword`, `TestE2EResetLinksAndTheLastFactor`, `TestE2ETwoFactorThroughTheAPIAndAtSignIn`, `TestSecurityKeysAreUniqueAndTheLastFactorIsKept` |
| U12 | done | `TestDescribeUserAgent`, `TestE2EMySessions` |
| U13 | done | `TestE2EHomeAndConnectedApps`, `TestE2EUserinfoChecksLiveAccess` |
| U14 | done | `TestE2EAnswersAndCountersKeepPersonalDataIn`, `TestE2EDownloadMyData` |
| U15 | done | `TestE2EDeletingYourOwnAccountAndRestoringIt`, `TestE2ETheLastAdministratorCannotDeleteItself` |
| U16 | done | `TestE2EAdminActionsThatTakeOverAccountsNeedARecentSignIn`, `TestE2EConfirmingItsYouIsNotASignIn`, `TestE2EEveryAPIRouteRefusesWhoMayNotUseIt`, `TestE2EFactorsChangeOnlyFromATwoFactorSession`, `TestE2EKeysConfirmItsYouAndFollowTheRemovalRules`, `TestE2EProtectedChangesNeedARecentSignIn`, `TestE2EReauthIsLimited`, `TestStepUpMovesNoTimes` |
| U17 | done | `TestE2EAdministratorsResetTwoFactor`, `TestE2EChangingTheEmailAddress`, `TestE2EPasswordResetByEmail`, `TestE2ETwoFactorThroughTheAPIAndAtSignIn` |
| U18 | done | `TestAccountGroupsListsActiveMemberships`, `TestE2EMyGroupsAndAddingMembersByLogin` |
| U19 | done | `TestE2EHomeListsTheAppsTheAccountMayUse` |
| U20 | done | `TestE2EHomeAndConnectedApps`, `TestE2EHomeListsTheAppsTheAccountMayUse` |
| U21 | done | `TestE2ENotificationsComeAsEachAccountChose`, `TestRequestsLeftWaitingAreBroughtToAdministratorsOnce`, `TestSharedWorkRunsOnOneReplicaAtATime`, `TestSummarySlotIsTheLatestChosenHourInTheAccountsZone` |
| U22 | done | `TestE2EAResetLinkGivesAPasskeyBack`, `TestE2EAnAccountCanSignInWithPasskeysOnly` |
| U23 | done | `TestE2EASignInFromANewBrowserIsEmailed`, `TestE2EGuessingCodesIsCappedAndTheOwnerIsTold` |
| O1 | done | `TestE2EGroupAndAppRoutesRefuseThoseWithoutRightsOverThem`, `TestE2EMyGroupsAndAddingMembersByLogin`, `TestE2EOwnersAndAdminsAreAskedFirst`, `TestGroupOwnersAreTheMembersOfTheOwnerGroup` |
| O2 | done | `TestE2EGroupAndAppRoutesRefuseThoseWithoutRightsOverThem`, `TestE2EGroupOwnersManageOnlyTheMembersOfTheirGroups`, `TestE2EMyGroupsAndAddingMembersByLogin`, `TestExpiredMembershipsDoNotCount` |
| O3 | done | `TestE2EAccessRequestsDoNotSkipARecentSignIn`, `TestE2EGroupAndAppRoutesRefuseThoseWithoutRightsOverThem`, `TestE2EGroupOwnersManageOnlyTheMembersOfTheirGroups`, `TestE2EMyGroupsAndAddingMembersByLogin`, `TestE2EOwnersAndAdminsAreAskedFirst`, `TestE2EOwnersCannotTestAddressesWithoutLimit`, `TestEveryRouteHasItsPermissionCheck` |
| O4 | done | `TestE2EAdministratorsAndOwnersMustUseTwoFactor`, `TestE2ERolesNeedNoTwoFactorWhenTheOperatorTurnsItOff` |
| O5 | done | `TestE2EMyGroupsAndAddingMembersByLogin` |
| A15 | done | `TestE2EAdminsEditAppsAndRotateSecrets`, `TestE2EAppAdminsManageTheirOwnApps`, `TestE2EAppRegistrationAPI`, `TestE2EEveryAPIRouteRefusesWhoMayNotUseIt`, `TestE2EGroupAndAppRoutesRefuseThoseWithoutRightsOverThem` |
| A17 | done | `TestAppUpdatesAndSecretRotation`, `TestE2EAdminsEditAppsAndRotateSecrets`, `TestE2EAppAdminsManageTheirOwnApps`, `TestE2EAppLogosAreHostedByGuardian`, `TestE2EChangesThatHandOutRightsNeedARecentSignIn`, `TestE2EScopesAndAppActivity`, `TestE2EUploadsAreLimited`, `TestImagesAreLimitedByTheMemoryTheyTake`, `TestUploadsAreReencoded` |
| A18 | done | `TestE2EAppAccessRuleDecidesWhoMaySignIn`, `TestE2EAppAdminsManageTheirOwnApps`, `TestE2EGroupAndAppRoutesRefuseThoseWithoutRightsOverThem`, `TestE2EMachineAPIShowsAnAppOnlyItsOwnGroupsAndUsers`, `TestE2EOnlyAdministratorsLinkGroupsToAnAppWithMemberDetails` |
| A19 | done | `TestAppUpdatesAndSecretRotation`, `TestE2EAdminsEditAppsAndRotateSecrets`, `TestE2EAppAdminsManageTheirOwnApps`, `TestE2EChangesThatHandOutRightsNeedARecentSignIn`, `TestE2EGroupAndAppRoutesRefuseThoseWithoutRightsOverThem` |
| A20 | done | `TestE2EAppAdminsManageTheirOwnApps`, `TestE2EDisablingAnAppStopsItsRefreshesAndLogins` |
| A21 | done | `TestE2EAppRegistrationAPI`, `TestE2EDiscoveryAndJWKS` |
| A22 | done | `TestAuditEntriesAndOrphanedSingleAppGroupsGoAfterRetention`, `TestAuditLogFiltersAndPages`, `TestE2EAppAdminsManageTheirOwnApps`, `TestE2EAuditLogAPI`, `TestE2EAuditLogNamesAndUsernameFilter`, `TestE2EScopesAndAppActivity`, `TestEveryRouteHasItsPermissionCheck` |
| A35 | done | `TestARightsChangeCommitsWithItsAuditEntry`, `TestARightsChangeIsNotMadeWithoutItsAuditEntry` |
| A24 | done | `TestE2EAStepUpCanBeLeftWithoutSigningOut`, `TestE2EAdministratorsAndOwnersMustUseTwoFactor`, `TestE2EAppAdminsMustUseTwoFactor`, `TestE2ERequiredSetupWithASecurityKey`, `TestE2ERolesNeedNoTwoFactorWhenTheOperatorTurnsItOff`, `TestE2EStepUpForTheManagementUI` |
| A1 | done | `TestE2EAccountsWaitingForConfirmationCanBeListed`, `TestE2EAdminAccountsPagesFiltersAndActivity`, `TestE2EAdminsListCreateAndEditAccounts`, `TestE2EEveryAPIRouteRefusesWhoMayNotUseIt`, `TestListingAccountsSearchesAndPages` |
| A2 | done | `TestAccountGroupsListsActiveMemberships`, `TestE2EAdminAccountsPagesFiltersAndActivity` |
| A3 | done | `TestE2EAdminsListCreateAndEditAccounts`, `TestE2ECommonPasswordsAreRefused` |
| A4 | done | `TestAccountUpdatesChangeOnlyWhatIsGiven`, `TestE2EAdminsListCreateAndEditAccounts`, `TestE2EProfilePicturesAreHostedByGuardian` |
| A5 | done | `TestDisablingAnAccountEndsItsSessionsAndSparesTheLastAdmin`, `TestE2EDisablingAnAccountLocksItOutAndEnablingLetsItBackIn`, `TestE2ETheLastAdministratorIsProtected` |
| A6 | done | `TestE2EAnAdminSetPasswordEndsSessionsAndMustBeChanged`, `TestE2EResetLinksEndWhenTheAccountChanges`, `TestE2ETemporaryPasswordMustBeReplacedBeforeSignIn`, `TestE2ETemporaryPasswordsBlockTheAPI` |
| A7 | done | `TestDeletedAccountsAreErasedAfterTheGracePeriod`, `TestDeletingAnAccountDropsNotificationsThatNameIt`, `TestE2EADeletedAccountAlwaysHasAnEraseDate`, `TestE2EAdminActionsThatTakeOverAccountsNeedARecentSignIn`, `TestE2EAdminDeletionLocksTheUserOutImmediately`, `TestE2EErasingAnAccountNow`, `TestE2EProfilePicturesAreHostedByGuardian`, `TestEndedSessionsAreRemovedThirtyDaysLater` |
| A8 | done | `TestE2EDeletingYourOwnAccountAndRestoringIt`, `TestE2EOwnersAndAdminsAreAskedFirst` |
| A9 | done | `TestE2EAdministratorsResetTwoFactor`, `TestE2EAnAccountCanSignInWithPasskeysOnly`, `TestE2EResetLinksEndWhenTheAccountChanges` |
| A10 | done | `TestE2EAdminAccountsPagesFiltersAndActivity` |
| A11 | done | `TestE2EEveryAPIRouteRefusesWhoMayNotUseIt`, `TestE2EGroupAndAppAPIsAreForAdministrators` |
| A12 | done | `TestBuiltInGroupsAreProtected`, `TestDeletingAGroupRemovesItsMembershipsAndAppLinks`, `TestE2EGroupAndAppAPIsAreForAdministrators`, `TestE2EGroupsEveryoneJoinsCannotHoldRights`, `TestEveryRouteHasItsPermissionCheck`, `TestGroupKeysAreUniqueAndOwnersMustBeOtherGroups` |
| A13 | done | `TestE2EChangesThatHandOutRightsNeedARecentSignIn`, `TestE2EGroupAndAppAPIsAreForAdministrators`, `TestExpiredMembershipsDoNotCount` |
| A14 | done | `TestE2EAnOwnerGroupAtCreationNeedsAConfirmation`, `TestE2EGroupsEveryoneJoinsCannotHoldRights`, `TestGroupKeysAreUniqueAndOwnersMustBeOtherGroups`, `TestGroupOwnersAreTheMembersOfTheOwnerGroup` |
| A26 | done | `TestE2EHiddenGroups` |
| A27 | done | `TestAuditEntriesAndOrphanedSingleAppGroupsGoAfterRetention`, `TestE2ESingleAppGroupsThroughTheAPI`, `TestSingleAppGroupsAreBoundToOneAppForGood` |
| A29 | done | `TestE2ECopyingAGroup` |
| A16 | done | `TestE2EAppRegistrationAPI`, `TestE2EChangesThatHandOutRightsNeedARecentSignIn` |
| A25 | done | `TestE2EDeletingAnAppRemovesEverythingItHeld` |
| A30 | done | `TestE2EAppsChooseTheirSigningAlgorithm`, `TestE2EPostQuantumTokens`, `TestEachAlgorithmRotatesOnItsOwn` |
| A31 | done | `TestE2EAnAppAsksForTwoFactorForOneSignIn`, `TestE2ESampleAppAsksForTwoFactorBeforeDeletingEverything` |
| A32 | done | `TestE2EAppAdminsManageTheirOwnApps` |
| A33 | done | `TestAccessDecidersAreTheOwnersOfTheAppsGroups`, `TestE2EAccessRequestsDoNotSkipARecentSignIn`, `TestE2EAskingForAccessToAnApp`, `TestE2EOwnersAreNotAskedToJoinTheirOwnGroup`, `TestE2EUserTextInEmailsIsPlain`, `TestRequestsLeftWaitingAreBroughtToAdministratorsOnce` |
| A34 | done | `TestE2EDefaultGroups`, `TestE2EGroupsEveryoneJoinsCannotHoldRights` |
| A23 | done | `TestE2EAdminOverviewCountsWithoutNamingAnyone`, `TestE2ETheLastAdministratorIsProtected` |
| A28 | done | `TestE2EAdminOverviewCountsWithoutNamingAnyone` |
| P1 | done | `TestMigrateSurvivesConcurrentStartups`, `TestMigrationsAreRecordedAndRunOnce` |
| P2 | done | `TestARestoreRefusesABackupNotSignedByTheKeyring`, `TestBackupCommandLine`, `TestBackupRestoresIntoAFreshInstallationExactly`, `TestBackupToAPostQuantumKey`, `TestBackupToAnS3Store`, `TestBackupWithoutAuditLogAndDryRun`, `TestDeletionLogsMustBeSigned`, `TestPruneBackupsKeepsTheNewestWithTheirDeletionLogs`, `TestRenamedBackupsAreNotTheNewest`, `TestRestoreAppliesANewerDeletionLog`, `TestRestoreKeepsAnAdministrator`, `TestScheduledBackupsWriteAndPrune`, `TestSplitDeletionsSeparatesTheLogFromTheBackup` |
| P3 | done | `TestCommandsCheckTheKeyringFirst`, `TestE2EPostQuantumTokens`, `TestEachAlgorithmRotatesOnItsOwn`, `TestKeyAndTwoFactorCommandsRunEndToEnd`, `TestKeyringRotationReencryptsEverything`, `TestKeysCommandLine`, `TestKeysFollowARotation`, `TestPostQuantumKeyExchange`, `TestPostQuantumTLSSetting`, `TestSigningKeysMoveThroughTheirStages` |
| P4 | done | `TestKeyAndTwoFactorCommandsRunEndToEnd`, `TestKeysCommandLine`, `TestResettingEveryAuthenticatorAppKeepsSecurityKeys` |
| P5 | done | `TestE2EAnAccountCanSignInWithPasskeysOnly`, `TestE2EFirstAdminPasswordFollowsTheRule`, `TestSeededAdminHasNoPasswordUntilBootstrapped` |
| P6 | done | `TestCountsForMetrics`, `TestE2EInternalListenerProbesAndMetrics`, `TestE2EMetricsCountHowNotWho`, `TestEmailsAreCountedByStatusAndTraced`, `TestMetricsMiddlewareRecordsRoutePatternAndStatus`, `TestReadinessDoesNotFloodTheLog`, `TestReadinessFollowsTheDatabaseAndShutdown` |
| P7 | done | `TestTheRunbookRecoversALockedOutAdministrator` |
| P8 | done | `TestAppsCommandLine`, `TestAppsCreateRegistersTheAppWithItsGroups` |
| P9 | done | `TestBackchannelLogoutCarriesTheTrace`, `TestCatalogue`, `TestE2EADatabaseFailureIsNotTheAppsFault`, `TestE2EErrorsCarryTheRequestsTraceID`, `TestEmailsAreCountedByStatusAndTraced`, `TestEveryRequestHasATraceID`, `TestLogHandlerAddsTheTrace`, `TestPanicsAfterTheAnswerStartedCutTheConnection`, `TestPanicsAreServerErrors`, `TestProblems`, `TestReadinessDoesNotFloodTheLog`, `TestServerErrorsAreLoggedWithTheirTraceID`, `TestTraceparent` |
| P10 | done | `TestE2ERolesNeedNoTwoFactorWhenTheOperatorTurnsItOff`, `TestRoleMFAIsOnUnlessTurnedOff` |
| P11 | done | `TestColourAndTitleSettingsAreChecked`, `TestE2ETheLookComesFromTheThemeSettings`, `TestEveryColourIsWorkedOutFromTheSettings`, `TestLogoAndFaviconAreChecked`, `TestOnlyWhatIsSetIsReplaced`, `TestTheBackgroundComesInSeveralWidths`, `TestTheDefaultsAreTheStylesheetsColours`, `TestThemeSettings`, `TestWorkedOutColoursStayReadable` |
| P12 | done | `TestAWarningWhenTheDatabaseRoleIsASuperuser`, `TestGuardianKnowsWhetherItsRoleIsASuperuser` |
| P13 | done | `TestMigrationsRunAsTheirOwnRoleAndGuardianOnlyUsesRows` |
| P14 | done | `TestExtraEnvRefusesWhatTheChartSets`, `TestTheChartShowsGuardiansOwnDefaults` |
| P15 | done | `TestAQueryBehindAHeldLockFailsInsteadOfWaiting`, `TestE2EADatabaseErrorAtSignInIsNotAFailedSignIn`, `TestTheCleanUpHasItsOwnLimitAndSaysWhatItDid`, `TestTheRequestPoolHasTimeouts` |
| P16 | done | `TestAReadStopsWhenItsRequestIsCancelled`, `TestAWriteFinishesWhenItsRequestIsCancelled`, `TestAnAbandonedReadIsNotAServerError`, `TestE2EAFailedSignInCountsEvenWhenTheCallerHangsUp`, `TestFinishChangesKeepsChangesRunning` |
| M1 | done | `TestAnAppOnlySeesTheGroupsLinkedToIt`, `TestE2EACodeUsedTwiceRevokesWhatItGave`, `TestE2EAHandWrittenLoginAfterCannotSkipAFreshSignIn`, `TestE2EAnAlteredLogoutHintSendsNobodyAnywhere`, `TestE2EAuthorizationCodeAndPKCE`, `TestE2EAuthorizeRefusesWhatItDoesNotSupport`, `TestE2EConfirmingItsYouIsNotASignIn`, `TestE2EDiscoveryAndJWKS`, `TestE2EEachAppSeesOnlyItsOwnGroupsAndNoProfileInAccessTokens`, `TestE2EGroupChangesReachTheAppAtItsNextRefresh`, `TestE2ELoginAfterCountsOnlyForItsRequest`, `TestE2ELoginIssuesSignedAccessAndIDTokens`, `TestE2ERefreshFollowsTheAppAndConsent`, `TestE2ESampleAppSignsInAndMapsGroupsToPermissions`, `TestE2ESilentLogoutNeedsATokenOfThisSession`, `TestE2EStateAndNonceAreLimited`, `TestE2EUserinfoChecksLiveAccess` |
| M2 | done | `TestAnAppMayKnowItsGroupMembersAndItsUsersOnly`, `TestAnAppSeesOnlyItsLinkedGroupsAndTheirActiveMembers`, `TestE2EMachineAPIKeepsToConsent`, `TestE2EMachineAPIShowsAnAppOnlyItsOwnGroupsAndUsers`, `TestMachineAccessIsOnlyForAppsWithASecret` |
| M3 | done | `TestE2EACodeUsedTwiceRevokesWhatItGave`, `TestE2EALateCopyOfARotatedTokenStillEndsTheSignIn`, `TestE2ERotatingRefreshTokens`, `TestRotatingRefreshTokensAreOneRowPerSignIn` |
| M4 | done | `TestE2ENativeAppRedirectURIs`, `TestE2ENativeSignInsAreConfirmed`, `TestRedirectURIsFollowRFC8252` |
| M5 | done | `TestE2EAppsWithoutASecretRevokeTheirOwnTokens` |
| M6 | done | `TestCORSOriginsComeFromRedirectURIs`, `TestE2EBrowserAppsCallGuardianDirectly`, `TestPublicEndpointsAnswerPreflights` |
| M7 | done | `TestBackchannelLogoutCarriesTheTrace`, `TestBackchannelLogoutDoesNotFollowRedirects`, `TestBackchannelLogoutIsRetriedThenGivenUp`, `TestE2EBackChannelLogoutReachesEveryAddress`, `TestE2ESampleAppTakesBackchannelLogouts` |
| M8 | done | `TestE2EFormPostNeedsAWebRedirectURI`, `TestE2EFormPostResponseMode` |
| M9 | done | `TestE2EIntrospection` |
| M10 | done | `TestE2EASignInWithoutPKCENeedsANonce`, `TestE2EAnAppWithASecretMayGoWithoutPKCE` |
| M11 | done | `TestE2ELoginHint` |
| M12 | done | `TestE2EPromptCreate` |
| M13 | done | `TestE2ESampleAppAPIChecksAccessTokens`, `TestE2ESampleAppAsksForTwoFactorBeforeDeletingEverything`, `TestE2ESampleAppRefreshes`, `TestE2ESampleAppSignsInAndMapsGroupsToPermissions`, `TestE2ESampleAppSignsOutThroughGuardian`, `TestE2ESampleAppTakesBackchannelLogouts`, `TestTheSampleAppImportsNothingOfGuardians` |

<!-- requirements:end -->

## Properties and the tests that pin them down

What holds across requirements: security properties, behaviour under concurrency, operations.

| Requirement | Tests |
|---|---|
| Every form of the sign-in pages refuses a POST without its CSRF token, or with a wrong one, and changes nothing; new POST routes are found by walking the router, so a form added without a check fails the test | `TestE2EEveryFormRefusesAPostWithoutItsToken` |
| A consent answer is checked again: without a session, a garbled request, or a redirect URI altered in the form, nothing is granted and nobody is sent anywhere | `TestE2EAConsentPostIsCheckedAgain` |
| Password reset (asking for and using the link) is limited per network as well as per account | `TestE2EPasswordResetIsLimitedPerNetwork` |
| Back-channel logouts are retried with a new `jti` each time and then given up; redirects are never followed | `TestBackchannelLogoutIsRetriedThenGivenUp`, `TestBackchannelLogoutDoesNotFollowRedirects` |
| CORS answers only the origins of an app's redirect URIs (loopback on any port), and preflights only on the endpoints browser apps call | `TestCORSOriginsComeFromRedirectURIs`, `TestPublicEndpointsAnswerPreflights` |
| An app written from INTEGRATION.md alone works, and refuses what it must: forged, foreign, expired and ID tokens at its API, forged logout tokens, outsiders, a callback it did not start, a form without its CSRF token, deleting everything without two-factor | `TestE2ESampleAppSignsInAndMapsGroupsToPermissions`, `TestE2ESampleAppAPIChecksAccessTokens`, `TestE2ESampleAppRefreshes`, `TestE2ESampleAppTakesBackchannelLogouts`, `TestE2ESampleAppAsksForTwoFactorBeforeDeletingEverything`, `TestE2ESampleAppSignsOutThroughGuardian` |
| Errors come from one catalogue whose messages are sentences for people (no API fields or routes); every answer carries the request's trace id, which the logs, the API's errors, the error pages, OAuth errors, queued emails and back-channel logouts share; server errors and panics are logged once with cause, route and stack, never shown; a refusal is not logged | `TestCatalogue`, `TestProblems`, `TestEveryRequestHasATraceID`, `TestServerErrorsAreLoggedWithTheirTraceID`, `TestPanicsAreServerErrors`, `TestErrorPagesNeverShowDetails`, `TestE2EErrorsCarryTheRequestsTraceID`, `TestEmailsAreCountedByStatusAndTraced`, `TestBackchannelLogoutCarriesTheTrace` |
| Apps registered from a file get the API's defaults and checks, and a rerun with `--if-missing` changes nothing | `TestAppsCreateRegistersTheAppWithItsGroups` |
| Group changes reach an app at its next refresh, and at once with back-channel logout | `TestE2EGroupChangesReachTheAppAtItsNextRefresh`, `TestE2ELeavingAGroupEndsAccessAndNotifiesTheApp`, `TestLeavingAGroupNotifiesOnlyTheAppsLinkedToIt` |
| An app only sees the groups linked to it | `TestAnAppOnlySeesTheGroupsLinkedToIt`, `TestE2EEachAppSeesOnlyItsOwnGroupsAndNoProfileInAccessTokens` |
| The access rule decides who may sign in to an app | `TestE2EAppAccessRuleDecidesWhoMaySignIn`, `TestAppAccessRule` |
| Only administrators manage Guardian; owners manage only their groups' members | `TestE2EGroupAndAppAPIsAreForAdministrators`, `TestE2EGroupOwnersManageOnlyTheMembersOfTheirGroups`, `TestGroupOwnersAreTheMembersOfTheOwnerGroup` |
| An app's machine API shows only its own groups and users | `TestE2EMachineAPIShowsAnAppOnlyItsOwnGroupsAndUsers`, `TestAnAppMayKnowItsGroupMembersAndItsUsersOnly`, `TestAnAppSeesOnlyItsLinkedGroupsAndTheirActiveMembers` |
| Refresh tokens are stable and re-check everything | `TestE2ERefreshTokensAreStableAndRecheckEverything`, `TestE2ESessionTimeoutsEndRefreshes`, `TestConcurrentUseOfOneRefreshTokenAllSucceeds` |
| `/api/v1` and `docs/openapi.yaml` describe the same routes | `TestOpenAPIDescribesEveryRoute` |
| Disabling an account or setting its password ends its sessions at once | `TestE2EDisablingAnAccountLocksItOutAndEnablingLetsItBackIn`, `TestE2EAnAdminSetPasswordEndsSessionsAndMustBeChanged`, `TestDisablingAnAccountEndsItsSessionsAndSparesTheLastAdmin`, `TestPasswordChangesEndTheRightSessions` |
| A rotated app secret keeps the old one only for the grace period | `TestE2EAdminsEditAppsAndRotateSecrets`, `TestAppUpdatesAndSecretRotation` |
| There is always an administrator | `TestE2ETheLastAdministratorIsProtected`, `TestE2EAPIErrorsAndUnknownRoutes`, `TestTheLastAdministratorCannotBeRemoved`, `TestAdministratorsRemovingEachOtherAtTheSameTimeLeaveOne` |
| Logout ends everything everywhere | `TestE2ESingleSignOnAndLogoutEverywhere`, `TestRevokeSessionEndsEverythingUnderIt` |
| Account deletion / app disabling stop refreshes and userinfo at once | `TestE2EAdminDeletionLocksTheUserOutImmediately`, `TestE2EDisablingAnAppStopsItsRefreshesAndLogins`, `TestSoftDeleteLocksTheAccountOutEverywhere` |
| Access tokens are lean signed JWTs that apps verify themselves | `TestE2ELoginIssuesSignedAccessAndIDTokens`, `TestE2EEachAppSeesOnlyItsOwnGroupsAndNoProfileInAccessTokens` |
| Internal endpoints are not public (nor introspection on the internal listener) | `TestE2EEachAppSeesOnlyItsOwnGroupsAndNoProfileInAccessTokens`, `TestInternalRouterBasics` |
| Open sign-up with rate limiting | `TestE2ESignUpIsOpenButRateLimited`, `TestE2ELoginThrottlingAndNoUserEnumeration`, `TestE2EAbuseProtection`, `TestRateLimit*` |
| Secrets never stored in plaintext | cookie, token, code, secret and password assertions in the e2e and database tests |
| A database from another schema revision is refused, not half-used | `TestADatabaseFromAnotherSchemaRevisionIsRefused`, `TestInitMigrationCarriesItsFingerprint` |
| Startup script safe for several replicas | `TestSchemaScriptSurvivesConcurrentStartups`, `TestSchemaScriptIsIdempotentAndNeverOverwrites` |
| Sign-up signs the new account in and continues to the app; mistakes come back on the form | `TestE2ESignUpPageCreatesAnAccountAndSignsItIn`, `TestSignupPageStructure` |
| An admin-set password must be replaced before anything else | `TestE2ETemporaryPasswordMustBeReplacedBeforeSignIn` |
| The sign-in pages escape everything, keep a strict CSP and never show technical details | `TestEveryPageRendersAndEscapesUntrustedData`, `TestPagesHaveNoInlineStylesOrScripts`, `TestPagesSendSecurityHeaders`, `TestErrorPagesNeverShowDetails`, `TestE2EPagesRoutingAndStaticFiles` |
| Home lists only the apps the account may use | `TestE2EHomeListsTheAppsTheAccountMayUse` |
| The app page lists the standard scopes and the app's own activity | `TestE2EScopesAndAppActivity` |
| The audit log names what each entry is about and filters by username | `TestE2EAuditLogNamesAndUsernameFilter` |
| Audit entries and single-app groups of deleted apps go after the retention period; the deletion log stays | `TestAuditEntriesAndOrphanedSingleAppGroupsGoAfterRetention` |
| A passkey signs in alone and counts as two-factor; its answer works once; disabled accounts and removed keys are refused | `TestE2EPasskeySignsInWithoutAPassword`, `TestE2EPasskeyOfARemovedKeyIsRefused` |
| A security key is a second factor; a tampered or copied key is refused | `TestE2ESecurityKeyIsASecondFactor` |
| Keys confirm it's you; an account that must use two-factor keeps one method | `TestE2EKeysConfirmItsYouAndFollowTheRemovalRules`, `TestSecurityKeysAreUniqueAndTheLastFactorIsKept` |
| The required setup works with a security key, and saves nothing before a recovery code is typed back | `TestE2ERequiredSetupWithASecurityKey` |
| Scheduled backups keep the newest ones, each with its deletion log | `TestPruneBackupsKeepsTheNewestWithTheirDeletionLogs`, `TestBackupCommandLine` |
| The chart installs, upgrades, takes a backup, migrates in the init container as its own role | the `install` job of `.github/workflows/chart.yml` (kind) |
| The account area: Home's apps, connected apps and Remove access (consent, refresh tokens and the machine API's right gone), sessions (another account's not found, sign out one, everywhere else, or this one), the email address (pending, cancelled, removed), groups the user is in and manages, owners adding by exact username or email; each protected change needs re-authentication | `TestE2EHomeAndConnectedApps`, `TestE2EMySessions`, `TestE2EMyEmailAddress`, `TestE2EMyGroupsAndAddingMembersByLogin`, `TestDescribeUserAgent` |
| The admin area: the overview counts without naming anyone (and only for administrators), accounts page with a total and filter by status, an account's details, signing it out everywhere, activity about it with who acted, who deleted it; the step-up asks a session without two-factor for a code and returns only to the management UI | `TestE2EAdminOverviewCountsWithoutNamingAnyone`, `TestE2EAdminAccountsPagesFiltersAndActivity`, `TestE2EStepUpForTheManagementUI` |
| A single-app group can never be linked to another app | `TestSingleAppGroupsAreBoundToOneAppForGood`, `TestE2ESingleAppGroupsThroughTheAPI` |
| Email links: sign-up waits for its confirmation, links work once and only the newest, the link signs in only the browser that signed up, the first account to confirm an address gets it, resets end every session, the reset answer never reveals an account | `TestE2ESignUpWithAnEmailWaitsForItsConfirmation`, `TestE2EAConfirmationLinkOpenedElsewhereDoesNotSignIn`, `TestE2ETheFirstAccountToConfirmAnAddressGetsIt`, `TestE2EPasswordResetByEmail`, `TestE2EChangingTheEmailAddress`, `TestE2EEmailOffAndEmailRequired` |
| Emails are valid, escaped, and never sent in the clear when STARTTLS is asked for | `TestEveryEmailRendersBothPartsAndEscapes`, `TestComposeIsAValidMultipartMessage`, `TestSMTPSendsAndStartTLSIsRequired` |
| Keys: the RFC-style lifecycle (pending, active, retiring, retired) on schedule and by hand, the emergency path, every replica following a rotation, the keyring's add-promote-remove rotation with re-encryption, and a keyring that lacks a needed key refused | `TestSigningKeysMoveThroughTheirStages`, `TestKeysFollowARotation`, `TestKeyringRotationReencryptsEverything`, `TestRotatingTheKeyring`, `TestKeysCommandLine` |
| Deleting accounts: the grace period, restoring with the memberships that still can be, erasing now (audit entries scrubbed, id in the deletion log, username free again), erasing when due, the last administrator kept, "download my data" without secrets, and a newer deletion log applied on restore | `TestE2EDeletingYourOwnAccountAndRestoringIt`, `TestE2EErasingAnAccountNow`, `TestE2EDownloadMyData`, `TestE2ETheLastAdministratorCannotDeleteItself`, `TestDeletedAccountsAreErasedAfterTheGracePeriod`, `TestRestoreAppliesANewerDeletionLog` |
| Two-factor: no session before the code; codes and recovery codes work once; setup saves nothing until one recovery code is typed back; administrators, group owners and apps that require it get the setup or a step-up; attempts are limited; the admin reset ends sessions and emails the reason | `TestE2ETwoFactorThroughTheAPIAndAtSignIn`, `TestE2ETwoFactorAttemptsAreLimitedAndCanBeCancelled`, `TestE2EAdministratorsAndOwnersMustUseTwoFactor`, `TestE2EAppsThatRequireTwoFactor`, `TestE2EAdministratorsResetTwoFactor`, `TestTOTPMatchesTheRFC` |
| Protected changes need a sign-in or re-authentication within 5 minutes, per session; wrong passwords are limited | `TestE2EProtectedChangesNeedARecentSignIn`, `TestE2EReauthIsLimited` |
| A backup restores exactly into a new installation, and never over one in use | `TestBackupRestoresIntoAFreshInstallationExactly`, `TestBackupWithoutAuditLogAndDryRun`, `TestEveryTableIsBackedUpOrLeftOutOnPurpose`, `TestFormatDetectsDamage`, `TestBackupCommandLine` |
| Deletion logs are signed and checked; a renamed old backup or log cannot pass for the newest; a restore never leaves no administrator | `TestDeletionLogsMustBeSigned`, `TestRenamedBackupsAreNotTheNewest`, `TestRestoreKeepsAnAdministrator`, `TestSplitDeletions*` |
| Every delegated route (a real group, app and request) refuses a user who manages none of them before it reads the body | `TestE2EEveryAPIRouteRefusesWhoMayNotUseIt` |
| A database failure is a server error, never blamed on the app or the person (`invalid_client`, not found) | `TestE2EADatabaseFailureIsNotTheAppsFault` |
| An error code has one status, so a client may branch on the code alone | `TestCatalogue` |
| A panic after the answer started cuts the connection instead of appending an error to it | `TestPanicsAfterTheAnswerStartedCutTheConnection` |
| Retention: purged sign-ups leave no personal data in the audit log, idle sessions go 30 days after their last activity, notifications go with the account they name | `TestPurgedSignUpsLeaveNoPersonalDataInTheAuditLog`, `TestEndedSessionsAreRemovedThirtyDaysLater`, `TestDeletingAnAccountDropsNotificationsThatNameIt` |
| Metrics available for the Prometheus scrape | `TestE2EInternalListenerProbesAndMetrics`, `TestMetricsMiddlewareRecordsRoutePatternAndStatus` |

## Not covered (yet)

* Real browsers, TLS and the `Secure` / `__Host-` cookie path (tests run over plain HTTP; the conformance
  run goes through TLS with the suite's own browser, without checking the cookies themselves). The sign-in pages'
  JavaScript (password show buttons, vertical centring) and their look are checked by hand.
* `TRUSTED_PROXY_HOPS` and `TRUSTED_PROXY_CIDRS` end to end (only the IP function is unit tested).
* Graceful SIGTERM shutdown and connection-pool limits (`/readyz` is unit tested against a database that
  goes away).
* Kubernetes manifests and the NetworkPolicy: only in CI (the chart workflow's `install` job on kind), not in
  `go test`.
* Load and latency: use `guardian_http_request_duration_seconds{route="/token"}` and `guardian_tokens_issued_total` from a staging deployment.
* Delivery through a real mail server with TLS (tests use a fake SMTP server without TLS; Mailpit by hand).
* Real off-the-shelf apps: Grafana is checked by hand (`docs/LOCAL-GRAFANA.md`). The sample app is not
  off-the-shelf: it is our own reading of INTEGRATION.md, so it proves the guide is complete, not that other
  libraries read Guardian the same way (the conformance suite covers that).
* The sample app's `acr` and `sub` checks after a step-up: Guardian always answers a step-up with `acr` "mfa"
  and the same person, so only a forged answer could exercise them.
* The local stack's compose wiring (`sampleapp-register`, the shared network): checked by hand with
  `docker compose up`, not in CI.

### Review of the security coverage (2026-12-07)

Read against the requirements and the attacks on an OIDC provider. Already well covered: every API route's
permission check (walked from the router), refresh-token reuse and binding, PKCE, nonce, JWT forgery (alg
none, wrong key, unknown kid), cookies and security headers, account enumeration on sign-in and forgot
password (including timing, with a dummy hash for unknown names), TOTP and passkey replay, cloned security
keys, rate limits on sign-in and two-factor. Added then: the CSRF sweep over every form, consent re-checks,
reset limits per network, back-channel retries and redirects, CORS origins and preflights, and the sample app
(rows above). What stays uncovered is mostly database-error branches, the command line's start-up and the
server's (see the coverage run: about 79 % of statements across `internal/` and `cmd/`).

## Known fragile spots

* `TestRateLimitWindowsRollOver` and `TestE2ERPInitiatedLogout` sleep about two seconds (window rollover, ID token expiry).
* `TestE2ERPInitiatedLogout` shortens an app's token lifetime to 1 second to obtain an expired ID token.
* Metrics tests assume chi reports route patterns such as `/things/{id}` through `RoutePattern()`. The counters
  are global to the process, so metrics tests compare before and after.
* A test that changes the keyring or the signing keys must leave the database clean
  (`TestKeyringRotationReencryptsEverything` resets it): the next test process checks its keyring against what
  is stored before it starts.
* The route permission tests (`TestEveryRouteHasItsPermissionCheck`, `TestE2EEveryAPIRouteRefusesWhoMayNotUseIt`)
  compare middleware by function pointer: wrapping `httpx.Authenticate` or `httpx.AdminOnly` in another function
  hides it from them, and they fail.
