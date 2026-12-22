# Change Log

## 10.1.0

### Minor Changes

- [#703](https://github.com/aws/amazon-cognito-identity-js/pull/703) [`b41810d`](https://github.com/aws/amazon-cognito-identity-js/commit/b41810d264aceeb9e6b5d5355a8b714dc6ab9a94) Thanks [@sagarikasonni](https://github.com/sagarikasonni)! - A `fetch` option in the config sends every Cognito request through your own function instead of the global `fetch`, for example to add `credentials: 'include'` for a backend on another origin.

- [#699](https://github.com/aws/amazon-cognito-identity-js/pull/699) [`d222637`](https://github.com/aws/amazon-cognito-identity-js/commit/d222637de357e7d212badf1d7736a68ca58989a8) Thanks [@AbromAWS](https://github.com/AbromAWS)! - Passkey MFA: `updateMFAPreference` takes `webauthn: 'ENABLED' | 'DISABLED'` and sends the user's other MFA methods in the same request, as Cognito requires. `fetchMFAPreference` reports it as `webauthn: 'ENABLED'` or `'DISABLED'`, and `enabled` is unchanged.

## 10.0.4

### Patch Changes

- [#700](https://github.com/aws/amazon-cognito-identity-js/pull/700) [`fbc4dc4`](https://github.com/aws/amazon-cognito-identity-js/commit/fbc4dc4a71aa2ca22b30d66f2756279080344405) Thanks [@sagarikasonni](https://github.com/sagarikasonni)! - Outside a browser, a sign-in or sign-up that's waiting for the next step is now kept in the instance's storage, the same way `forRequest` already does on the server entry. Browsers still keep it in sessionStorage.

## 10.0.3

### Patch Changes

- SRP sign-in calculates `A` once instead of twice, so password sign-in does less work.
- `confirmSignUp` sends the session that `signUp` returned, for up to 15 minutes. The session is kept in sessionStorage in a browser and in the request storage on a server, so it also works after a page load or in a later request.

## 10.0.2

### Patch Changes

- MFA setup at sign-in matches Amplify JS v6. When the user can set up only one method, `signIn` now returns that method's setup step directly (`CONTINUE_SIGN_IN_WITH_TOTP_SETUP` or `CONTINUE_SIGN_IN_WITH_EMAIL_SETUP`) instead of `CONTINUE_SIGN_IN_WITH_MFA_SETUP_SELECTION`. When no method can be set up during sign-in, for example SMS only, `signIn` throws `SignInException` instead of returning an empty list.
- README: every sign-in step and how to answer it, verifying bearer tokens with `aws-jwt-verify`, app clients without a secret for browser apps, and when `fetchAuthSession` throws on a server. The Express example sends cookies even when `fetchAuthSession` throws.

## 10.0.1

### Patch Changes

- React Native: `buffer` is now installed with the SDK, so apps no longer need to add it themselves.

## 10.0.0

Version 10, a rewrite with no dependency on the AWS SDK or on Amplify. It runs on `fetch` and
`crypto.getRandomValues`, and its API follows Amplify JS v6 (`aws-amplify/auth`).

It replaces the version 6 API (`CognitoUserPool`, `CognitoUser` and their callbacks). Existing sessions carry over.
See [Migrating from version 6](README.md#migrating-from-version-6).

### Added

- `CognitoAuth`, covering sign-up and auto sign-in, sign-in, sign-out, sessions and token refresh, user
  attributes, password reset and change, and account deletion.
- Three entry points: the main entry, `./browser` and `./server`.
- Password sign-in with SRP, so the password is not sent to Cognito.
- Multi-step sign-in reported through `nextStep`, covering TOTP, SMS and email codes, custom challenges, new
  password required, MFA selection and setup, and first-factor selection with `USER_AUTH`.
- Tokens returned as `JWT` objects with a decoded `payload`, and `decodeJWT`.
- `fetchAuthSession` options `forceRefresh` and `clientMetadata`. Refresh uses `GetTokensFromRefreshToken`, so
  app clients with refresh token rotation work.
- `refreshStrategy`, to choose whether a failed early refresh returns the still-valid tokens or throws.
- A refresh token that Cognito rejects ends the session and emits `tokenRefresh_failure`. In a browser, if
  another tab has already rotated the refresh token, the SDK returns that tab's tokens instead.
- Passkeys: `associateWebAuthnCredential`, `listWebAuthnCredentials`, `deleteWebAuthnCredential`, passkey
  sign-in through `USER_AUTH`, and `PasskeyError` with Amplify's error codes.
- TOTP: `setUpTOTP`, `verifyTOTPSetup`, `fetchMFAPreference` and `updateMFAPreference`.
- Token storage behind a three-method `StorageAdapter` interface, with `localStorageAdapter`,
  `sessionStorageAdapter`, `inMemoryStorageAdapter` and `createNamespacedStorage`. Default storage uses the same
  keys as version 6, so existing sessions carry over.
- Cross-tab sync through `CrossTabSync`, on by default in browsers, and `dispose()` to release it.
- Remembered devices on user pools that track devices: new devices are confirmed and remembered devices sign in
  the way version 6 does, using the same storage keys.
- `signOut` revokes the refresh token with Cognito when the session is revocable, and `signOut({ global: true })`
  signs the user out of every device. A global sign-out or `deleteUser` also signs out other open tabs that
  signed in separately as the same user, such as tabs using `sessionStorage`.
- Auth events through `listen`: `signedIn` with the user, `signedOut`, `tokenRefresh` and `tokenRefresh_failure`
  with the error.
- `region` derived from the user pool ID when not set.
- A server entry with `createCognitoServerAuth`, request-scoped storage through `forRequest`, and
  `CookieStorageAdapter` for `HttpOnly` cookie sessions.
- Token signature verification on the server entry. A token that fails verification reads as no session.
- Confidential client support on the server entry, with `clientSecret` as a string or a function, and
  `computeSecretHash`.
- Multi-region support through `mrrConfig`, with per-operation opt-in, `routeRegion` and `failoverRegion`.
- `endpoint` as a URL string or a function `(region) => url`. The function form works with `mrrConfig`. The URL
  must use `https://`, or `http://` on `localhost`, `127.0.0.1` or `[::1]`.
- Error classes exported from the main entry. Every error the SDK throws is a `CognitoAuthError`, and its `name`
  is typed as `CognitoAuthErrorName`, which lists the known Cognito and SDK error names. Errors caused by the
  caller's code or configuration have a `recoverySuggestion` that says how to fix them.
- React Native support with no native module, using `react-native-get-random-values` and `AsyncStorage` as
  `tokenStorage`.
