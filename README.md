# amazon-cognito-identity-js

Amazon Cognito Identity SDK for JavaScript. Authenticate users against an Amazon Cognito user pool from a
browser, a server, or an edge runtime.

This is **version 10**, a rewrite. It has no dependency on the AWS SDK or on Amplify, runs on `fetch` and
`crypto.getRandomValues`, and has separate entry points for browser and server use. Method names, inputs, outputs and
events follow Amplify JS v6 (`aws-amplify/auth`), so code written for Amplify reads the same here.

Upgrading from version 6? The API is new, but existing sessions carry over. See
[Migrating from version 6](#migrating-from-version-6).

## Install

```bash
npm install amazon-cognito-identity-js
```

Requires Node 20 or later. In a browser, any target with `fetch`, `crypto.getRandomValues` and ES2020. React Native is
covered under [React Native](#react-native).

## Entry points

| Import | What it gives you |
|---|---|
| `amazon-cognito-identity-js` | `CognitoAuth`, `createCognitoAuth`, `CrossTabSync`, the storage adapters, `createNamespacedStorage`, `decodeJWT`, the error classes and `MRR_OPERATIONS`. Works in browsers and on servers. The server features below are only in `/server`. |
| `amazon-cognito-identity-js/browser` | `CrossTabSync` and `createCognitoAuth`. |
| `amazon-cognito-identity-js/server` | `createCognitoServerAuth`, `CookieStorageAdapter` and `computeSecretHash`: request-scoped storage, confidential clients and token verification. |

Default token storage depends on where the code runs, not on the entry point: `localStorage` when
`window.localStorage` exists, otherwise a fresh in-memory store.

Only the server entry verifies token signatures. A browser app reads back tokens it stored itself, so there is
nothing to verify. A server receives tokens from the network, where they could be forged. See
[Server-side usage](#server-side-usage).

## Quick start

```ts
import { CognitoAuth } from 'amazon-cognito-identity-js';

const auth = new CognitoAuth({
  userPoolId: 'us-east-1_abcdefghi',
  clientId: '1h57kf5cpq17m0eml12EXAMPLE',
});

await auth.signUp({
  username: 'alice',
  password: 'Correct-Horse-1',
  options: { userAttributes: { email: 'alice@example.com' } },
});

// Cognito emails a code. The user types it in.
await auth.confirmSignUp({ username: 'alice', confirmationCode: '123456' });

const { isSignedIn } = await auth.signIn({ username: 'alice', password: 'Correct-Horse-1' });

const { tokens } = await auth.fetchAuthSession();
tokens?.accessToken.payload.exp;      // decoded claims
tokens?.accessToken.toString();       // the JWT, for an Authorization header

const user = await auth.getCurrentUser(); // { username, userId, signInDetails }
```

`signIn` uses SRP by default, so the password is never sent to Cognito. The region comes from the user pool ID
unless you set `region`.

To sign the user in right after confirmation, pass `options: { autoSignIn: true }` to `signUp`. Once
`confirmSignUp` returns `COMPLETE_AUTO_SIGN_IN`, call `autoSignIn()`.

On a server, each request gets a new instance from `forRequest`, so the pending auto sign-in has to be saved in
the request's storage. The SDK does that only for `autoSignIn: { authFlowType: 'USER_AUTH' }`, which finishes
with the session Cognito returns and needs no password. With the other flows it would have to store the
password, so `confirmSignUp` in a later request returns `DONE` and the app calls `signIn`.

`signUp` keeps the session Cognito returns for up to 15 minutes, and `confirmSignUp` sends it. In a browser it
is kept in sessionStorage, and on a server in the request's storage.

If the page loads Cognito's threat protection script, the SDK sends the data it collects with sign-in, sign-up
and password reset requests.

For complete apps, see [examples](https://github.com/aws/amazon-cognito-identity-js/tree/main/examples): a Node script, an Express server with cookie sessions, and a browser
page with passkeys.

### Multi-step sign-in

`signIn` and `confirmSignIn` return a `nextStep` instead of throwing when Cognito needs more input. Always check
it.

```ts
const out = await auth.signIn({ username, password });

if (!out.isSignedIn) {
  switch (out.nextStep.signInStep) {
    case 'CONFIRM_SIGN_IN_WITH_TOTP_CODE':
      await auth.confirmSignIn({ challengeResponse: codeFromAuthenticatorApp });
      break;
    case 'CONTINUE_SIGN_IN_WITH_FIRST_FACTOR_SELECTION':
      // out.nextStep.availableFactors lists the factors this user can use.
      await auth.confirmSignIn({ challengeResponse: 'PASSWORD_SRP' });
      break;
    case 'CONFIRM_SIGN_UP':
      // The account exists but was never confirmed. Call confirmSignUp, then sign in again.
      break;
    case 'RESET_PASSWORD':
      // An admin reset the password. Call resetPassword and confirmResetPassword, then sign in again.
      break;
  }
}
```

Every step `signIn` and `confirmSignIn` can return, and how to answer it:

| `signInStep` | How to answer |
|---|---|
| `DONE` | Nothing. The user is signed in. |
| `CONFIRM_SIGN_IN_WITH_TOTP_CODE` | `confirmSignIn({ challengeResponse: code })` with the code from the authenticator app. |
| `CONFIRM_SIGN_IN_WITH_SMS_CODE`, `CONFIRM_SIGN_IN_WITH_EMAIL_CODE` | `confirmSignIn({ challengeResponse: code })`. `nextStep.codeDeliveryDetails` says where the code was sent. |
| `CONFIRM_SIGN_IN_WITH_PASSWORD` | `confirmSignIn({ challengeResponse: password })`. |
| `CONFIRM_SIGN_IN_WITH_CUSTOM_CHALLENGE` | `confirmSignIn({ challengeResponse: answer })`. `nextStep.additionalInfo` holds the challenge parameters from your Lambda trigger. |
| `CONFIRM_SIGN_IN_WITH_NEW_PASSWORD_REQUIRED` | `confirmSignIn({ challengeResponse: newPassword, options: { userAttributes } })`, with a value for each name in `nextStep.missingAttributes`. |
| `CONTINUE_SIGN_IN_WITH_MFA_SELECTION` | `confirmSignIn({ challengeResponse: 'TOTP' })`, or another method from `nextStep.allowedMFATypes`. |
| `CONTINUE_SIGN_IN_WITH_MFA_SETUP_SELECTION` | `confirmSignIn({ challengeResponse: 'TOTP' })` or `'EMAIL'`. Returned only when the user can set up both. |
| `CONTINUE_SIGN_IN_WITH_TOTP_SETUP` | Show `nextStep.totpSetupDetails.getSetupUri('My App')` as a QR code, or show `sharedSecret`, then `confirmSignIn({ challengeResponse: code })`. |
| `CONTINUE_SIGN_IN_WITH_EMAIL_SETUP` | `confirmSignIn({ challengeResponse: emailAddress })`, then answer the emailed code. |
| `CONTINUE_SIGN_IN_WITH_FIRST_FACTOR_SELECTION` | `confirmSignIn({ challengeResponse: factor })` with one of `nextStep.availableFactors`. |
| `CONFIRM_SIGN_UP` | The account was never confirmed, and signing in doesn't send a code. Call `resendSignUpCode({ username })` and `confirmSignUp`, then sign in again. |
| `RESET_PASSWORD` | An admin reset the password. Call `resetPassword` and `confirmResetPassword`, then sign in again. |

When a user pool requires MFA and the user hasn't set it up, `signIn` returns the setup step for the one method
the user can set up, or `CONTINUE_SIGN_IN_WITH_MFA_SETUP_SELECTION` when both TOTP and email are possible. SMS
can't be set up during sign-in, so if it's the only method, `signIn` throws `SignInException`.

To choose a factor up front, use `authFlowType: 'USER_AUTH'` with `preferredChallenge`, for example
`'WEB_AUTHN'`, `'EMAIL_OTP'` or `'PASSWORD'`.

Calling `signIn` while a user is already signed in throws `UserAlreadyAuthenticatedException`. Sign out first.

## Configuration

```ts
interface CognitoAuthConfig {
  userPoolId: string;
  clientId: string;
  region?: string;                   // defaults to the prefix of userPoolId
  endpoint?: string | ((region: string) => string); // override the Cognito endpoint
  fetch?: (url: string, init: RequestInit) => Promise<Response>; // replaces the global fetch for Cognito requests
  tokenStorage?: StorageAdapter;     // see Storage
  tokenRefreshThreshold?: number;    // seconds before expiry to refresh, default 60
  refreshStrategy?: 'proactive-with-fallback' | 'strict';
  mrrConfig?: MRRConfig;             // see Multi-region
}
```

A user pool ID without a region prefix throws `InvalidUserPoolIdException`.

`endpoint` sends requests somewhere other than `https://cognito-idp.<region>.amazonaws.com`, such as a proxy or
a test endpoint. A string covers the user pool's own region. A function returns the URL for any region, which is
what [multi-region](#multi-region) needs. The URL must use `https://`. Plain `http://` is accepted only on
`localhost`, `127.0.0.1` and `[::1]`, for local testing. Anything else throws before a request is sent:

```ts
endpoint: (region) => `https://cognito-proxy.example.com/${region}`,
```

`fetch` sends every Cognito request through your own function instead of the global `fetch`. For example, when
`endpoint` is your own backend on another origin, include its cookies with each request:

```ts
fetch: (url, init) => fetch(url, { ...init, credentials: 'include' }),
```

The browser only sends and accepts those cookies if the backend's CORS response has
`Access-Control-Allow-Credentials: true` and names the page's origin in `Access-Control-Allow-Origin` (not `*`).

`clientSecret` is not accepted here, because a secret in browser code is visible to everyone who loads the page.
Pass it to the server entry instead. `CognitoAuth` throws if you try.

In a browser, use an app client created without a client secret. If the app client has one, Cognito rejects
sign-in, sign-up and password reset with `NotAuthorizedException` ("configured with secret but SECRET_HASH was
not received").

## Sessions and token refresh

`fetchAuthSession()` returns the current tokens as `JWT` objects, each with a decoded `payload` and a
`toString()` that gives the original string. The refresh token is never returned. The SDK keeps it in storage
and uses it itself.

```ts
const { tokens, userSub } = await auth.fetchAuthSession();
await auth.fetchAuthSession({ forceRefresh: true });           // refresh now
await auth.fetchAuthSession({ clientMetadata: { app: 'web' } }); // sent to your Lambda triggers on refresh
```

The SDK refreshes the tokens when they are within `tokenRefreshThreshold` seconds of expiring. When that early
refresh fails for a reason that doesn't end the session, such as a network error or a 5xx:

| `refreshStrategy` | What `fetchAuthSession` does |
|---|---|
| `'proactive-with-fallback'` (default) | Returns the current tokens, which are still valid, and emits `tokenRefresh_failure`. The refresh is tried again on the next call. |
| `'strict'` | Throws the error. |

Once the tokens have expired, or when you pass `forceRefresh: true`, a failed refresh throws, except in the
`NotAuthorizedException` case below.

When Cognito rejects the refresh token itself (`NotAuthorizedException`, `TokenRevokedException`,
`UserNotFoundException`, `PasswordResetRequiredException`, `UserNotConfirmedException` or
`RefreshTokenReuseException`), the SDK clears the session, tells other tabs, and emits `tokenRefresh_failure`.
With `NotAuthorizedException`, `fetchAuthSession` resolves with `tokens` undefined instead of throwing, even
with `forceRefresh: true`. The others throw. This matches Amplify. With no session stored, `fetchAuthSession`
also resolves with no tokens, so always check `tokens`. In a browser, if
another tab has already replaced the rejected refresh token, the SDK keeps that tab's tokens and returns them
without emitting `tokenRefresh_failure`.

`decodeJWT(token)` is exported if you need to decode a token string yourself.

### AWS credentials

Version 10 signs users in to a user pool only. Like version 6, it doesn't call Cognito identity pools, so
`fetchAuthSession()` never returns `credentials` or `identityId`. To call AWS services, give the ID token to the
AWS SDK's identity pool credential provider:

```ts
import { fromCognitoIdentityPool } from '@aws-sdk/credential-providers';

const { tokens } = await auth.fetchAuthSession();
const credentials = fromCognitoIdentityPool({
  clientConfig: { region },
  identityPoolId,
  logins: { [`cognito-idp.${region}.amazonaws.com/${userPoolId}`]: tokens!.idToken!.toString() },
});
```

## Storage

Token storage is an interface with three methods:

```ts
interface StorageAdapter {
  getItem(key: string): Promise<string | null>;
  setItem(key: string, value: string): Promise<void>;
  removeItem(key: string): Promise<void>;
}
```

The SDK ships three adapters:

| Adapter | Lifetime |
|---|---|
| `localStorageAdapter` | Survives closing the tab and restarting the browser. The default in a browser. |
| `sessionStorageAdapter` | Cleared when the tab closes. |
| `inMemoryStorageAdapter` | Cleared when the page reloads. One instance is shared by everything in the process, so don't use it on a server: every request would see the same session. |

To use something else, such as IndexedDB, encrypted storage or React Native's `AsyncStorage`, implement the
three methods and pass the object as `tokenStorage`:

```ts
const auth = new CognitoAuth({
  userPoolId,
  clientId,
  tokenStorage: {
    getItem: (key) => AsyncStorage.getItem(key),
    setItem: (key, value) => AsyncStorage.setItem(key, value),
    removeItem: (key) => AsyncStorage.removeItem(key),
  },
});
```

Details:

- **Key names match version 6 and Amplify.** With the default storage or `tokenStorage`, the SDK stores
  `CognitoIdentityServiceProvider.<clientId>.LastAuthUser` and
  `CognitoIdentityServiceProvider.<clientId>.<username>.accessToken`, `.idToken`, `.refreshToken`,
  `.clockDrift`, `.clockDriftUnit` and `.signInDetails`. That is why sessions written by version 6 keep working.
- **An adapter passed as the second constructor argument gets bare keys**, such as `accessToken` and
  `refreshToken`, with no prefix and no `LastAuthUser`. Use this when the adapter already belongs to one user,
  as on a server. An adapter given to `forRequest` also stores a `signInState` key while a multi-step sign-in
  is waiting for the next answer, so the next request can continue it.
- **The SDK reads storage on every session check** rather than caching it. That's fine for `localStorage`. For
  a network-backed store, put a cache in front of it.

`createNamespacedStorage(storage, namespace)` adds your own key prefix.

## Browser tabs

In a browser, `CognitoAuth` keeps tabs in sync automatically. When one tab signs in, signs out or refreshes
tokens, every other tab of the same site gets the matching event. This uses a `BroadcastChannel` named
`CognitoAuth.<clientId>`.

```ts
const auth = new CognitoAuth(config);                          // tabs stay in sync
const quiet = new CognitoAuth(config, undefined, false);       // no cross-tab sync
```

The third argument also accepts your own `CrossTabSyncAdapter` (`start`, `broadcast`, `stop`). The channel is
opened only when `window` exists, so servers and edge runtimes never open one.

If your app creates a `CognitoAuth` per component or page, call `dispose()` when you're done with it. It closes
the channel, removes listeners and cancels any pending auto sign-in timer.

In React, create one instance at module level and share it. If a component creates its own, dispose of it in
the effect cleanup:

```tsx
useEffect(() => {
  const auth = new CognitoAuth(config);
  const unsubscribe = auth.listen(onAuthEvent);
  return () => {
    unsubscribe();
    auth.dispose();
  };
}, []);
```

## React Native

Version 10 is plain JavaScript, so it needs no native module and works in Expo Go. Install a source of secure
random numbers and a persistent store, and import the random numbers first:

```bash
npm install amazon-cognito-identity-js react-native-get-random-values @react-native-async-storage/async-storage
```

```ts
import 'react-native-get-random-values';
import AsyncStorage from '@react-native-async-storage/async-storage';
import { CognitoAuth } from 'amazon-cognito-identity-js';

const auth = new CognitoAuth({ userPoolId, clientId, tokenStorage: AsyncStorage });
```

Without `tokenStorage` the session is kept in memory and is lost when the app restarts. Passkeys aren't
available on React Native.

Version 6 saved React Native sessions in `AsyncStorage` with an `@MemoryStorage:` prefix on every key. To keep
those users signed in after upgrading, add the prefix back:

```ts
const tokenStorage = {
  getItem: (key) => AsyncStorage.getItem(`@MemoryStorage:${key}`),
  setItem: (key, value) => AsyncStorage.setItem(`@MemoryStorage:${key}`, value),
  removeItem: (key) => AsyncStorage.removeItem(`@MemoryStorage:${key}`),
};
```

## Server-side usage

On a server, one process handles many users, and tokens arrive from the network. The server entry handles both:
storage is scoped to each request, and every token is verified against the user pool's public keys before the
SDK uses it.

```ts
import { createCognitoServerAuth, CookieStorageAdapter } from 'amazon-cognito-identity-js/server';

const clientId = '1h57kf5cpq17m0eml12EXAMPLE';

// Create once, when the server starts.
const serverAuth = createCognitoServerAuth({
  userPoolId: 'us-east-1_abcdefghi',
  clientId,
  clientSecret: process.env.COGNITO_CLIENT_SECRET, // only for confidential clients
});

// For each request.
app.post('/login', async (req, res) => {
  const storage = new CookieStorageAdapter(clientId);
  const { isSignedIn, nextStep } = await serverAuth
    .forRequest(storage)
    .signIn({ username: req.body.username, password: req.body.password });

  res.append('Set-Cookie', storage.getSetCookieHeaders());
  if (!isSignedIn) return res.redirect(`/login/next?step=${nextStep.signInStep}`);
  res.redirect('/');
});

// The form on /login/next posts the answer, for example a TOTP code. The pending sign-in is in the cookies.
app.post('/login/next', async (req, res) => {
  const storage = new CookieStorageAdapter(clientId);
  storage.loadFromRequest(req.headers.cookie ?? '');
  const { isSignedIn, nextStep } = await serverAuth
    .forRequest(storage)
    .confirmSignIn({ challengeResponse: req.body.code });

  res.append('Set-Cookie', storage.getSetCookieHeaders());
  res.redirect(isSignedIn ? '/' : `/login/next?step=${nextStep.signInStep}`);
});

app.get('/', async (req, res) => {
  const storage = new CookieStorageAdapter(clientId);
  storage.loadFromRequest(req.headers.cookie ?? '');
  const auth = serverAuth.forRequest(storage);

  let tokens;
  try {
    ({ tokens } = await auth.fetchAuthSession());
  } finally {
    res.append('Set-Cookie', storage.getSetCookieHeaders()); // refreshed tokens, or expired cookies for an ended session
  }
  if (!tokens) return res.redirect('/login');

  res.send(`Hello ${(await auth.getCurrentUser()).username}`);
});
```

Send the cookies on every response, including the redirect to `/login` and errors. When a refresh fails because the session
ended, the SDK expires the session cookies, and the browser only drops them if that response reaches it. Use
`res.append`, not `res.setHeader`, so the SDK's cookies don't replace other `Set-Cookie` headers on the response.
With a web `Response`, call `headers.append('Set-Cookie', value)` for each string.

`fetchAuthSession` returns no tokens when there is no session, when a cookie fails verification, and when
Cognito rejects the refresh token with `NotAuthorizedException`. When the refresh token is rejected for another
reason, such as `TokenRevokedException` or `UserNotFoundException`, or the tokens have expired and there is no
refresh token, it clears the session and throws. That's why the example sends the cookies in `finally`: the
expired cookies still reach the browser.

`forRequest(storage)` is required. The shared instance throws if you call an operation on it directly, so one
request's session can't leak into another's.

### Client secret

`clientSecret` takes a string or a function, so you can keep the secret in AWS Secrets Manager:

```ts
const serverAuth = createCognitoServerAuth({
  userPoolId,
  clientId,
  clientSecret: () => getSecret('cognito-client-secret'),  // sync or async
});
```

The SDK calls the function every time it needs the secret and doesn't cache the result, so a rotated secret
takes effect without restarting. Cache it yourself if the lookup is slow, for example with the `maxAge` option of
`getSecret` in Powertools for AWS Lambda. A function that throws fails the call with its own error. One that
returns an empty or non-string value fails with a clear error.

The secret is sent as a secret hash on sign-in, sign-up, confirmation, resending codes and password reset, and
as `ClientSecret` on token refresh and revocation. `computeSecretHash(clientSecret, username, clientId)` is
exported if you need the hash yourself.

### Token verification

The server entry verifies every access and ID token it reads from storage: its signature, issuer, audience and
expiry. It checks the signature against the user pool's public keys (JWKS), which it fetches with `fetch` and a
10 second timeout. Because verification happens in the storage layer, it covers every method and every adapter.

With a custom `endpoint`, the server also accepts tokens whose issuer is that endpoint followed by the user pool
ID, and checks them against the signing keys published there. This needs an `https://` endpoint, or
`http://localhost` for local testing. For a `cognito-idp…amazonaws.com` endpoint, the same host with an `issuer-`
prefix is accepted too, which is the issuer form Cognito uses for user pools with the updated issuer. Tokens from
the default Cognito issuer are accepted either way.

A token that fails verification reads as **no session**. The SDK doesn't throw, so a forged cookie looks like
"not signed in" rather than a server error. A token that is correctly signed but expired is still returned,
because the SDK needs it to refresh the session. The server judges expiry by its own clock.

### Bearer tokens from a browser app

If a browser app signs in with `CognitoAuth` and sends the access token to your API in an `Authorization`
header, verify it with [`aws-jwt-verify`](https://github.com/awslabs/aws-jwt-verify) (`npm install aws-jwt-verify`),
which checks the signature, issuer, client ID, token use and expiry:

```ts
import { CognitoJwtVerifier } from 'aws-jwt-verify';

const verifier = CognitoJwtVerifier.create({ userPoolId: 'us-east-1_abcdefghi', clientId, tokenUse: 'access' });

app.use('/api', async (req, res, next) => {
  try {
    res.locals.user = await verifier.verify(req.headers.authorization?.replace(/^Bearer /, '') ?? '');
    next();
  } catch {
    res.status(401).end();
  }
});
```

Like any local JWT check, this accepts a token after sign-out until it expires. See [Signing out](#signing-out).

### Cookies and other session stores

`CookieStorageAdapter` names its cookies `CognitoAuth.<clientId>.<key>` and sets `HttpOnly`, `Secure`,
`SameSite=Lax` and `Path=/` by default. Pass options to change them:

```ts
new CookieStorageAdapter(clientId, { sameSite: 'Strict', domain: 'example.com', maxAge: 30 * 24 * 3600 });
```

Values longer than `maxCookieSize` (4000 bytes by default) are split across `name.0`, `name.1` and so on, to
stay under the browser's per-cookie limit.

The browser still sends all of them in one `Cookie` header. Users in many groups, or tokens with large custom
claims, can push that header past what the server accepts: Node rejects headers over 16 KB and nginx over 8 KB
by default, with HTTP 431. Every request then fails, sign-out included, until the cookies expire. The SDK logs a
warning when a session's cookies pass 8 KB. For sessions that large, use a session store as described next.

`forRequest` accepts any `StorageAdapter`. To keep tokens out of the browser entirely, set a session ID cookie
yourself and give `forRequest` an adapter that reads and writes that session's record in Redis, DynamoDB or
another store. A `CookieStorageAdapter` can't be the shared `tokenStorage`, because cookies belong to one
request. The SDK throws if you try.

If the app client uses refresh token rotation, set a retry grace period above 0. Each request reads its own copy
of the cookies, so two requests from one browser can refresh with the same refresh token at the same moment.
With no grace period, Cognito rejects the second refresh with `RefreshTokenReuseException`, and that request's
response expires the session cookies. If it reaches the browser last, the user is signed out.

## Signing out

| Method | What it does |
|---|---|
| `signOut()` | Clears the session from storage, emits `signedOut` and tells other tabs. Then it asks Cognito to revoke the refresh token, so a copy of it can't be used any more. The revocation is tried once, and sign-out succeeds even if it fails. |
| `signOut({ global: true })` | Asks Cognito to sign the user out of every device, then clears the session the same way. Other open tabs signed in separately as the same user, for example with `sessionStorage`, clear their sessions too. If the global sign-out fails, it revokes this device's refresh token instead. It doesn't throw. |
| `deleteUser()` | Deletes the account and clears the session. |

The refresh token is revoked only when the session is revocable, which Cognito marks with an `origin_jti`
claim in the access token. This is the same check Amplify uses.

Signing out doesn't stop the access and ID tokens from working everywhere. After revocation, Cognito's own API
rejects them. But they are signed JWTs, so anything that checks them locally, such as your own API or the server
entry's verification, accepts a copy of them until they expire. They last one hour by default. Shorten the
token lifetime in the app client if that is too long.

## User attributes

```ts
await auth.fetchUserAttributes();                    // { email: 'alice@example.com', email_verified: 'true', sub: '…' }

await auth.updateUserAttribute({ userAttribute: { attributeKey: 'nickname', value: 'Al' } });
await auth.updateUserAttributes({ userAttributes: { given_name: 'Alice', family_name: 'Liddell' } });
await auth.deleteUserAttributes({ userAttributeKeys: ['nickname'] });

await auth.sendUserAttributeVerificationCode({ userAttributeKey: 'email' });
await auth.confirmUserAttribute({ userAttributeKey: 'email', confirmationCode: '123456' });
```

An update that needs verification returns `nextStep.updateAttributeStep` set to
`'CONFIRM_ATTRIBUTE_WITH_CODE'`, with the code delivery details.

## Passwords

```ts
await auth.updatePassword({ oldPassword, newPassword });   // signed in

await auth.resetPassword({ username });                    // sends a code
await auth.confirmResetPassword({ username, confirmationCode, newPassword });
```

## Passkeys

Registering a passkey and signing in with one need the browser, because they use `navigator.credentials` to
reach the user's device. They also need a secure context: HTTPS, or `http://localhost`. Listing and deleting
passkeys are ordinary Cognito API calls and work anywhere, including the server entry.

```ts
await auth.signIn({ username, password });          // the user must be signed in
await auth.associateWebAuthnCredential();            // the device prompts the user

const { credentials } = await auth.listWebAuthnCredentials();
// [{ credentialId, friendlyCredentialName, relyingPartyId, authenticatorAttachment, authenticatorTransports, createdAt }]
await auth.deleteWebAuthnCredential({ credentialId: credentials[0].credentialId });

// Later, with no password:
await auth.signIn({
  username,
  options: { authFlowType: 'USER_AUTH', preferredChallenge: 'WEB_AUTHN' },
});
```

Passkey failures throw a `PasskeyError` with the same codes as Amplify, for example `PasskeyNotSupported`,
`PasskeyAuthenticationCanceled`, `PasskeyRegistrationCanceled`, `PasskeyAlreadyExists` and
`RelyingPartyMismatch`. The browser's original error is on `underlyingError`.

The user pool needs a WebAuthn relying party configured, and `WEB_AUTHN` in its allowed first authentication
factors.

## MFA and TOTP

```ts
const { sharedSecret, getSetupUri } = await auth.setUpTOTP();
const uri = getSetupUri('My App').toString();        // a URL; show it as a QR code. The account name defaults to the username

await auth.verifyTOTPSetup({ code: '123456', options: { friendlyDeviceName: 'phone' } });
await auth.updateMFAPreference({ totp: 'PREFERRED' });

await auth.fetchMFAPreference();                     // { enabled: ['TOTP'], preferred: 'TOTP', webauthn: 'DISABLED' }, or {} with no MFA
```

`updateMFAPreference` takes one of these values for each of `sms`, `totp` and `email`:

| Value | Effect |
|---|---|
| `'PREFERRED'` | Turns the method on and makes it the preferred one. |
| `'ENABLED'` | Turns the method on and leaves the preferred method unchanged. |
| `'NOT_PREFERRED'` | Turns the method on but not as the preferred one. |
| `'DISABLED'` | Turns the method off. |

A method you leave out is not changed.

With TOTP on, `signIn` returns `CONFIRM_SIGN_IN_WITH_TOTP_CODE`, and you send the code with `confirmSignIn`. Each
TOTP code works only once. Reusing one gives `ExpiredCodeException`.

### Passkeys as MFA

With passkey MFA on, a passkey sign-in with user verification counts as MFA, so a user who has TOTP, SMS or email
MFA can still sign in with a passkey alone. It needs the user pool's `WebAuthnConfiguration.FactorConfiguration` set
to `MULTI_FACTOR_WITH_USER_VERIFICATION`, at least one registered passkey, and another MFA method on the user.

```ts
await auth.updateMFAPreference({ webauthn: 'ENABLED' });   // or 'DISABLED'
await auth.fetchMFAPreference();                            // { enabled: ['TOTP'], preferred: 'TOTP', webauthn: 'ENABLED' }
```

`webauthn` takes only `'ENABLED'` or `'DISABLED'`, because passkey MFA has no preferred setting. `fetchMFAPreference`
reports it the same way, in its own `webauthn` field, and leaves `enabled` and `preferred` to SMS, TOTP and email.
Cognito accepts a passkey MFA change only together with another MFA method, so the SDK reads the user's current
methods first and sends them unchanged in the same request. A method you set in the same call keeps your value.

Without passkey MFA, a user who has MFA on gets `CONTINUE_SIGN_IN_WITH_FIRST_FACTOR_SELECTION` without `WEB_AUTHN`
in `availableFactors` when they try to sign in with a passkey.

## Multi-region

If your user pool has a replica in a second region, `mrrConfig` lets operations switch to it.

```ts
import { CognitoAuth, MRR_OPERATIONS } from 'amazon-cognito-identity-js';

const auth = new CognitoAuth({
  userPoolId,
  clientId,
  mrrConfig: {
    operations: [...MRR_OPERATIONS],                 // or a subset
    failoverRegion: ({ failedRegion }) => (failedRegion === 'us-east-1' ? 'us-west-2' : 'us-east-1'),
    routeRegion: ({ operation }) => (operation === 'signIn' ? 'us-west-2' : undefined),
  },
});
```

- `routeRegion` picks the region an operation starts in. Without it, or when it returns `undefined`, every
  operation starts in the primary region.
- `failoverRegion` picks the region to retry in after an **HTTP 5xx**. A 4xx is a real answer from Cognito and
  never fails over. Neither does a network error.
- Only operations listed in `operations` fail over. `'refreshTokens'` in that list covers token refresh.
- With a custom `endpoint`, pass it as a function so the SDK knows the URL for every region. A string other than
  the default Cognito endpoint, combined with `mrrConfig`, throws.

Give the user pool the updated issuer, as AWS recommends for multi-region. Tokens issued in the replica then
carry the same issuer as the primary, `https://issuer-cognito-idp.<primary region>.amazonaws.com/<userPoolId>`, so
the server entry and any API that verifies tokens against the user pool accept them without changes.

A replica supports fewer operations than the primary region. For example, it can't sign up users, reset
passwords, change attributes or MFA settings, or sign in users who have TOTP turned on. See
[Multi-Region replication for user pools](https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-multi-region.html).

## Events

```ts
const unsubscribe = auth.listen((payload) => {
  switch (payload.event) {
    case 'signedIn':             payload.data;       break; // { username, userId, signInDetails }
    case 'signedOut':                                break;
    case 'tokenRefresh':                             break;
    case 'tokenRefresh_failure': payload.data.error; break;
  }
});
```

These match the events of Amplify's `Hub` auth channel. In a browser, they also fire in other tabs. See
[Browser tabs](#browser-tabs).

## Errors

Errors are classes exported from the main entry, so you can check the type instead of matching strings:
`NotAuthorizedException`, `UserNotFoundException`, `UsernameExistsException`, `CodeMismatchException`,
`ExpiredCodeException`, `InvalidPasswordException`, `PasswordResetRequiredException`,
`TooManyRequestsException`, `UserUnAuthenticatedException`, `UserAlreadyAuthenticatedException`,
`InvalidUserPoolIdException`, `SignInRestartRequiredException`, `AutoSignInException` and `PasskeyError`. They
all extend `CognitoAuthError`. Any other Cognito error is a `CognitoAuthError` whose `name` is Cognito's error
type.

Everything else the SDK throws is a `CognitoAuthError` too, so `instanceof CognitoAuthError` catches every
error that comes from the SDK. Its `name` tells you what went wrong:

| `name` | When |
|---|---|
| `AuthUserPoolException` | `userPoolId` or `clientId` is missing |
| `ConfigurationException` | another setting is invalid, such as a non-HTTPS `endpoint` or a client secret in the browser entry |
| `SignInException` | a sign-in step can't continue, for example `confirmSignIn` with no sign-in in progress |
| `EmptySignInPassword` | a password sign-in was started without a password |
| `InvalidTokenException` | `decodeJWT` was given something that isn't a JWT |
| `MissingPolyfill` | `crypto.getRandomValues` isn't available |
| `NetworkError`, `RequestTimeoutError` | Cognito couldn't be reached, or didn't answer in time |

Errors that come from your code or configuration also have a `recoverySuggestion` that says how to fix them:

```ts
try {
  await auth.signIn({ username });
} catch (err) {
  if (err instanceof CognitoAuthError) console.error(err.message, err.recoverySuggestion);
}
```

`name` is typed as `CognitoAuthErrorName`, which lists the Cognito and SDK error names, so your editor
suggests them. Error names match Amplify where Amplify has the same error. For example,
`InvalidUserPoolIdException` has the name `'InvalidUserPoolId'`.

## Behavior worth knowing

**A revoked session is noticed at the next refresh.** Until the tokens are within `tokenRefreshThreshold` of
expiring, `fetchAuthSession` returns them without contacting Cognito. So a `signOut({ global: true })` from
another device ends this session when this device next refreshes, up to the access token's lifetime later. Use
`fetchAuthSession({ forceRefresh: true })` before a sensitive action to check right away. A revoked session
returns no tokens rather than throwing.

**Turning on MFA can turn off passkey sign-in.** If the user pool's WebAuthn is set up as a single factor,
Cognito stops offering `WEB_AUTHN` as a first factor to users who have MFA on, because the passkey alone would
skip MFA. `signIn` then returns `CONTINUE_SIGN_IN_WITH_FIRST_FACTOR_SELECTION`, and `availableFactors` won't
include `WEB_AUTHN`.

**Failover happens after retries.** A request that gets a 5xx is retried in the same region three times, with
backoff, and only then sent to the failover region. Allow for those retries when you estimate how long failover
takes.

**Unreadable tokens count as signed out.** If storage holds something that isn't a valid token,
`fetchAuthSession` returns no tokens instead of throwing.

## Migrating from version 6

Version 10 replaces the `CognitoUserPool` and `CognitoUser` classes and their callbacks with one `CognitoAuth`
object whose methods return promises. Errors are thrown as the classes listed in [Errors](#errors).

**Users stay signed in.** Version 10 reads and writes the same storage keys as version 6, so a session stored by
version 6 in `localStorage` is picked up after the upgrade. Version 6 stored the clock drift in a different unit,
so if it recorded one, the first session check after upgrading refreshes the tokens once to store a correct
value. If you used
version 6's `CookieStorage` in the browser, pass a `tokenStorage` adapter that reads and writes the same cookies.

### Setup

| Version 6 | Version 10 |
|---|---|
| `new CognitoUserPool({ UserPoolId, ClientId })` | `new CognitoAuth({ userPoolId, clientId })` |
| `new CognitoUser({ Username, Pool })` | Not needed. Methods take `username` where they need it. |
| `Storage` option with `setItem`, `getItem`, `removeItem`, `clear` | `tokenStorage`, a `StorageAdapter` with async `getItem`, `setItem`, `removeItem`. See [Storage](#storage). |
| `CookieStorage` | On a server, `CookieStorageAdapter` from `/server`, which sets `HttpOnly` cookies. In a browser, your own adapter. |

### Sign-up and sign-in

| Version 6 | Version 10 |
|---|---|
| `userPool.signUp(username, password, attributeList, validationData, callback)` | `signUp({ username, password, options: { userAttributes: { email }, validationData } })` |
| `cognitoUser.confirmRegistration(code, forceAliasCreation, callback)` | `confirmSignUp({ username, confirmationCode, options: { forceAliasCreation } })` |
| `cognitoUser.resendConfirmationCode(callback)` | `resendSignUpCode({ username })` |
| `cognitoUser.authenticateUser(authenticationDetails, callbacks)` | `signIn({ username, password })` |
| `cognitoUser.setAuthenticationFlowType('USER_PASSWORD_AUTH')` | `signIn({ username, password, options: { authFlowType: 'USER_PASSWORD_AUTH' } })` |
| `cognitoUser.initiateAuth(authenticationDetails, callbacks)` for custom auth | `signIn({ username, options: { authFlowType: 'CUSTOM_WITHOUT_SRP' } })` |
| The `mfaRequired`, `totpRequired`, `customChallenge`, `newPasswordRequired`, `selectMFAType` and `mfaSetup` callbacks | The `nextStep.signInStep` that `signIn` returns. See [Multi-step sign-in](#multi-step-sign-in). |
| `sendMFACode(code, callbacks)` | `confirmSignIn({ challengeResponse: code })` |
| `sendCustomChallengeAnswer(answer, callbacks)` | `confirmSignIn({ challengeResponse: answer })` |
| `completeNewPasswordChallenge(newPassword, attributes, callbacks)` | `confirmSignIn({ challengeResponse: newPassword, options: { userAttributes } })` |
| `sendMFASelectionAnswer('SOFTWARE_TOKEN_MFA', callbacks)` | `confirmSignIn({ challengeResponse: 'TOTP' })` |

### Session

| Version 6 | Version 10 |
|---|---|
| `userPool.getCurrentUser()` | `await getCurrentUser()`, which returns `{ username, userId, signInDetails }` |
| `cognitoUser.getSession(callback)` | `await fetchAuthSession()` |
| `cognitoUser.refreshSession(refreshToken, callback)` | Not needed. `fetchAuthSession` refreshes tokens when they're about to expire, or now with `{ forceRefresh: true }`. |
| `session.getAccessToken().getJwtToken()` | `tokens.accessToken.toString()`. The decoded claims are in `tokens.accessToken.payload`. The same goes for `idToken`. |
| `session.getRefreshToken().getToken()` | Not exposed. The SDK keeps the refresh token in storage and uses it itself. |
| `cognitoUser.signOut()` | `await signOut()`, which also revokes the refresh token |
| `cognitoUser.globalSignOut(callbacks)` | `await signOut({ global: true })` |
| `cognitoUser.deleteUser(callback)` | `await deleteUser()` |

### Passwords and attributes

| Version 6 | Version 10 |
|---|---|
| `changePassword(oldPassword, newPassword, callback)` | `updatePassword({ oldPassword, newPassword })` |
| `forgotPassword(callbacks)` | `resetPassword({ username })` |
| `confirmPassword(code, newPassword, callbacks)` | `confirmResetPassword({ username, confirmationCode, newPassword })` |
| `getUserAttributes(callback)` | `fetchUserAttributes()`, which returns `{ email: '…', … }` |
| `updateAttributes(attributeList, callback)` | `updateUserAttributes({ userAttributes: { name: 'value' } })`, or `updateUserAttribute` for one |
| `deleteAttributes(attributeNames, callback)` | `deleteUserAttributes({ userAttributeKeys })` |
| `getAttributeVerificationCode(name, callbacks)` | `sendUserAttributeVerificationCode({ userAttributeKey })` |
| `verifyAttribute(name, code, callbacks)` | `confirmUserAttribute({ userAttributeKey, confirmationCode })` |

### MFA

| Version 6 | Version 10 |
|---|---|
| `associateSoftwareToken(callbacks)` | `setUpTOTP()`, which returns `{ sharedSecret, getSetupUri }` |
| `verifySoftwareToken(code, deviceName, callbacks)` | `verifyTOTPSetup({ code, options: { friendlyDeviceName } })` |
| `setUserMfaPreference(smsSettings, totpSettings, callback)` | `updateMFAPreference({ sms, totp })`. See [MFA and TOTP](#mfa-and-totp). |
| `enableMFA` and `disableMFA` | `updateMFAPreference({ sms: 'ENABLED' })` and `updateMFAPreference({ sms: 'DISABLED' })` |
| `getMFAOptions` and the MFA fields of `getUserData` | `fetchMFAPreference()` |

### Not in version 10

- **Device management:** `setDeviceStatusRemembered`, `setDeviceStatusNotRemembered`, `getDevice`, `listDevices`,
  `forgetDevice` and `forgetSpecificDevice`. On pools that track devices, version 10 still confirms new devices
  and signs in with remembered ones the way version 6 does, using the same storage keys, so a device remembered
  by version 6 keeps working.
- **`appendToCognitoUserAgent`.**

## Development

```bash
npm run build       # ESM, CommonJS and type definitions
npm test            # unit tests
npm run typecheck   # source and tests
npm run lint

npm run test:integ  # integration tests against a real user pool
npm run test:e2e    # browser tests in Chromium

npm run apps:install  # install the packed SDK into the sample apps in apps/
npm run test:apps     # browser tests against a Vite app and a Next.js app built from that package
```

A pull request that changes what users get needs a changeset. Run `npx changeset`, pick the bump type and write a
one-line summary. Merging to `main` keeps a "Version Packages" pull request up to date, and merging that pull request
publishes the release to npm.

The integration, browser and sample app tests need a real user pool. `integ/support/env.ts` lists the environment
variables they read.

## License

Apache-2.0. See [LICENSE](./LICENSE) and [NOTICE](./NOTICE).
