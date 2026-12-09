# Examples

Small apps that use `amazon-cognito-identity-js` against your own user pool. Each one is self-contained: copy its
folder, install, and run.

| Example | What it shows |
|---|---|
| [`node`](./node) | A command-line sign-in that answers MFA and new-password steps, then reads the session and signs out. |
| [`express`](./express) | A server that keeps the session in `HttpOnly` cookies, with sign-in, the next sign-in step, a signed-in page and sign-out. |
| [`browser`](./browser) | A page with password and passkey sign-in, the next sign-in step, adding a passkey, and sign-out that reaches other tabs. |

## What you need

- A user pool and an app client. The `node` and `browser` examples need a client without a secret. The `express`
  example works with either.
- `ALLOW_USER_SRP_AUTH` and `ALLOW_REFRESH_TOKEN_AUTH` in the app client's authentication flows. Passkey sign-in in the
  `browser` example also needs `ALLOW_USER_AUTH`, `WEB_AUTHN` in the user pool's allowed first factors, and `localhost`
  as the relying party ID.
- A confirmed user to sign in with.
- Node 20 or later.

## Run them

```bash
cd examples/node
npm install
COGNITO_USER_POOL_ID=us-east-1_abcdefghi COGNITO_CLIENT_ID=1h57kf5cpq17m0eml12EXAMPLE npm start
```

The password is shown as you type it.

```bash
cd examples/express
npm install
COGNITO_USER_POOL_ID=us-east-1_abcdefghi COGNITO_CLIENT_ID=1h57kf5cpq17m0eml12EXAMPLE npm start
```

Set `COGNITO_CLIENT_SECRET` too if the app client has a secret. Open http://localhost:3000. The session cookies are
marked `Secure`, which Chrome and Firefox accept on `http://localhost`.

```bash
cd examples/browser
npm install
VITE_COGNITO_USER_POOL_ID=us-east-1_abcdefghi VITE_COGNITO_CLIENT_ID=1h57kf5cpq17m0eml12EXAMPLE npm run dev
```

Open http://localhost:5173. Use `localhost`, not `127.0.0.1`, so passkeys match the relying party ID.

The servers listen on `127.0.0.1` only.

To try an example against your local checkout of the SDK instead of the published package, run `npm run build` in
the repository root and then `npm install ../..` in the example's folder.
