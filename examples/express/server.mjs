import express from 'express';
import { rateLimit } from 'express-rate-limit';
import { NotAuthorizedException, UserNotFoundException } from 'amazon-cognito-identity-js';
import { createCognitoServerAuth, CookieStorageAdapter } from 'amazon-cognito-identity-js/server';

const { COGNITO_USER_POOL_ID: userPoolId, COGNITO_CLIENT_ID: clientId, COGNITO_CLIENT_SECRET: clientSecret } = process.env;
if (!userPoolId || !clientId) {
  console.error('Set COGNITO_USER_POOL_ID and COGNITO_CLIENT_ID, and COGNITO_CLIENT_SECRET if the app client has a secret.');
  process.exit(1);
}

const serverAuth = createCognitoServerAuth({ userPoolId, clientId, clientSecret });

const STEPS = {
  CONFIRM_SIGN_IN_WITH_TOTP_CODE: 'Code from your authenticator app',
  CONFIRM_SIGN_IN_WITH_EMAIL_CODE: 'Code from your email',
  CONFIRM_SIGN_IN_WITH_SMS_CODE: 'Code from your text message',
  CONFIRM_SIGN_IN_WITH_NEW_PASSWORD_REQUIRED: 'New password',
};

const escape = (text) => String(text).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const page = (body) => `<!doctype html><meta charset="utf-8"><title>Cognito example</title>${body}`;

function storageFor(req) {
  const storage = new CookieStorageAdapter(clientId);
  storage.loadFromRequest(req.headers.cookie ?? '');
  return storage;
}

function loginPage(error) {
  return page(`
    <h1>Sign in</h1>
    ${error ? `<p>${escape(error)}</p>` : ''}
    <form method="post" action="/login">
      <input name="username" placeholder="Username" autocomplete="username" required>
      <input name="password" type="password" placeholder="Password" autocomplete="current-password" required>
      <button>Sign in</button>
    </form>`);
}

function nextStepPage(step) {
  return page(`
    <h1>${escape(STEPS[step])}</h1>
    <form method="post" action="/login/next">
      <input name="answer" type="${step.includes('PASSWORD') ? 'password' : 'text'}" autocomplete="one-time-code" required>
      <button>Continue</button>
    </form>`);
}

function failureMessage(err) {
  console.error(err);
  if (err instanceof NotAuthorizedException || err instanceof UserNotFoundException) {
    return 'Incorrect username or password.';
  }
  return 'Sign-in failed. Try again.';
}

function afterSignIn(res, { isSignedIn, nextStep }) {
  if (isSignedIn) return res.redirect(303, '/');
  if (!(nextStep.signInStep in STEPS)) return res.send(loginPage(`This example doesn't handle the ${nextStep.signInStep} step.`));
  return res.redirect(303, `/login/next?step=${nextStep.signInStep}`);
}

const app = express();
app.disable('x-powered-by');
app.use(rateLimit({ windowMs: 15 * 60 * 1000, limit: 100, standardHeaders: 'draft-8', legacyHeaders: false }));
app.use(express.urlencoded({ extended: false }));
app.use((_req, res, next) => {
  res.set('Content-Security-Policy', "default-src 'none'; form-action 'self'; frame-ancestors 'none'");
  next();
});

app.get('/', async (req, res) => {
  const storage = storageFor(req);
  const auth = serverAuth.forRequest(storage);
  let tokens;
  try {
    ({ tokens } = await auth.fetchAuthSession());
  } finally {
    res.append('Set-Cookie', storage.getSetCookieHeaders());
  }
  if (!tokens) return res.redirect(303, '/login');

  const { username } = await auth.getCurrentUser();
  res.send(page(`
    <h1>Hello ${escape(username)}</h1>
    <form method="post" action="/logout"><button>Sign out</button></form>`));
});

app.get('/login', (_req, res) => res.send(loginPage()));

app.post('/login', async (req, res) => {
  const storage = new CookieStorageAdapter(clientId);
  try {
    const result = await serverAuth.forRequest(storage).signIn({ username: req.body.username, password: req.body.password });
    res.append('Set-Cookie', storage.getSetCookieHeaders());
    afterSignIn(res, result);
  } catch (err) {
    res.status(400).send(loginPage(failureMessage(err)));
  }
});

app.get('/login/next', (req, res) => {
  const step = String(req.query.step);
  if (!(step in STEPS)) return res.redirect(303, '/login');
  res.send(nextStepPage(step));
});

app.post('/login/next', async (req, res) => {
  const storage = storageFor(req);
  try {
    const result = await serverAuth.forRequest(storage).confirmSignIn({ challengeResponse: req.body.answer });
    res.append('Set-Cookie', storage.getSetCookieHeaders());
    afterSignIn(res, result);
  } catch (err) {
    res.append('Set-Cookie', storage.getSetCookieHeaders());
    res.status(400).send(loginPage(failureMessage(err)));
  }
});

app.post('/logout', async (req, res) => {
  const storage = storageFor(req);
  await serverAuth.forRequest(storage).signOut();
  res.append('Set-Cookie', storage.getSetCookieHeaders());
  res.redirect(303, '/login');
});

const port = Number(process.env.PORT ?? 3000);
app.listen(port, '127.0.0.1', () => console.log(`Open http://localhost:${port}`));
