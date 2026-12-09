import { CognitoAuth } from 'amazon-cognito-identity-js';

const auth = new CognitoAuth({
  userPoolId: import.meta.env.VITE_POOL,
  clientId: import.meta.env.VITE_CLIENT,
});

const byId = (id) => document.getElementById(id);

async function render() {
  const { tokens } = await auth.fetchAuthSession();
  byId('status').textContent = tokens ? `Signed in as ${tokens.accessToken.payload.username}` : 'Signed out';
  byId('token').textContent = tokens ? String(tokens.accessToken.payload.jti) : '';
  byId('sign-in-form').hidden = Boolean(tokens);
  byId('session').hidden = !tokens;
}

async function run(action) {
  byId('error').textContent = '';
  try {
    await action();
  } catch (error) {
    byId('error').textContent = `${error.name}: ${error.message}`;
  }
  await render();
}

byId('sign-in-form').addEventListener('submit', (event) => {
  event.preventDefault();
  void run(async () => {
    const out = await auth.signIn({ username: byId('username').value, password: byId('password').value });
    if (!out.isSignedIn) throw new Error(`Sign-in stopped at ${out.nextStep.signInStep}`);
  });
});
byId('refresh').addEventListener('click', () => void run(() => auth.fetchAuthSession({ forceRefresh: true })));
byId('sign-out').addEventListener('click', () => void run(() => auth.signOut()));

auth.listen(() => void render());
void run(() => auth.fetchAuthSession());
