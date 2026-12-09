import { CognitoAuth, CognitoAuthError } from 'amazon-cognito-identity-js';

const auth = new CognitoAuth({
  userPoolId: import.meta.env.VITE_COGNITO_USER_POOL_ID,
  clientId: import.meta.env.VITE_COGNITO_CLIENT_ID,
});

const $ = (id) => document.getElementById(id);
const sections = ['signed-out', 'next-step', 'signed-in'];

function show(id) {
  for (const section of sections) $(section).hidden = section !== id;
}

function report(err) {
  console.error(err);
  if (err instanceof CognitoAuthError) {
    $('message').textContent = [`${err.name}: ${err.message}`, err.recoverySuggestion].filter(Boolean).join(' ');
  } else {
    $('message').textContent = String(err);
  }
}

function describe(nextStep) {
  switch (nextStep.signInStep) {
    case 'CONFIRM_SIGN_IN_WITH_TOTP_CODE':
      return 'Enter the code from your authenticator app.';
    case 'CONFIRM_SIGN_IN_WITH_EMAIL_CODE':
    case 'CONFIRM_SIGN_IN_WITH_SMS_CODE':
      return `Enter the code sent to ${nextStep.codeDeliveryDetails.destination}.`;
    case 'CONFIRM_SIGN_IN_WITH_NEW_PASSWORD_REQUIRED':
      return 'Choose a new password.';
    case 'CONTINUE_SIGN_IN_WITH_MFA_SELECTION':
      return `Choose an MFA method: ${nextStep.allowedMFATypes.join(', ')}.`;
    case 'CONTINUE_SIGN_IN_WITH_FIRST_FACTOR_SELECTION':
      return `Choose how to sign in: ${nextStep.availableFactors.join(', ')}.`;
    default:
      return `This example doesn't handle the ${nextStep.signInStep} step.`;
  }
}

async function render() {
  const { tokens } = await auth.fetchAuthSession();
  if (!tokens) return show('signed-out');
  const { username } = await auth.getCurrentUser();
  $('greeting').textContent = `Hello ${username}`;
  $('expiry').textContent = `The access token expires at ${new Date(tokens.accessToken.payload.exp * 1000).toLocaleTimeString()}.`;
  show('signed-in');
}

async function follow(result) {
  if (result.isSignedIn) return render();
  $('step-name').textContent = result.nextStep.signInStep;
  $('step-detail').textContent = describe(result.nextStep);
  $('answer').reset();
  show('next-step');
}

async function run(action) {
  $('message').textContent = '';
  try {
    await action();
  } catch (err) {
    report(err);
  }
}

$('sign-in').addEventListener('submit', (event) => {
  event.preventDefault();
  const form = new FormData(event.target);
  run(async () => follow(await auth.signIn({ username: form.get('username'), password: form.get('password') })));
});

$('passkey-sign-in').addEventListener('click', () => {
  const username = new FormData($('sign-in')).get('username');
  run(async () => follow(await auth.signIn({
    username,
    options: { authFlowType: 'USER_AUTH', preferredChallenge: 'WEB_AUTHN' },
  })));
});

$('answer').addEventListener('submit', (event) => {
  event.preventDefault();
  const answer = new FormData(event.target).get('answer');
  run(async () => follow(await auth.confirmSignIn({ challengeResponse: answer })));
});

$('add-passkey').addEventListener('click', () => run(async () => {
  await auth.associateWebAuthnCredential();
  $('message').textContent = 'Passkey added.';
}));

$('sign-out').addEventListener('click', () => run(() => auth.signOut()));

auth.listen(({ event }) => {
  if (event === 'signedIn' || event === 'signedOut' || event === 'tokenRefresh_failure') run(render);
});

run(render);
