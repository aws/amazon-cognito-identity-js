import { createInterface } from 'node:readline/promises';
import { stdin, stdout } from 'node:process';
import { CognitoAuth, CognitoAuthError } from 'amazon-cognito-identity-js';

const { COGNITO_USER_POOL_ID: userPoolId, COGNITO_CLIENT_ID: clientId } = process.env;
if (!userPoolId || !clientId) {
  console.error('Set COGNITO_USER_POOL_ID and COGNITO_CLIENT_ID.');
  process.exit(1);
}

const prompt = createInterface({ input: stdin, output: stdout });

async function answer(nextStep) {
  switch (nextStep.signInStep) {
    case 'CONFIRM_SIGN_IN_WITH_TOTP_CODE':
      return prompt.question('Code from your authenticator app: ');
    case 'CONFIRM_SIGN_IN_WITH_EMAIL_CODE':
    case 'CONFIRM_SIGN_IN_WITH_SMS_CODE':
      return prompt.question(`Code sent to ${nextStep.codeDeliveryDetails.destination}: `);
    case 'CONFIRM_SIGN_IN_WITH_NEW_PASSWORD_REQUIRED':
      return prompt.question('Choose a new password: ');
    case 'CONTINUE_SIGN_IN_WITH_MFA_SELECTION':
      return prompt.question(`MFA method (${nextStep.allowedMFATypes.join(', ')}): `);
    case 'CONTINUE_SIGN_IN_WITH_TOTP_SETUP':
      console.log(`Add this key to your authenticator app: ${nextStep.totpSetupDetails.sharedSecret}`);
      return prompt.question('Code from your authenticator app: ');
    default:
      throw new Error(`This example doesn't handle the ${nextStep.signInStep} step.`);
  }
}

try {
  const auth = new CognitoAuth({ userPoolId, clientId });
  const username = await prompt.question('Username: ');
  const password = await prompt.question('Password: ');

  let result = await auth.signIn({ username, password });
  while (!result.isSignedIn) {
    result = await auth.confirmSignIn({ challengeResponse: await answer(result.nextStep) });
  }

  const user = await auth.getCurrentUser();
  const { tokens } = await auth.fetchAuthSession();
  const expires = new Date(tokens.accessToken.payload.exp * 1000);
  console.log(`Signed in as ${user.username}. The access token expires at ${expires.toISOString()}.`);

  await auth.signOut();
  console.log('Signed out.');
} catch (err) {
  if (!(err instanceof CognitoAuthError)) throw err;
  console.error(`${err.name}: ${err.message}`);
  if (err.recoverySuggestion) console.error(err.recoverySuggestion);
  process.exitCode = 1;
} finally {
  prompt.close();
}
