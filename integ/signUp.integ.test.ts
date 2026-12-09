import { randomBytes } from 'node:crypto';
import { CognitoAuth } from '../src/auth';
import { integEnv, memStore } from './support/env';

const env = integEnv();
const config = { userPoolId: env.userPoolId, clientId: env.clientId, region: env.region };

describe('sign-up against a real user pool', () => {
  test('a pool that confirms on sign-up reports DONE rather than asking for a code', async () => {
    const auth = new CognitoAuth(config, memStore());
    const username = `v10-sdk-integ-signup-${randomBytes(4).toString('hex')}`;
    const password = `Integ_${randomBytes(12).toString('base64url')}_1aA`;

    const out = await auth.signUp({
      username,
      password,
      options: { userAttributes: { email: `${username}@example.com` } },
    });

    expect(out.nextStep.signUpStep).toBe('DONE');

    const session = new CognitoAuth(config, memStore());
    await session.signIn({ username, password });
    await session.deleteUser();
  }, 60000);

  test('autoSignIn signs the new user in without a second password prompt', async () => {
    const auth = new CognitoAuth(config, memStore());
    const username = `v10-sdk-integ-auto-${randomBytes(4).toString('hex')}`;
    const password = `Integ_${randomBytes(12).toString('base64url')}_1aA`;

    const out = await auth.signUp({
      username,
      password,
      options: { userAttributes: { email: `${username}@example.com` }, autoSignIn: true },
    });

    expect(out.nextStep.signUpStep).toBe('COMPLETE_AUTO_SIGN_IN');

    const signedIn = await auth.autoSignIn();
    expect(signedIn.isSignedIn).toBe(true);
    expect((await auth.getCurrentUser()).username).toBe(username);

    await auth.deleteUser();
  }, 60000);

  test('a username outside the test prefix is refused by the pool trigger', async () => {
    const auth = new CognitoAuth(config, memStore());
    const password = `Integ_${randomBytes(12).toString('base64url')}_1aA`;

    await expect(auth.signUp({ username: `outsider-${randomBytes(4).toString('hex')}`, password }))
      .rejects.toThrow(/v10-sdk-integ-/);
  }, 60000);
});
