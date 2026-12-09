import { randomBytes } from 'node:crypto';
import { expect, test } from '@playwright/test';
import { addVirtualAuthenticator, harnessConfig, openHarness } from './support/harness';

const config = harnessConfig();

let created: { username: string; password: string } | undefined;

test.afterEach(async ({ page }) => {
  if (!created) {
    return;
  }

  const target = created;
  created = undefined;

  try {
    await page.evaluate(async ({ username, password }) => {
      const { CognitoAuth } = (window as any).cognito;
      const harness = (window as any).harness;
      const auth = new CognitoAuth({
        userPoolId: harness.userPoolId,
        clientId: harness.clientId,
        region: harness.region,
      });
      await auth.signIn({ username, password });
      await auth.deleteUser();
    }, target);
  } catch {
    return;
  }
});

test('a passkey registers, signs the user in, and can be deleted', async ({ page }) => {
  await openHarness(page, config);
  await addVirtualAuthenticator(page);

  const username = `v10-sdk-integ-passkey-${randomBytes(4).toString('hex')}`;
  const password = `Integ_${randomBytes(12).toString('base64url')}_1aA`;
  created = { username, password };

  const result = await page.evaluate(async ({ username, password }) => {
    const { CognitoAuth } = (window as any).cognito;
    const harness = (window as any).harness;
    const settings = {
      userPoolId: harness.userPoolId,
      clientId: harness.clientId,
      region: harness.region,
    };

    await new CognitoAuth(settings).signUp({
      username,
      password,
      options: { userAttributes: { email: `${username}@example.com` } },
    });

    const withPassword = new CognitoAuth(settings);
    await withPassword.signIn({ username, password });
    const before = await withPassword.listWebAuthnCredentials();
    await withPassword.associateWebAuthnCredential();
    const registered = await withPassword.listWebAuthnCredentials();
    await withPassword.signOut();

    const withPasskey = new CognitoAuth(settings);
    const out = await withPasskey.signIn({
      username,
      options: { authFlowType: 'USER_AUTH', preferredChallenge: 'WEB_AUTHN' },
    });
    const signedInAs = await withPasskey.getCurrentUser();

    await withPasskey.deleteWebAuthnCredential({
      credentialId: registered.credentials[0].credentialId,
    });
    const remaining = await withPasskey.listWebAuthnCredentials();

    await withPasskey.deleteUser();

    return {
      username,
      beforeCount: before.credentials.length,
      registeredCount: registered.credentials.length,
      relyingPartyId: registered.credentials[0]?.relyingPartyId,
      signedInWithPasskey: out.isSignedIn,
      signedInAs: signedInAs.username,
      remainingCount: remaining.credentials.length,
    };
  }, { username, password });

  expect(result.beforeCount).toBe(0);
  expect(result.registeredCount).toBe(1);
  expect(result.relyingPartyId).toBe('localhost');
  expect(result.signedInWithPasskey).toBe(true);
  expect(result.signedInAs).toBe(result.username);
  expect(result.remainingCount).toBe(0);
});
