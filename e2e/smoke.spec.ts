import { expect, test } from '@playwright/test';
import { harnessConfig, openHarness } from './support/harness';

const config = harnessConfig();

test('the browser bundle signs in against the real pool', async ({ page }) => {
  await openHarness(page, config);

  const result = await page.evaluate(async () => {
    const { CognitoAuth, localStorageAdapter } = (window as any).cognito;
    const harness = (window as any).harness;

    const auth = new CognitoAuth(
      { userPoolId: harness.userPoolId, clientId: harness.clientId, region: harness.region },
      undefined,
    );

    const out = await auth.signIn({ username: harness.username, password: harness.password });
    const session = await auth.fetchAuthSession();
    const user = await auth.getCurrentUser();
    const storedKeys = Object.keys(localStorage).filter((key) => key.startsWith('CognitoIdentityServiceProvider.'));

    await auth.signOut();

    return {
      isSignedIn: out.isSignedIn,
      hasTokens: Boolean(session.tokens),
      username: user.username,
      storedKeys: storedKeys.length,
      usesLocalStorage: Boolean(localStorageAdapter),
      afterSignOut: Object.keys(localStorage).filter((key) => key.startsWith('CognitoIdentityServiceProvider.')).length,
    };
  });

  expect(result.isSignedIn).toBe(true);
  expect(result.hasTokens).toBe(true);
  expect(result.username).toBe(config.username);
  expect(result.storedKeys).toBeGreaterThan(0);
  expect(result.afterSignOut).toBe(0);
});
