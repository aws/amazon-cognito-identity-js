import { expect, test } from '@playwright/test';
import { harnessConfig, openHarness } from './support/harness';

const config = harnessConfig();

test('signing out in one tab reaches the other tab', async ({ context }) => {
  const first = await context.newPage();
  const second = await context.newPage();
  await openHarness(first, config);
  await openHarness(second, config);

  const listenFor = async (page: typeof first): Promise<void> => {
    await page.evaluate(() => {
      const { CognitoAuth, CrossTabSync } = (window as any).cognito;
      const harness = (window as any).harness;

      const auth = new CognitoAuth(
        { userPoolId: harness.userPoolId, clientId: harness.clientId, region: harness.region },
        undefined,
        new CrossTabSync(harness.clientId),
      );

      (window as any).events = [];
      auth.listen((payload: { event: string }) => {
        (window as any).events.push(payload.event);
      });
      (window as any).auth = auth;
    });
  };

  await listenFor(first);
  await listenFor(second);

  await first.evaluate(async () => {
    const harness = (window as any).harness;
    await (window as any).auth.signIn({ username: harness.username, password: harness.password });
  });

  await second.waitForFunction(() => (window as any).events.includes('signedIn'), null, { timeout: 15000 });

  await first.evaluate(async () => {
    await (window as any).auth.signOut();
  });

  await second.waitForFunction(() => (window as any).events.includes('signedOut'), null, { timeout: 15000 });

  const sessionInSecond = await second.evaluate(async () => {
    const { tokens } = await (window as any).auth.fetchAuthSession();
    return Boolean(tokens);
  });

  expect(sessionInSecond).toBe(false);
});
