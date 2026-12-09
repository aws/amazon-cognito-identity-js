import { expect, test } from '@playwright/test';
import { harnessConfig } from '../e2e/support/harness';

const config = harnessConfig();
const APP = 'http://localhost:4174/';
const secretClient = process.env.E2E_SECRET_CLIENT;
if (!secretClient || !process.env.E2E_SECRET) {
  throw new Error('E2E_SECRET_CLIENT and E2E_SECRET are not set. The server app signs in with the confidential client.');
}

test('the packed server entry in a Next.js app keeps the session in HttpOnly cookies', async ({ page, context }) => {
  await page.goto(APP);
  await expect(page.locator('#status')).toHaveText('Signed out');

  await page.fill('#username', config.username);
  await page.fill('#password', config.password);
  await page.click('#sign-in');
  await expect(page.locator('#status')).toHaveText(`Signed in as ${config.username}`);

  const accessCookie = (await context.cookies(APP)).find((cookie) => cookie.name === `CognitoAuth.${secretClient}.accessToken`);
  expect(accessCookie?.httpOnly).toBe(true);
  expect(await page.evaluate(() => document.cookie)).not.toContain('CognitoAuth.');

  const firstToken = await page.locator('#token').textContent();
  await page.click('#refresh');
  await expect(page.locator('#token')).not.toHaveText(firstToken ?? '');
  await expect(page.locator('#error')).toHaveText('');

  await page.click('#sign-out');
  await expect(page.locator('#status')).toHaveText('Signed out');
  expect((await context.cookies(APP)).filter((cookie) => cookie.name.startsWith('CognitoAuth.'))).toEqual([]);
});
