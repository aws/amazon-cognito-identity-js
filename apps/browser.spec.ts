import { expect, test } from '@playwright/test';
import type { Page } from '@playwright/test';
import { harnessConfig } from '../e2e/support/harness';

const config = harnessConfig();
const APP = 'http://localhost:4173/';

async function signIn(page: Page): Promise<void> {
  await page.fill('#username', config.username);
  await page.fill('#password', config.password);
  await page.click('#sign-in');
  await expect(page.locator('#status')).toHaveText(`Signed in as ${config.username}`);
}

test('the packed SDK in a Vite app signs in, survives a reload, refreshes and signs out', async ({ page }) => {
  await page.goto(APP);
  await expect(page.locator('#status')).toHaveText('Signed out');

  await signIn(page);
  const firstToken = await page.locator('#token').textContent();

  await page.reload();
  await expect(page.locator('#status')).toHaveText(`Signed in as ${config.username}`);
  await expect(page.locator('#token')).toHaveText(firstToken ?? '');

  await page.click('#refresh');
  await expect(page.locator('#token')).not.toHaveText(firstToken ?? '');
  await expect(page.locator('#error')).toHaveText('');

  await page.click('#sign-out');
  await expect(page.locator('#status')).toHaveText('Signed out');
  await page.reload();
  await expect(page.locator('#status')).toHaveText('Signed out');
});

test('a second tab of the Vite app follows sign-in and sign-out', async ({ context }) => {
  const tabA = await context.newPage();
  const tabB = await context.newPage();
  await tabA.goto(APP);
  await tabB.goto(APP);
  await expect(tabB.locator('#status')).toHaveText('Signed out');

  await signIn(tabA);
  await expect(tabB.locator('#status')).toHaveText(`Signed in as ${config.username}`);

  await tabA.click('#sign-out');
  await expect(tabB.locator('#status')).toHaveText('Signed out');
});
