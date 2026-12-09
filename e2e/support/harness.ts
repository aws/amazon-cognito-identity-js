import { build } from 'esbuild';
import type { CDPSession, Page } from '@playwright/test';

export interface HarnessConfig {
  userPoolId: string;
  clientId: string;
  region: string;
  username: string;
  password: string;
}

export function harnessConfig(): HarnessConfig {
  const required = (name: string): string => {
    const value = process.env[name];
    if (!value) {
      throw new Error(`${name} is not set. The browser suite needs the same pool as the integ suite.`);
    }
    return value;
  };

  const userPoolId = required('E2E_POOL');
  return {
    userPoolId,
    clientId: required('E2E_CLIENT'),
    region: userPoolId.split('_')[0],
    username: required('E2E_USER'),
    password: required('E2E_PASSWORD'),
  };
}

let bundled: Promise<string> | null = null;

function sdkBundle(): Promise<string> {
  bundled ??= build({
    entryPoints: ['e2e/support/entry.ts'],
    bundle: true,
    format: 'iife',
    globalName: 'cognito',
    platform: 'browser',
    target: 'chrome120',
    write: false,
  }).then((result) => result.outputFiles[0].text);

  return bundled;
}

const PAGE = '<!doctype html><html><head><meta charset="utf-8"><title>v10</title></head><body></body></html>';

export async function openHarness(page: Page, config: HarnessConfig): Promise<void> {
  await page.route('http://localhost/', (route) => route.fulfill({
    status: 200,
    contentType: 'text/html; charset=utf-8',
    body: PAGE,
  }));

  await page.goto('http://localhost/');
  await page.addScriptTag({ content: await sdkBundle() });
  await page.evaluate((value) => {
    (window as unknown as { harness: HarnessConfig }).harness = value;
  }, config);
}

export async function addVirtualAuthenticator(page: Page): Promise<CDPSession> {
  const session = await page.context().newCDPSession(page);
  await session.send('WebAuthn.enable');
  await session.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  return session;
}
