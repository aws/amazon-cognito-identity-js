import { defineConfig } from '@playwright/test';

const env: Record<string, string> = {
  ...Object.fromEntries(Object.entries(process.env).filter((entry): entry is [string, string] => entry[1] !== undefined)),
  VITE_POOL: process.env.E2E_POOL ?? '',
  VITE_CLIENT: process.env.E2E_CLIENT ?? '',
  NEXT_TELEMETRY_DISABLED: '1',
};

export default defineConfig({
  testDir: 'apps',
  testMatch: '*.spec.ts',
  timeout: 120_000,
  workers: 1,
  fullyParallel: false,
  reporter: [['list']],
  projects: [
    { name: 'chromium', use: { browserName: 'chromium' } },
  ],
  webServer: [
    {
      command: 'npm --prefix apps/browser run build && npm --prefix apps/browser run preview',
      url: 'http://127.0.0.1:4173',
      env,
      timeout: 180_000,
    },
    {
      command: 'npm --prefix apps/server run build && npm --prefix apps/server run start',
      url: 'http://127.0.0.1:4174',
      env,
      timeout: 300_000,
    },
  ],
});
