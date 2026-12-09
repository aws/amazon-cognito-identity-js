import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: 'e2e',
  timeout: 120_000,
  workers: 1,
  fullyParallel: false,
  reporter: [['list']],
  use: {
    baseURL: 'http://localhost',
  },
  projects: [
    { name: 'chromium', use: { browserName: 'chromium' } },
  ],
});
