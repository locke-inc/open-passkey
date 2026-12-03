import { defineConfig } from '@playwright/test';
export default defineConfig({
  testDir: '.', testMatch: 'provider.spec.ts', workers: 1, retries: 0,
  reporter: 'line', timeout: 45000,
  outputDir: process.env.PROVIDER_TEST_OUTPUT || '/tmp/open-passkey-provider-results',
});
