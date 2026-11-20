import { defineConfig } from '@playwright/test'

// Browser end-to-end tests against the RUNNING local stack (scripts/run_all.ps1: SaaS on https://localhost:8443,
// SaaS UI on http://localhost:5173, demo mode with synthetic users). Uses the locally installed Chrome.
//   npx playwright test            (E2E_BASE_URL / E2E_DEMO_PASSWORD override the defaults)
export default defineConfig({
  testDir: './e2e',
  timeout: 90_000,
  expect: { timeout: 15_000 },
  workers: 1,                     // tests share one live database and per-client rate limits
  retries: 0,
  reporter: [['list']],
  use: {
    baseURL: process.env.E2E_BASE_URL || 'http://localhost:5173',
    channel: 'chrome',
    headless: true,
    viewport: { width: 1440, height: 900 },
    trace: 'retain-on-failure',
  },
})
