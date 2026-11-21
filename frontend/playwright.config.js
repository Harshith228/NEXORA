import { defineConfig } from '@playwright/test'

// Browser end-to-end tests against the RUNNING local stack (scripts/run_all.ps1: SaaS API https://127.0.0.1:8443,
// SaaS Orchestrator http://127.0.0.1:5173, sign-in/onboarding http://127.0.0.1:5175, demo mode, synthetic users).
//   npx playwright test   (E2E_BASE_URL / E2E_ONBOARD_URL / E2E_DEMO_PASSWORD override the defaults)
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
