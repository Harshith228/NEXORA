// Playwright config for the e2e specs in this folder (CommonJS: see package.json here - Playwright 1.49's ES-module
// loader hangs under Node 24). Runs against the RUNNING local stack (scripts/run_all.ps1):
//   SaaS API https://127.0.0.1:8443 · SaaS Orchestrator http://localhost:5173 · sign-in/onboarding http://localhost:5175 (the redirect allow-list is exact: use these hosts)
//   npx playwright test --config e2e/playwright.config.js     (E2E_BASE_URL / E2E_ONBOARD_URL / E2E_DEMO_PASSWORD)
const { defineConfig } = require('@playwright/test')

module.exports = defineConfig({
  testDir: '.',
  timeout: 90_000,
  expect: { timeout: 15_000 },
  workers: 1,                     // tests share one live database and per-client rate limits
  retries: 0,
  reporter: [['list']],
  outputDir: '../test-results',
  use: {
    baseURL: process.env.E2E_BASE_URL || 'http://localhost:5173',
    channel: 'chrome',
    headless: true,
    viewport: { width: 1440, height: 900 },
    trace: 'retain-on-failure',
  },
})
