import { expect } from '@playwright/test'

export const DEMO_PASSWORD = process.env.E2E_DEMO_PASSWORD || 'Demo#2026'      // synthetic demo-mode password
export const APP = process.env.E2E_BASE_URL || 'http://localhost:5173'           // SaaS Orchestrator
export const ONBOARD = process.env.E2E_ONBOARD_URL || 'http://localhost:5175'     // the only sign-in page
const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')
export const ONBOARD_LOGIN = new RegExp(`^${escapeRe(ONBOARD)}/login$`)
export const USERS = {
  operator: 'operator@nexora.demo.test',
  admin: 'admin@alpha.demo.test',
  betaAdmin: 'admin@beta.demo.test',
  responder: 'responder@alpha.demo.test',
  viewer: 'viewer@alpha.demo.test',
}
export const unique = (prefix) => `${prefix}${Date.now().toString(36)}${Math.floor(Math.random() * 1e4)}@example.test`
export const APPLICANT_PASSWORD = 'E2e-Applicant-SYNTH-48'

export function trackErrors(page) {
  const errors = []
  page.on('pageerror', (e) => errors.push(`pageerror: ${e}`))
  page.on('response', (r) => { if (r.url().includes('/api/') && r.status() >= 500) errors.push(`${r.status()} ${r.url()}`) })
  return errors
}

/** Sign in through the unified onboarding site. via 'app' (default) starts at the SaaS Orchestrator and is handed
 *  back to it with a one-time code; via 'onboard' signs in on the onboarding site itself (accounts without an app). */
export async function signIn(page, email, password = DEMO_PASSWORD, { remember = false, via = 'app' } = {}) {
  if (via === 'app' && !page.url().startsWith(ONBOARD)) {
    await page.goto(`${APP}/`)
    await page.waitForURL(ONBOARD_LOGIN)
  } else if (!ONBOARD_LOGIN.test(page.url())) {
    await page.goto(`${ONBOARD}/login`)
  }
  await page.locator('#identifier').fill(email)
  await page.locator('#password').fill(password)
  if (remember) await page.getByRole('checkbox').check()
  await page.getByRole('button', { name: 'Sign in' }).click()
}

export async function expectNoEmptyAlerts(page) {
  const empty = await page.evaluate(() => [...document.querySelectorAll('[role=alert]')].filter((e) => !e.textContent.trim()).length)
  expect(empty, 'empty alert boxes').toBe(0)
}

// SPA navigation that keeps the in-memory access token (a full reload re-uses the refresh cookie instead)
export async function navigate(page, path) {
  await page.evaluate((p) => { window.history.pushState({}, '', p); window.dispatchEvent(new PopStateEvent('popstate')) }, path)
}

/** Create + verify an applicant account through the UI (demo mode shows the verification link on screen). */
export async function createVerifiedApplicant(page, email, name = 'E2E Applicant') {
  await page.goto(`${ONBOARD}/register`)
  await page.locator('#fullname').fill(name)
  await page.locator('#email').fill(email)
  await page.locator('#new-password').fill(APPLICANT_PASSWORD)
  await page.locator('#confirm-password').fill(APPLICANT_PASSWORD)
  await page.getByRole('button', { name: 'Create account', exact: true }).click()
  await expect(page.getByRole('heading', { name: 'Check your inbox' })).toBeVisible()
  const verify = await page.getByRole('link', { name: 'Open the verification link' }).getAttribute('href')
  await page.goto(verify)
  await expect(page.getByRole('heading', { name: 'E-mail verified' })).toBeVisible()
}
