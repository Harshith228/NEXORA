import { expect, test } from '@playwright/test'
import { APPLICANT_PASSWORD, ONBOARD, USERS, signIn, unique } from './helpers'

test('admin generates a link; an employee requests access through it; the request is attributed; revoke kills the link', async ({ page, browser }) => {
  await signIn(page, USERS.admin)
  await expect(page).toHaveURL(/\/$/)
  await page.getByRole('link', { name: /Access Requests/ }).click()
  await page.getByRole('button', { name: 'Access links' }).click()
  await page.getByPlaceholder('e.g. SRE team onboarding').fill('e2e link')
  await page.getByPlaceholder('company.com, company.co.uk').fill('example.test')
  await page.getByRole('button', { name: 'Create access link' }).click()
  const url = await page.getByLabel('Access link', { exact: true }).inputValue()
  expect(url).toMatch(/\/request-access\/org_[A-Za-z0-9_-]+$/)
  await expect(page.getByRole('button', { name: 'Copy access link' }).first()).toBeVisible()   // copy again later

  // the employee opens it (signed out, separate browser)
  const ctx = await browser.newContext()
  const emp = await ctx.newPage()
  const email = unique('e2e-link-')
  await emp.goto(url)
  await expect(emp).toHaveURL(/\/register$/)                            // token stripped from the address bar
  await expect(emp.getByText('Customer Alpha')).toBeVisible()
  await expect(emp.getByText('Platform Operator')).toHaveCount(0)
  await emp.locator('#fullname').fill('Linked Employee')
  await emp.locator('#email').fill(email)
  await emp.getByText('Incident Responder', { exact: true }).click()
  await emp.locator('#new-password').fill(APPLICANT_PASSWORD)
  await emp.locator('#confirm-password').fill(APPLICANT_PASSWORD)
  await emp.getByRole('button', { name: 'Create account and request access' }).click()
  await expect(emp.getByRole('heading', { name: 'Check your inbox' })).toBeVisible()
  const verify = await emp.getByRole('link', { name: 'Open the verification link' }).getAttribute('href')
  await emp.goto(verify)
  await expect(emp.getByRole('heading', { name: 'Awaiting approval' })).toBeVisible()
  await expect(emp.getByText("administrator must approve your account")).toBeVisible()

  // the admin sees it under that link, then revokes the link
  await page.reload()
  await page.getByRole('button', { name: 'Access links' }).click()
  const row = page.getByRole('row', { name: /e2e link/ }).first()
  await row.getByRole('button', { name: /1 \(1 open\)/ }).click()
  await expect(page.getByRole('row', { name: new RegExp(email) })).toBeVisible()
  await page.getByRole('button', { name: 'Access links' }).click()
  await page.getByRole('row', { name: /e2e link/ }).first().getByRole('button', { name: 'Revoke' }).click()
  await expect(page.getByRole('row', { name: /e2e link/ }).first()).toContainText('revoked')
  await emp.goto(url)
  await expect(emp.getByText('invalid or has expired')).toBeVisible()
  await ctx.close()
})

test('the public Request Access page explains the options and never lists organisations', async ({ page }) => {
  await page.goto(`${ONBOARD}/login`)
  await page.getByRole('link', { name: 'Request access' }).click()
  await expect(page).toHaveURL(/\/request-access$/)
  await expect(page.getByRole('heading', { name: 'Request access' })).toBeVisible()
  await expect(page.locator('body')).not.toContainText('Customer Alpha')
  await page.getByLabel('Have an access link?').fill('https://x.example/request-access/org_not_a_real_token_123')
  await page.getByRole('button', { name: 'Open' }).click()
  await expect(page.getByText('invalid or has expired')).toBeVisible()
})

test('roles without review permission cannot reach access management', async ({ page }) => {
  await signIn(page, USERS.viewer)
  await expect(page).toHaveURL(/\/$/)
  await expect(page.getByRole('link', { name: /Access Requests/ })).toHaveCount(0)
  await page.evaluate(() => { window.history.pushState({}, '', '/admin/access-requests'); window.dispatchEvent(new PopStateEvent('popstate')) })
  await expect(page.getByText('Administrators only')).toBeVisible()
})
