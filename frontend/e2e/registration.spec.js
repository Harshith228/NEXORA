import { expect, test } from '@playwright/test'
import { APP, APPLICANT_PASSWORD, ONBOARD, USERS, createVerifiedApplicant, signIn, trackErrors, unique } from './helpers'

async function adminDecides(browser, applicant, decision, role) {
  const ctx = await browser.newContext()
  const page = await ctx.newPage()
  await signIn(page, USERS.admin)
  await expect(page).toHaveURL(/\/$/)
  await page.getByRole('link', { name: /Access Requests/ }).click()
  await page.getByRole('button', { name: `${decision === 'approve' ? 'Approve' : 'Reject'} ${applicant}` }).click()
  if (decision === 'approve') {
    if (role) await page.getByRole('dialog').getByText(role, { exact: true }).click()
    await page.getByRole('button', { name: 'Approve and activate' }).click()
  } else {
    await page.getByRole('dialog').locator('textarea').fill('not on the team roster')
    await page.getByRole('button', { name: 'Reject request' }).click()
  }
  await expect(page.getByRole('dialog')).toHaveCount(0)
  await ctx.close()
}

test('create account -> verify -> pending -> request access -> admin approves a different role -> sign in', async ({ page, browser }) => {
  const errors = trackErrors(page)
  const email = unique('e2e-ok-')
  await page.goto(`${ONBOARD}/login`)
  await page.getByRole('link', { name: 'Create account' }).click()
  await expect(page).toHaveURL(/\/register$/)
  await expect(page.getByText('Platform Operator')).toHaveCount(0)
  await createVerifiedApplicant(page, email)
  await signIn(page, email, APPLICANT_PASSWORD, { via: 'onboard' })
  await expect(page).toHaveURL(/\/request-access$/)                   // pending account: no monitoring app
  await page.goto(`${APP}/`)                                            // the SaaS refuses it -> back to request access
  await expect(page).toHaveURL(/\/request-access$/)
  await page.getByRole('combobox').selectOption({ label: 'Customer Alpha' })
  await expect(page.getByText('Platform Operator')).toHaveCount(0)
  await page.getByText('Tenant Admin', { exact: true }).click()          // the applicant only REQUESTS a role
  await page.getByRole('button', { name: 'Request access' }).click()
  await expect(page.getByText('Waiting for administrator approval')).toBeVisible()
  await adminDecides(browser, email, 'approve', 'Viewer')              // the administrator decides the final role
  await expect(page).toHaveURL(/localhost:5173\/$/, { timeout: 30_000 })   // approval noticed -> handed to the SaaS
  await expect(page.getByRole('link', { name: 'Users & Access' })).toHaveCount(0)   // viewer, not admin
  expect(errors).toEqual([])
})

test('rejected request: the account stays without access and sees the decision', async ({ page, browser }) => {
  const email = unique('e2e-no-')
  await createVerifiedApplicant(page, email)
  await signIn(page, email, APPLICANT_PASSWORD, { via: 'onboard' })
  await expect(page).toHaveURL(/\/request-access$/)
  await page.getByRole('combobox').selectOption({ label: 'Customer Alpha' })
  await page.getByRole('button', { name: 'Request access' }).click()
  await expect(page.getByText('Waiting for administrator approval')).toBeVisible()
  await adminDecides(browser, email, 'reject')
  await page.reload()
  await expect(page.getByText('Not approved')).toBeVisible({ timeout: 20_000 })
  await expect(page.getByText('Reason: not on the team roster')).toBeVisible()
  await page.goto(`${APP}/incidents`)
  await expect(page).toHaveURL(/\/request-access$/)
})

test('sign-in before verifying the e-mail is refused with a clear message', async ({ page }) => {
  const email = unique('e2e-unv-')
  await page.goto(`${ONBOARD}/register`)
  await page.locator('#fullname').fill('Unverified Person')
  await page.locator('#email').fill(email)
  await page.locator('#new-password').fill(APPLICANT_PASSWORD)
  await page.locator('#confirm-password').fill(APPLICANT_PASSWORD)
  await page.getByRole('button', { name: 'Create account', exact: true }).click()
  await expect(page.getByRole('heading', { name: 'Check your inbox' })).toBeVisible()
  await signIn(page, email, APPLICANT_PASSWORD)
  await expect(page.getByRole('alert')).toContainText('Verify your e-mail address')
})

test('password reset via an administrator-issued single-use link', async ({ page, browser }) => {
  // a fresh, approved account so no demo password is ever changed
  const email = unique('e2e-pw-')
  await createVerifiedApplicant(page, email)
  await signIn(page, email, APPLICANT_PASSWORD, { via: 'onboard' })
  await page.getByRole('combobox').selectOption({ label: 'Customer Alpha' })
  await page.getByRole('button', { name: 'Request access' }).click()
  await adminDecides(browser, email, 'approve')
  const ctx = await browser.newContext()
  const admin = await ctx.newPage()
  await signIn(admin, USERS.admin)
  await expect(admin).toHaveURL(/\/$/)
  await admin.getByRole('link', { name: 'Users & Access' }).click()
  const username = email.split('@')[0]
  await admin.getByRole('button', { name: `Reset password of ${username}` }).click()
  await admin.getByRole('button', { name: 'Issue link' }).click()
  const link = await admin.getByLabel('Link', { exact: true }).inputValue()
  await ctx.close()
  await page.context().clearCookies()
  await page.goto(link)
  await expect(page).toHaveURL(/\/reset-password$/)                    // token removed from the address bar
  await page.locator('#new-password').fill('E2e-Rotated-SYNTH-77')
  await page.locator('#confirm-password').fill('E2e-Rotated-SYNTH-77')
  await page.getByRole('button', { name: 'Update password' }).click()
  await expect(page).toHaveURL(/\/login$/)
  await signIn(page, email, APPLICANT_PASSWORD)
  await expect(page.getByRole('alert')).toHaveText('Incorrect email address or password.')
  await signIn(page, email, 'E2e-Rotated-SYNTH-77')
  await expect(page).toHaveURL(/\/$/)
  await page.goto(link)                                                 // single use
  await page.locator('#new-password').fill('E2e-Another-SYNTH-99')
  await page.locator('#confirm-password').fill('E2e-Another-SYNTH-99')
  await page.getByRole('button', { name: 'Update password' }).click()
  await expect(page.getByRole('alert')).toContainText('invalid, expired or has already been used')
})
