import { expect, test } from '@playwright/test'
import { USERS, expectNoEmptyAlerts, signIn, trackErrors } from './helpers'

test.describe('sign-in page', () => {
  test('loads without any alert, also after a refresh (regression: empty red notification)', async ({ page }) => {
    const errors = trackErrors(page)
    await page.goto('/login')
    await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible()
    await expect(page.getByRole('alert')).toHaveCount(0)
    await page.reload()
    await expect(page.getByRole('alert')).toHaveCount(0)
    await page.goto('/admin/users')                                    // protected route while signed out
    await expect(page).toHaveURL(/\/login$/)
    await expectNoEmptyAlerts(page)
    await expect(page.getByRole('alert')).toHaveCount(0)
    expect(errors).toEqual([])
  })

  test('invalid credentials show one generic message that clears when the input changes', async ({ page }) => {
    await signIn(page, 'nobody@example.test', 'Wrong-Password-1')
    await expect(page.getByRole('alert')).toHaveText('Incorrect email address or password.')
    await page.locator('#identifier').fill('someone-else@example.test')
    await expect(page.getByRole('alert')).toHaveCount(0)
    await signIn(page, USERS.admin, 'Wrong-Password-1')               // existing account: same message
    await expect(page.getByRole('alert')).toHaveText('Incorrect email address or password.')
    await page.reload()
    await expect(page.getByRole('alert')).toHaveCount(0)                // never restored by a refresh
  })

  test('show / hide password', async ({ page }) => {
    await page.goto('/login')
    await page.locator('#password').fill('secret-value')
    await expect(page.locator('#password')).toHaveAttribute('type', 'password')
    await page.getByRole('button', { name: 'Show password' }).click()
    await expect(page.locator('#password')).toHaveAttribute('type', 'text')
  })

  for (const [who, email, home] of [['operator', USERS.operator, '/fleet-analytics'], ['tenant admin', USERS.admin, '/'],
    ['responder', USERS.responder, '/incidents'], ['viewer', USERS.viewer, '/']]) {
    test(`${who} lands on the role home page`, async ({ page }) => {
      await signIn(page, email)
      await expect(page).toHaveURL(new RegExp(`${home.replace('/', '\\/')}$`))
      await expect(page.getByRole('heading', { level: 1 })).toBeVisible()
    })
  }

  test('logout ends the session; the refresh cookie no longer restores it', async ({ page }) => {
    await signIn(page, USERS.viewer)
    await expect(page).toHaveURL(/\/$/)
    await page.getByRole('button', { name: 'User menu' }).click()
    await page.getByRole('menuitem', { name: 'Sign out' }).click()
    await expect(page).toHaveURL(/\/login$/)
    await page.goto('/incidents')
    await expect(page).toHaveURL(/\/login$/)
  })

  test('an expired session sends the user to sign-in with a one-time notice', async ({ page, context }) => {
    await signIn(page, USERS.viewer)
    await expect(page).toHaveURL(/\/$/)
    await context.clearCookies()                                       // refresh token gone = session over
    await page.reload()
    await expect(page).toHaveURL(/\/login$/)
    await expect(page.getByRole('status')).toContainText('Your session expired')
    await page.reload()
    await expect(page.getByRole('status')).toHaveCount(0)               // one-time
  })

  test('remember me sets a persistent HttpOnly cookie; otherwise a browser-session cookie', async ({ page, context }) => {
    await signIn(page, USERS.viewer)
    await expect(page).toHaveURL(/\/$/)
    let c = (await context.cookies()).find((x) => x.name === 'nexora_refresh')
    expect(c.httpOnly && c.secure && c.sameSite === 'Strict').toBe(true)
    expect(c.expires).toBe(-1)
    await context.clearCookies()
    await signIn(page, USERS.viewer, undefined, { remember: true })
    await expect(page).toHaveURL(/\/$/)
    c = (await context.cookies()).find((x) => x.name === 'nexora_refresh')
    expect(c.expires).toBeGreaterThan(Date.now() / 1000 + 86400)
  })
})
