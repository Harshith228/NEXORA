import { expect, test } from '@playwright/test'
import { USERS, navigate, signIn, trackErrors } from './helpers'

const ROUTES = ['/', '/infrastructure', '/network', '/security', '/aiops', '/incidents', '/alerts', '/alerts/rules',
  '/notifications/preferences', '/notifications/deliveries', '/collectors', '/privacy', '/tenants', '/fleet-analytics',
  '/performance', '/settings', '/admin/organizations', '/admin/users', '/admin/access-requests', '/account']
// '/admin/devices' moved to the NEXORA Collector application (strict split) and is checked separately below

for (const [who, email] of [['operator', USERS.operator], ['tenant admin', USERS.admin], ['responder', USERS.responder], ['viewer', USERS.viewer]]) {
  for (const [vp, width, height] of [['desktop', 1440, 900], ['mobile', 390, 844]]) {
    test(`${who} / ${vp}: every route renders without crashes, server errors, empty alerts or horizontal scroll`, async ({ page }) => {
      test.setTimeout(180_000)
      await page.setViewportSize({ width, height })
      const errors = trackErrors(page)
      await signIn(page, email)
      await expect(page).toHaveURL(/localhost:5173\//)
      for (const route of ROUTES) {
        await navigate(page, route)
        await expect(page.getByRole('heading', { level: 1 }).first(), route).toBeVisible()
        await page.waitForTimeout(1200)
        const r = await page.evaluate(() => ({
          overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
          emptyAlerts: [...document.querySelectorAll('[role=alert]')].filter((e) => !e.textContent.trim()).length,
        }))
        expect(r.overflow, `${route} horizontal overflow`).toBeLessThanOrEqual(2)
        expect(r.emptyAlerts, `${route} empty alerts`).toBe(0)
      }
      expect(errors).toEqual([])
    })
  }
}

test('navigation: sidebar links reach their pages; nav hides what the role cannot use', async ({ page }) => {
  await signIn(page, USERS.responder)
  await expect(page).toHaveURL(/\/incidents$/)
  for (const name of ['Command Center', 'Infrastructure', 'Network', 'Alerts', 'Collector Fleet']) {
    await page.getByRole('link', { name, exact: true }).click()
    await expect(page.getByRole('heading', { level: 1 }).first()).toBeVisible()
  }
  for (const hidden of ['Users & Access', 'Organizations', 'Fleet Analytics', 'Devices & Enrollment']) {
    await expect(page.getByRole('link', { name: hidden, exact: true })).toHaveCount(0)
  }
})

test('device enrollment is not part of the SaaS Orchestrator: /admin/devices hands over to the Collector app', async ({ page }) => {
  await signIn(page, USERS.admin)
  await expect(page).toHaveURL(/\/$/)
  await page.goto('/admin/devices')
  await expect(page).toHaveURL(/:5174\//)
})

test('unauthenticated API access is refused', async ({ request }) => {
  for (const path of ['/api/v1/overview', '/api/v1/admin/users', '/api/v1/metrics/history?metric=cpu_pct&minutes=5', '/api/v1/auth/me']) {
    const r = await request.get(path)
    expect(r.status(), path).toBe(401)
  }
  const bad = await request.get('/api/v1/overview', { headers: { Authorization: 'Bearer not.a.jwt' } })
  expect(bad.status()).toBe(401)
})
