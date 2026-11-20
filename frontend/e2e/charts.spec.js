import { expect, test } from '@playwright/test'
import { USERS, signIn, trackErrors } from './helpers'

const firstChart = (page) => page.locator('section.card').filter({ has: page.locator('.recharts-wrapper') }).first()

test.beforeEach(async ({ page }) => {
  await signIn(page, USERS.admin)
  await expect(page).toHaveURL(/\/$/)
})

test('live charts load real data with units, and the range presets change the resolution', async ({ page }) => {
  const errors = trackErrors(page)
  const chart = firstChart(page)
  await expect(chart.locator('.recharts-line-curve').first()).toBeVisible()
  await expect(chart.locator('header p')).toContainText('% · last 15 min')
  const res = page.waitForResponse((r) => r.url().includes('/metrics/history') && r.url().includes('minutes=360'))
  await page.getByRole('radio', { name: '6h' }).click()
  const body = await (await res).json()
  expect(body.resolution).not.toBe('raw')
  expect(body.points.length).toBeLessThanOrEqual(600)
  await expect(chart.locator('header p')).toContainText('last 6 h')
  await expect(chart.locator('header p')).toContainText(`${body.resolution} means`)
  await page.getByRole('radio', { name: '30d' }).click()
  await expect(chart.locator('header p')).toContainText(/last 30 d · daily means/)
  expect(errors).toEqual([])
})

test('drag to zoom, zoom buttons, pan and reset', async ({ page }) => {
  await page.getByRole('radio', { name: '1h' }).click()
  const chart = firstChart(page)
  const plot = chart.locator('.recharts-wrapper')
  await expect(chart.locator('.recharts-line-curve').first()).toBeVisible()
  const box = await plot.boundingBox()
  await page.mouse.move(box.x + box.width * 0.3, box.y + box.height / 2)
  await page.mouse.down()
  await page.mouse.move(box.x + box.width * 0.6, box.y + box.height / 2, { steps: 8 })
  await page.mouse.up()
  await expect(chart.locator('header p')).toContainText('zoomed:')
  await chart.getByRole('button', { name: 'Zoom out' }).click()
  await chart.getByRole('button', { name: 'Zoom in' }).click()
  await expect(chart.locator('header p')).toContainText('zoomed:')
  const before = await chart.locator('header p').textContent()
  await chart.getByRole('button', { name: 'Pan left' }).click()
  await expect(chart.locator('header p')).not.toHaveText(before)
  await chart.getByRole('button', { name: 'Reset zoom' }).click()
  await expect(chart.locator('header p')).toContainText('last 1 h')
})

test('older / newer pages through server history and returns to live', async ({ page }) => {
  await page.getByRole('radio', { name: '15m' }).click()
  const chart = firstChart(page)
  await expect(chart.locator('.recharts-line-curve').first()).toBeVisible()
  const res = page.waitForResponse((r) => r.url().includes('/metrics/history') && r.url().includes('before='))
  await chart.getByRole('button', { name: 'Older data' }).click()
  expect((await (await res).json()).live).toBe(false)
  await expect(chart.getByRole('button', { name: /back to live/ })).toBeVisible()
  await expect(chart.locator('header p')).toContainText('UTC')
  await chart.getByRole('button', { name: /back to live/ }).click()
  await expect(chart.locator('header p')).toContainText('last 15 min')
})

test('tooltip shows a precise UTC timestamp and the value with its unit', async ({ page }) => {
  const chart = firstChart(page)
  const plot = chart.locator('.recharts-wrapper')
  await expect(chart.locator('.recharts-line-curve').first()).toBeVisible()
  const box = await plot.boundingBox()
  await page.mouse.move(box.x + box.width * 0.7, box.y + box.height * 0.5)
  const tip = chart.locator('.recharts-tooltip-wrapper')
  await expect(tip).toContainText(/\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}Z/)
  await expect(tip).toContainText('%')
})

test('empty data and API failures are shown honestly', async ({ page }) => {
  await page.route('**/api/v1/metrics/history?metric=cpu_pct*', (r) => r.fulfill({ status: 200, contentType: 'application/json',
    body: JSON.stringify({ metric: 'cpu_pct', label: 'CPU', unit: '%', minutes: 15, start: 0, end: 1, resolution: 'raw', bucket_seconds: 1, live: true, data_from: null, sources: [], points: [] }) }))
  await page.route('**/api/v1/metrics/history?metric=mem_pct*', (r) => r.fulfill({ status: 500, body: '{"detail":"boom"}' }))
  await page.reload()
  await expect(page.getByText('No data in this range').first()).toBeVisible()
  await expect(page.locator('section.card', { hasText: 'boom' }).first()).toBeVisible()
})
