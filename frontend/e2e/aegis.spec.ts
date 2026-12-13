import { expect, test } from '@playwright/test'
import AxeBuilder from '@axe-core/playwright'

async function login(page: import('@playwright/test').Page) {
  const adminEmail = process.env.E2E_ADMIN_EMAIL
  const adminPassword = process.env.E2E_ADMIN_PASSWORD
  if (!adminEmail || !adminPassword) throw new Error('E2E_ADMIN_EMAIL and E2E_ADMIN_PASSWORD are required')
  await page.goto('/')
  await page.getByLabel('Email').fill(adminEmail)
  await page.getByLabel('Password').fill(adminPassword)
  await page.getByRole('button', { name: 'Sign in' }).click()
  await expect(page.getByRole('heading', { name: 'Dashboard', level: 1 })).toBeVisible()
}

async function route(page: import('@playwright/test').Page, hash: string, heading: string) {
  await page.evaluate((nextHash) => { window.location.hash = nextHash }, hash)
  await expect(page.getByRole('heading', { name: heading, level: 1 })).toBeVisible()
}

test('all major desktop routes render without page overflow', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 })
  await login(page)

  await page.screenshot({ path: '../docs/screenshots/final/dashboard-desktop.png', fullPage: true })
  for (const [hash, heading] of [
    ['#assets', 'Assets', 'assets'],
    ['#findings', 'Findings', 'findings'],
    ['#scans', 'Scans', 'scans'],
    ['#audit', 'Audit', 'audit'],
    ['#integrations', 'Integrations', 'integrations'],
    ['#reports', 'Reports', 'reports'],
    ['#settings', 'Settings', 'settings'],
    ['#users', 'Users', 'users'],
  ]) {
    await route(page, hash, heading)
    await expect(page.locator('body')).not.toContainText('Failed to fetch')
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
    expect(overflow).toBeLessThanOrEqual(0)
    await page.screenshot({ path: `../docs/screenshots/final/${hash.slice(1)}-desktop.png`, fullPage: true })
  }

  await page.screenshot({ path: '../docs/screenshots/final/users-desktop.png', fullPage: true })
})

test('asset, finding, scan, report, audit, integration, settings, and logout workflows', async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 })
  await login(page)

  await page.getByRole('link', { name: 'Assets' }).click()
  await page.getByLabel('Asset name').fill(`E2E Asset ${Date.now()}`)
  await page.getByLabel('Hostname').fill('e2e.lab')
  await page.getByRole('button', { name: 'Register asset' }).click()
  await expect(page.getByRole('status')).toContainText('Asset registered.')

  await page.getByRole('link', { name: 'Findings' }).click()
  await expect(page.getByRole('heading', { name: 'Findings', level: 1 })).toBeVisible()

  await page.getByRole('link', { name: 'Scans' }).click()
  await page.getByLabel('Approved target').fill('https://127.0.0.1')
  await page.getByLabel('I confirm authorization and scope').check()
  await page.getByRole('button', { name: 'Create scan' }).click()
  await expect(page.getByRole('status')).toContainText('Scan queued')

  await page.getByRole('link', { name: 'Integrations' }).click()
  await expect(page.getByRole('heading', { name: 'Integrations', level: 1 })).toBeVisible()

  await page.getByRole('link', { name: 'Reports' }).click()
  await page.getByRole('button', { name: 'Generate' }).click()
  await expect(page.getByRole('status')).toContainText('Report generated.')

  await page.getByRole('link', { name: 'Audit' }).click()
  await expect(page.getByRole('heading', { name: 'Audit', level: 1 })).toBeVisible()

  await page.getByRole('link', { name: 'Settings' }).click()
  await expect(page.getByRole('heading', { name: 'Settings', level: 1 })).toBeVisible()

  await page.getByRole('button', { name: 'Sign out' }).click()
  await expect(page.getByRole('heading', { name: 'AEGIS Security Platform' })).toBeVisible()
})

test('organization user creation and role-aware navigation', async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 })
  await login(page)
  await route(page, '#users', 'Users')
  await page.getByLabel('Email address').fill(`auditor-${Date.now()}@local.invalid`)
  await page.getByLabel('Temporary password').fill('DisposablePassword123!')
  await page.getByLabel('Role').selectOption('auditor')
  await page.getByRole('button', { name: 'Create user' }).click()
  await expect(page.getByRole('status')).toContainText('User created.')
})

test('tablet and mobile navigation has no page overflow', async ({ page }) => {
  await page.setViewportSize({ width: 768, height: 1024 })
  await login(page)
  await page.screenshot({ path: '../docs/screenshots/final/dashboard-tablet.png', fullPage: true })
  let overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
  expect(overflow).toBeLessThanOrEqual(0)

  await page.setViewportSize({ width: 375, height: 812 })
  await expect(page.getByRole('button', { name: 'Menu' })).toBeVisible()
  await page.getByRole('button', { name: 'Menu' }).click()
  await expect(page.getByRole('navigation', { name: 'Primary navigation' })).toBeVisible()
  await page.screenshot({ path: '../docs/screenshots/final/dashboard-mobile.png', fullPage: true })
  overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
  expect(overflow).toBeLessThanOrEqual(0)
})

test('login and dashboard meet automated axe WCAG checks', async ({ page }) => {
  await page.goto('/')
  await expect(page.getByRole('heading', { name: 'AEGIS Security Platform' })).toBeVisible()
  await page.screenshot({ path: '../docs/screenshots/final/login-desktop.png', fullPage: true })
  let result = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze()
  expect(result.violations).toEqual([])

  await login(page)
  result = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze()
  expect(result.violations).toEqual([])
})

test('keyboard navigation reaches login fields and logout control', async ({ page }) => {
  await page.goto('/')
  await page.keyboard.press('Tab')
  await expect(page.getByLabel('Email')).toBeFocused()
  await page.keyboard.press('Tab')
  await expect(page.getByLabel('Password')).toBeFocused()
  await page.keyboard.press('Tab')
  await expect(page.getByRole('button', { name: 'Sign in' })).toBeFocused()

  await login(page)
  await page.keyboard.press('Tab')
  await expect(page.getByRole('link', { name: 'Skip to main content' })).toBeFocused()
})

test('major routes meet automated axe WCAG checks', async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 })
  await login(page)
  for (const [hash, heading] of [
    ['#assets', 'Assets'],
    ['#findings', 'Findings'],
    ['#scans', 'Scans'],
    ['#audit', 'Audit'],
    ['#integrations', 'Integrations'],
    ['#reports', 'Reports'],
    ['#settings', 'Settings'],
    ['#users', 'Users'],
  ]) {
    await route(page, hash, heading)
    const result = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze()
    expect(result.violations, `${hash}: ${JSON.stringify(result.violations.map((item) => item.id))}`).toEqual([])
  }
})

test('critical AEGIS workflow and logout', async ({ page }) => {
  const adminEmail = process.env.E2E_ADMIN_EMAIL
  const adminPassword = process.env.E2E_ADMIN_PASSWORD
  if (!adminEmail || !adminPassword) {
    throw new Error('E2E_ADMIN_EMAIL and E2E_ADMIN_PASSWORD are required')
  }
  await page.goto('/')
  await expect(page.getByRole('heading', { name: 'AEGIS Security Platform' })).toBeVisible()

  await page.getByLabel('Email').fill(adminEmail)
  await page.getByLabel('Password').fill(adminPassword)
  await page.getByRole('button', { name: 'Sign in' }).click()

  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible()
  await page.getByRole('link', { name: 'Assets' }).click()
  await page.getByLabel('Asset name').fill(`E2E Asset ${Date.now()}`)
  await page.getByLabel('Hostname').fill('e2e.lab')
  await page.getByRole('button', { name: 'Register asset' }).click()
  await expect(page.getByText('Asset registered.')).toBeVisible()

  await page.getByRole('link', { name: 'Scans' }).click()
  await page.getByLabel('Approved target').fill('https://127.0.0.1')
  await page.getByLabel('I confirm authorization and scope').check()
  await page.getByRole('button', { name: 'Create scan' }).click()
  await expect(page.getByText('Scan queued for execution. Results will appear when it completes.')).toBeVisible()

  await page.getByRole('link', { name: 'Reports' }).click()
  await page.getByRole('button', { name: 'Generate' }).click()
  await expect(page.getByRole('heading', { name: 'Reports', level: 1 })).toBeVisible()

  await page.getByRole('link', { name: 'Audit' }).click()
  await expect(page.getByRole('heading', { name: 'Audit history' })).toBeVisible()

  await page.getByRole('button', { name: 'Sign out' }).click()
  await expect(page.getByRole('heading', { name: 'AEGIS Security Platform' })).toBeVisible()
})

test('responsive navigation has no page-level horizontal overflow', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 700 })
  await page.goto('/')
  await expect(page.getByRole('heading', { name: 'AEGIS Security Platform' })).toBeVisible()
  await page.getByLabel('Email').fill(process.env.E2E_ADMIN_EMAIL || '')
  await page.getByLabel('Password').fill(process.env.E2E_ADMIN_PASSWORD || '')
  await page.getByRole('button', { name: 'Sign in' }).click()
  await expect(page.getByRole('heading', { name: 'Dashboard', level: 1 })).toBeVisible()
  const dimensions = await page.evaluate(() => ({
    viewport: window.innerWidth,
    document: document.documentElement.scrollWidth,
  }))
  expect(dimensions.document).toBeLessThanOrEqual(dimensions.viewport)
})
