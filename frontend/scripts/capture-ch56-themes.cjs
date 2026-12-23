const fs = require('fs');
const path = require('path');
const { chromium } = require('playwright');

const BASE = process.env.SOC_BASE || 'http://localhost:5173';
const OUT = path.resolve(__dirname, '..', '..', 'docs', 'figures-ch5-6');
const USER = process.env.SOC_USER || 'doc_capture';
const PASS = process.env.SOC_PASS;
if (!PASS) throw new Error('SOC_PASS is required.');

let browser;
async function shot(page, name, fullPage = false) {
  const target = path.join(OUT, `${name}.jpg`);
  await page.screenshot({
    path: target,
    type: 'jpeg',
    quality: 84,
    fullPage,
    animations: 'disabled',
    timeout: 30000,
  });
  console.log('captured', name, fs.statSync(target).size);
}
async function settle(page, ms = 1200) {
  await page.waitForTimeout(ms);
}

(async () => {
  browser = await chromium.launch({ channel: 'msedge', headless: true });
  const context = await browser.newContext({
    viewport: { width: 1600, height: 1000 },
    locale: 'ar',
    deviceScaleFactor: 1,
  });
  const page = await context.newPage();
  await page.goto(`${BASE}/login`, { waitUntil: 'networkidle' });
  await page.fill('input[name="username"]', USER);
  await page.fill('input[name="password"]', PASS);
  await page.click('button[type="submit"]');
  await page.waitForSelector('.topology-panel', { timeout: 30000 });
  await settle(page, 2200);

  for (const [theme, name] of [
    ['light', '18-theme-light'],
    ['fusion', '19-theme-fusion'],
    ['wazuh', '19b-theme-wazuh'],
    ['matrix', '19c-theme-matrix'],
  ]) {
    await page.evaluate((value) => {
      localStorage.setItem('soc-theme', value);
      document.documentElement.setAttribute('data-theme', value);
    }, theme);
    await settle(page, 900);
    await shot(page, name);
  }

  await page.evaluate(() => {
    localStorage.setItem('soc-theme', 'dark');
    document.documentElement.setAttribute('data-theme', 'dark');
  });
  await settle(page, 600);

  // Permissions matrix section and data-scope tab
  const permLink = page.locator('a[href="/admin/permissions"]').first();
  await permLink.click();
  await page.waitForURL('**/admin/permissions', { timeout: 15000 });
  await page.waitForSelector('.permission-matrix', { timeout: 25000 }).catch(() => {});
  await settle(page, 1500);
  await page.locator('.permission-matrix').scrollIntoViewIfNeeded().catch(() => {});
  await settle(page, 800);
  await shot(page, '15-permissions-matrix', true);

  const scopesTab = page.getByRole('button', { name: /نطاقات البيانات/ }).first();
  if (await scopesTab.count()) {
    await scopesTab.click();
    await settle(page, 1200);
    await shot(page, '15-permissions-scopes', true);
  }

  await browser.close();
  console.log('themes done');
})().catch(async (error) => {
  console.error(error);
  try {
    if (browser) await browser.close();
  } catch {}
  process.exit(1);
});
