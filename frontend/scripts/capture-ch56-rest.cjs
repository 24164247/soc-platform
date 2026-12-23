const fs = require('fs');
const path = require('path');
const { chromium } = require('playwright');

const BASE = process.env.SOC_BASE || 'http://localhost:5173';
const API = process.env.SOC_API || 'http://localhost:8000';
const OUT = path.resolve(__dirname, '..', '..', 'docs', 'figures-ch5-6');
fs.mkdirSync(OUT, { recursive: true });

const USER = process.env.SOC_USER || 'doc_capture';
const PASS = process.env.SOC_PASS;
if (!PASS) throw new Error('SOC_PASS is required for the screenshot run.');

const LOG = [];
let browser;

async function shot(page, name, options = {}) {
  const target = path.join(OUT, `${name}.jpg`);
  try {
    await page.screenshot({
      path: target,
      type: 'jpeg',
      quality: 84,
      fullPage: options.fullPage === true,
      animations: 'disabled',
      timeout: options.timeout || 30000,
    });
    LOG.push({ name, ok: true, bytes: fs.statSync(target).size });
    console.log('captured', name);
  } catch (error) {
    LOG.push({ name, ok: false, error: String(error) });
    console.error('capture failed', name, error.message);
  }
}

async function settle(page, ms = 1800) {
  await page.waitForTimeout(ms);
}

async function closeModal(page) {
  const close = page.locator('.modal__close').first();
  if (await close.count()) {
    await close.click().catch(() => {});
  } else {
    await page.keyboard.press('Escape').catch(() => {});
  }
  await page.waitForSelector('.modal-overlay', { state: 'detached', timeout: 5000 }).catch(() => {});
  await settle(page, 400);
}

async function nav(page, linkSelector, route, waitFor) {
  const link = page.locator(linkSelector).first();
  await link.waitFor({ state: 'visible', timeout: 15000 });
  await link.click();
  await page.waitForURL(`**${route}`, { timeout: 15000 });
  if (waitFor) {
    await page.waitForSelector(waitFor, { timeout: 25000 }).catch(() => {});
  }
  await settle(page, 2200);
}

(async () => {
  browser = await chromium.launch({ channel: 'msedge', headless: true });
  const context = await browser.newContext({
    viewport: { width: 1600, height: 1000 },
    deviceScaleFactor: 1,
    locale: 'ar',
    acceptDownloads: true,
  });
  const page = await context.newPage();

  await page.goto(`${BASE}/login`, { waitUntil: 'networkidle' });
  await page.fill('input[name="username"]', USER);
  await page.fill('input[name="password"]', PASS);
  await page.click('button[type="submit"]');
  await page.waitForSelector('.topology-panel', { timeout: 30000 });
  await settle(page, 2200);

  // Alerts and close-triage dialog
  await nav(page, 'a[href="/alerts"]', '/alerts', 'table');
  await page.waitForSelector('tbody tr', { timeout: 20000 }).catch(() => {});
  await settle(page, 1200);
  await shot(page, '08-alerts', { fullPage: true });
  const closeAlert = page.getByRole('button', { name: 'إغلاق', exact: true }).first();
  if (await closeAlert.count()) {
    await closeAlert.click();
    await page.waitForSelector('.modal-overlay .modal', { timeout: 10000 }).catch(() => {});
    await settle(page, 800);
    await shot(page, '08-alerts-close-dialog');
    await closeModal(page);
  } else {
    console.log('no open alert for triage dialog capture');
  }

  // Assets and create form
  await nav(page, 'a[href="/assets"]', '/assets', 'table');
  await page.waitForSelector('tbody tr', { timeout: 20000 }).catch(() => {});
  await shot(page, '09-assets', { fullPage: true });
  const addAsset = page.getByRole('button', { name: /إضافة أصل/ }).first();
  if (await addAsset.count()) {
    await addAsset.click();
    await page.waitForSelector('.modal-overlay .modal', { timeout: 10000 }).catch(() => {});
    await settle(page, 800);
    await shot(page, '09-assets-create');
    await closeModal(page);
  }

  // Sources, source form, and live port-discovery operation
  await nav(page, 'a[href="/sources"]', '/sources', 'table');
  await page.waitForSelector('tbody tr', { timeout: 20000 }).catch(() => {});
  await shot(page, '10-sources', { fullPage: true });
  const addSource = page.getByRole('button', { name: /إضافة مصدر/ }).first();
  if (await addSource.count()) {
    await addSource.click();
    await page.waitForSelector('.modal-overlay .modal', { timeout: 10000 }).catch(() => {});
    await settle(page, 800);
    await shot(page, '10-sources-create');
    const endpoint = page.locator('#endpoint');
    if (await endpoint.count()) {
      await endpoint.fill('192.168.200.122');
      const discover = page.getByRole('button', { name: 'اكتشاف المنافذ' });
      if (await discover.count()) {
        await discover.click();
        await page.waitForSelector('.discovery-panel', { timeout: 30000 }).catch(() => {});
        await settle(page, 1200);
        await shot(page, '10-sources-discover-result');
      }
    }
    await closeModal(page);
  }

  // Active network discovery: bounded /28 scan
  await nav(page, 'a[href="/discovery"]', '/discovery', '#discovery-cidr');
  await shot(page, '10b-discovery', { fullPage: true });
  const cidr = page.locator('#discovery-cidr');
  if (await cidr.count()) {
    await cidr.fill('192.168.200.0/28');
    const scan = page.getByRole('button', { name: /فحص الشبكة الآن/ });
    if (await scan.count()) {
      await scan.click();
      await page.waitForSelector('.summary', { timeout: 90000 }).catch(() => {});
      await settle(page, 1200);
      await shot(page, '10b-discovery-result', { fullPage: true });
    }
  }

  // Quality / DLQ
  await nav(page, 'a[href="/quality"]', '/quality', 'table');
  await shot(page, '11-quality', { fullPage: true });

  // Reports centre and PowerPoint format selection
  await nav(page, 'a[href="/reports"]', '/reports', 'text=فهرس التقرير');
  await shot(page, '13-reports-top');
  await shot(page, '13-reports', { fullPage: true });
  const ppt = page.getByRole('button', { name: /PowerPoint/ }).first();
  if (await ppt.count()) {
    await ppt.click();
    await settle(page, 1000);
    await shot(page, '13-reports-options', { fullPage: true });
  }

  // Data products
  await nav(page, 'a[href="/data-products"]', '/data-products', '.summary');
  await shot(page, '13b-data-products-top');
  await shot(page, '13b-data-products', { fullPage: true });

  // Handoff
  await nav(page, 'a[href="/handoff"]', '/handoff', 'table');
  await shot(page, '12-handoff-top');
  await shot(page, '12-handoff', { fullPage: true });

  // Settings and live theme switching without reloading the session
  await nav(page, 'a[href="/settings"]', '/settings', 'text=مظهر المنصة');
  await shot(page, '14-settings', { fullPage: true });
  const light = page.locator('button.theme-swatch[title*="النهاري"]').first();
  if (await light.count()) {
    await light.click();
    await settle(page, 800);
    await nav(page, 'a[href="/dashboard"]', '/dashboard', '.topology-panel');
    await shot(page, '18-theme-light');
  }
  await nav(page, 'a[href="/settings"]', '/settings', 'text=مظهر المنصة');
  const fusion = page.locator('button.theme-swatch[title*="Fusion"]').first();
  if (await fusion.count()) {
    await fusion.click();
    await settle(page, 800);
    await nav(page, 'a[href="/dashboard"]', '/dashboard', '.topology-panel');
    await shot(page, '19-theme-fusion');
  }
  await nav(page, 'a[href="/settings"]', '/settings', 'text=مظهر المنصة');
  const dark = page.locator('button.theme-swatch[title*="الليلي"]').first();
  if (await dark.count()) {
    await dark.click();
    await settle(page, 600);
  }

  // Users
  await nav(page, 'a[href="/admin/users"]', '/admin/users', 'text=حسابات النظام');
  await shot(page, '16-users-top');
  await shot(page, '16-users', { fullPage: true });

  // Permissions matrix and interactive authorization probe
  await nav(
    page,
    'a[href="/admin/permissions"]',
    '/admin/permissions',
    'text=مصفوفة الصلاحيات التفصيلية',
  );
  await shot(page, '15-permissions-top');
  await shot(page, '15-permissions');
  const simTab = page.getByRole('button', { name: /محاكي وفاحص الصلاحيات/ }).first();
  if (await simTab.count()) {
    await simTab.click();
    await settle(page, 1000);
    await shot(page, '15-permissions-simulator');
    const selects = page.locator('.rbac-simulator-card select');
    if ((await selects.count()) >= 2) {
      await selects.nth(0).selectOption('ReadOnly').catch(() => {});
      await selects.nth(1).selectOption('system:admin').catch(() => {});
      const probe = page.getByRole('button', { name: /فحص وتطبيق مسار الصلاحية/ });
      if (await probe.count()) {
        await probe.click();
        await settle(page, 900);
        await shot(page, '15-permissions-probe');
      }
    }
  }

  // System health with data lineage
  await nav(page, 'a[href="/system/health"]', '/system/health', 'text=سلامة النظام');
  await shot(page, '17-health', { fullPage: true });

  // OpenAPI documentation (separate tab; does not touch the session)
  const docs = await context.newPage();
  await docs.goto(`${API}/docs`, { waitUntil: 'networkidle' });
  await settle(docs, 2200);
  await shot(docs, '20-api-docs-top');
  await docs.close();

  await browser.close();
  fs.writeFileSync(
    path.join(OUT, 'capture-log-rest.json'),
    JSON.stringify({ capturedAt: new Date().toISOString(), base: BASE, entries: LOG }, null, 2),
    'utf8',
  );
  console.log(`done: ${LOG.filter((entry) => entry.ok).length}/${LOG.length} captures`);
})().catch(async (error) => {
  console.error(error);
  try {
    if (browser) await browser.close();
  } catch {}
  process.exit(1);
});
