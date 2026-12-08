import { boot } from './intlib.mjs';
import { addPhishing, openCategory } from './phlib.mjs';
const sq = (s) => s.replace(/\s+/g, ' ');
const box = (page) => page.evaluate(() => { const e = document.getElementById('phishing-run-results'); return e ? (e.offsetHeight ? 'shown: ' + e.textContent.replace(/\s+/g, ' ').slice(0, 70) : 'hidden') : 'absent'; });
let b = await boot(); let { page, T } = b; await addPhishing(page);
await b.go('scenarios');
await openCategory(page, 'phishing'); await page.waitForTimeout(600);
console.log('PHISHING ->', await box(page));
console.log('  tile text ->', sq(await page.locator('.sc-card', { hasText: 'QR-code' }).innerText()));
const calls = []; page.on('request', (r) => { if (r.url().includes('/api/phishing-runs')) calls.push(1); });
for (const k of ['all', 'ad', 'ransomware', 'templates', 'actors', 'intel']) { await openCategory(page, k); console.log('  in', k, '->', await box(page)); }
await openCategory(page, 'phishing'); console.log('BACK to phishing ->', await box(page), '| fetches', calls.length);
await page.screenshot({ path: T + 'ph-1.png', fullPage: true });
await page.locator('#phishing-run-results button', { hasText: 'Refresh' }).click(); await page.waitForTimeout(600); console.log('  refresh -> fetches', calls.length);
console.log('errors', JSON.stringify(b.errs)); await b.close();
// slow reply lands after leaving
b = await boot(); ({ page } = b); await addPhishing(page, { runsDelay: 1500 }); await b.go('scenarios');
await openCategory(page, 'phishing'); console.log('SLOW: while loading ->', await box(page)); await openCategory(page, 'ad'); await page.waitForTimeout(1800); console.log('  after reply, in ad ->', await box(page)); await b.close();
// failure + retry
b = await boot(); ({ page } = b); await addPhishing(page, { runsFail: true }); await b.go('scenarios'); await openCategory(page, 'phishing');
console.log('FAIL ->', await box(page));
await page.unroute('**/api/phishing-runs*'); await addPhishing(page);
await page.locator('#phishing-run-results button', { hasText: 'Retry' }).click(); await page.waitForTimeout(700); console.log('  retry ->', await box(page)); await b.close();
// empty
b = await boot(); ({ page } = b); await addPhishing(page, { runs: [] }); await b.go('scenarios'); await openCategory(page, 'phishing'); console.log('EMPTY ->', await box(page)); await b.close();
b = await boot({ viewport: { width: 420, height: 900 } }); ({ page, T } = b); await addPhishing(page); await b.go('scenarios'); await openCategory(page, 'phishing'); await page.waitForTimeout(500);
await page.locator('#phishing-run-results').screenshot({ path: T + 'ph-phone.png' }); console.log('PHONE h-scroll', await page.evaluate(() => document.documentElement.scrollWidth > innerWidth + 1)); await b.close();
