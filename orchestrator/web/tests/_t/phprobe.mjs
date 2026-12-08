import { boot } from './intlib.mjs';
import { addPhishing, openCategory } from './phlib.mjs';
const b = await boot(); const { page, T } = b; await addPhishing(page);
await b.go('scenarios');
const cats = await page.evaluate(() => [...document.querySelectorAll('[data-on-click="openScenarioCategory"]')].map((e) => JSON.parse(e.getAttribute('data-args'))[0]));
console.log('categories', JSON.stringify(cats));
await openCategory(page, 'phishing'); await page.waitForTimeout(800);
await page.screenshot({ path: T + 'ph-0.png', fullPage: true });
for (const k of cats.filter((c) => c !== 'phishing').slice(0, 3)) { await openCategory(page, k); console.log('in', k, '-> phishing box visible', await page.evaluate(() => { const e = document.getElementById('phishing-run-results'); return !!e && !!e.offsetHeight && e.textContent.slice(0, 40); })); }
await page.screenshot({ path: T + 'ph-other.png', fullPage: true });
console.log('errors', JSON.stringify(b.errs)); await b.close();
