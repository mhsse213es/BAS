import { boot } from './intlib.mjs';
import { addPhishing, openCategory } from './phlib.mjs';
const b = await boot(); const { page, T } = b; await addPhishing(page);
await b.go('scenarios');
const count = (sel) => page.locator(sel).evaluateAll((els) => els.filter((e) => e.offsetHeight > 0).length);
const search = async (q) => { await page.fill('#sc-search', q); await page.waitForTimeout(500); };
for (const [cat, q, sel] of [['templates', 'ransomware', '#sc-tile-grid .sc-card'], ['templates', 'T1547', '#sc-tile-grid .sc-card'], ['phishing', 'qr', '#sc-tile-grid .sc-card'], ['phishing', 'ph-id', '#sc-tile-grid .sc-card'], ['actors', 'apt', '#adv-grid .sc-card'], ['templates', 'zzzz', '#sc-tile-grid .sc-card'], ['phishing', 'zzzz', '#sc-tile-grid .sc-card'], ['actors', 'zzzz', '#adv-grid .sc-card'], ['ad', 'zzzz', '#sc-tile-grid .sc-card']]) {
  await search(''); await openCategory(page, cat); const before = await count(sel); await search(q);
  const emptyMsg = await page.evaluate(() => { const e = [...document.querySelectorAll('#tab-scenarios .rk-empty')].find((x) => x.offsetHeight); return e ? e.textContent.replace(/\s+/g, ' ').slice(0, 70) : ''; });
  console.log(cat.padEnd(10), JSON.stringify(q).padEnd(13), before + ' -> ' + (await count(sel)), emptyMsg ? '| ' + emptyMsg : '');
}
await search(''); await openCategory(page, 'actors'); await page.waitForTimeout(400);
console.log('ACTORS view -> section in main column', await page.evaluate(() => !!document.querySelector('.scn-main #adversary-section') && document.getElementById('adversary-section').offsetHeight > 0), '| body shown', await page.locator('#adversary-body').isVisible(), '| cards', await count('#adv-grid .sc-card'));
await page.screenshot({ path: T + 'cat-actors2.png' });
await page.evaluate(() => localStorage.setItem('scn_adv_collapsed', '1'));
console.log('errors', JSON.stringify(b.errs)); await b.close();
