import { boot } from './dblib.mjs';
const b = await boot(); const { page } = b;
const state = () => page.evaluate(() => { const t = document.getElementById('header-page-title'); const h = [...document.querySelectorAll('.page-hero h1')].find((e) => e.offsetParent); return { top: t.textContent + (getComputedStyle(t).visibility === 'hidden' ? ' (hidden)' : ' (shown)'), crumb: document.getElementById('crumb-trail').textContent.replace(/\s+/g, ' ').trim() || '(empty)', hero: h ? h.textContent : '(no hero)' }; });
const tabs = await page.evaluate(() => [...document.querySelectorAll('.nav-item[data-tab]')].map((e) => e.getAttribute('data-tab')));
const out = [];
for (const t of tabs) {
  await page.evaluate((x) => { const el = document.querySelector('.nav-item[data-tab="' + x + '"]'); el && el.click(); }, t); await page.waitForTimeout(350);
  const s = await state(); const shown = [s.top.endsWith('(shown)') ? 'top' : '', s.crumb.includes(s.top.replace(/ \((hidden|shown)\)$/, '')) ? 'crumb' : '', s.hero !== '(no hero)' ? 'hero' : ''].filter(Boolean);
  out.push(t + ': ' + shown.join('+') + ' | crumb=' + s.crumb);
}
console.log(out.join('\n'));
await page.evaluate(() => { const el = document.querySelector('.nav-item[data-tab="dbsim"]'); el.click(); }); await page.waitForTimeout(800);
await page.screenshot({ path: b.T + 'tt-top.png', clip: { x: 0, y: 0, width: 1440, height: 320 } });
await page.mouse.move(800, 600); await page.mouse.wheel(0, 900); await page.waitForTimeout(500);
console.log('after scroll ->', JSON.stringify(await state()));
await page.screenshot({ path: b.T + 'tt-scrolled.png', clip: { x: 0, y: 0, width: 1440, height: 200 } });
await page.mouse.wheel(0, -2000); await page.waitForTimeout(500); console.log('back to top ->', JSON.stringify(await state()));
console.log('errors', JSON.stringify(b.errs)); await b.close();
