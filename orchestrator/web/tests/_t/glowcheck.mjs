import { boot } from './intlib.mjs';
const b = await boot(); const { page } = b;
const tabs = await page.evaluate(() => [...document.querySelectorAll('.nav-item[data-tab]')].map((e) => e.getAttribute('data-tab')));
const rows = [];
for (const t of tabs) {
  await page.evaluate((x) => document.querySelector('.nav-item[data-tab="' + x + '"]').click(), t); await page.waitForTimeout(1300);
  const r = await page.evaluate(() => {
    const vis = (e) => !!(e.getBoundingClientRect().width) && e.closest('[id^="tab-"]') && getComputedStyle(e.closest('[id^="tab-"]')).display !== 'none';
    const arcs = [...document.querySelectorAll('circle')].filter((c) => vis(c) && c.getAttribute('stroke') && !c.classList.contains('track') && Number(c.getAttribute('r')) > 8);
    const glow = arcs.filter((c) => /drop-shadow/.test(getComputedStyle(c).filter));
    const badColor = glow.filter((c) => { const f = getComputedStyle(c).filter; return /rgba?\(0, 0, 0/.test(f); });
    return { arcs: arcs.length, glow: glow.length, black: badColor.length, sample: glow[0] ? getComputedStyle(glow[0]).filter : '' };
  });
  if (r.arcs) rows.push(t + ': arcs ' + r.arcs + ' glowing ' + r.glow + (r.black ? ' BLACK ' + r.black : '') + ' | ' + r.sample);
  if (t === 'recommendations' || t === 'integrations' || t === 'dashboard') await page.screenshot({ path: b.T + 'gl-' + t + '.png', fullPage: true });
}
console.log(rows.join('\n'));
console.log('errors', JSON.stringify(b.errs)); await b.close();
