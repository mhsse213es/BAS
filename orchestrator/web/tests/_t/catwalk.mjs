import { boot } from './intlib.mjs';
import { addPhishing, openCategory } from './phlib.mjs';
const b = await boot(); const { page, T } = b; await addPhishing(page);
await b.go('scenarios'); await page.waitForTimeout(800);
const snap = () => page.evaluate(() => {
  const tab = document.getElementById('tab-scenarios');
  const vis = (e) => e && e.offsetHeight > 0;
  const parts = [];
  for (const id of ['adversary-section', 'sc-tmpl-filters', 'phishing-run-results', 'sc-foot', 'sc-toolbar']) { const e = document.getElementById(id); if (vis(e)) parts.push(id + (id === 'sc-foot' ? '(' + e.textContent.replace(/\s+/g, ' ').slice(0, 28) + ')' : '')); }
  if (vis(tab.querySelector('.sc-skip-note'))) parts.push('skip-note');
  const g = document.getElementById('sc-tile-grid');
  const cards = [...g.querySelectorAll('.sc-card, .adv-card, .rk-empty')].filter(vis);
  const tags = [...new Set(cards.map((c) => (c.querySelector('.sc-tag') || {}).textContent || c.className.split(' ')[0]))].slice(0, 6);
  // anything rendered with browser defaults inside the page: bullets or bare h4
  const plain = [...tab.querySelectorAll('ul, ol, h4')].filter((e) => vis(e) && (getComputedStyle(e).listStyleType === 'disc' || (e.tagName === 'H4' && !e.className))).length;
  const advCards = vis(document.getElementById('adversary-section')) ? document.querySelectorAll('#adv-grid > *').length : 0;
  return 'grid ' + cards.length + ' [' + tags.join(',') + ']' + (advCards ? ' actors ' + advCards : '') + ' | ' + parts.join(' ') + (plain ? ' | PLAIN ' + plain : '');
});
const cats = await page.evaluate(() => [...document.querySelectorAll('[data-on-click="openScenarioCategory"]')].map((e) => JSON.parse(e.getAttribute('data-args'))[0]));
console.log('== forward');
for (const k of cats) { await openCategory(page, k); console.log(k.padEnd(11), await snap()); await page.screenshot({ path: T + 'cat-' + k + '.png', fullPage: true }); }
console.log('== backward (from actors/templates/phishing into each)');
for (const from of ['actors', 'templates', 'phishing', 'intel']) for (const k of cats.filter((c) => c !== from)) { await openCategory(page, from); await openCategory(page, k); const s = await snap(); console.log(from + '>' + k.padEnd(11), s); }
console.log('== search across categories');
await openCategory(page, 'templates'); await page.fill('input[type=search], #sc-search, .sc-search input', 'ransom').catch(() => {}); await page.waitForTimeout(700); console.log('search in templates ->', await snap());
console.log('errors', JSON.stringify(b.errs)); await b.close();
