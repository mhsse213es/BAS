import { boot } from './intlib.mjs';
import { addPhishing, openCategory } from './phlib.mjs';
const b = await boot(); const { page, T } = b; await addPhishing(page);
await page.route('**/api/scenarios/intel-skipped', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ minTechniques: 2, actors: [{ name: 'Lazarus' }, { name: 'Kimsuky' }] }) }));
await b.go('scenarios');
const note = () => page.evaluate(() => { const e = document.querySelector('#tab-scenarios .sc-skip-note'); return e && e.offsetHeight ? 'shown' : 'none'; });
for (const k of ['intel', 'all', 'ad', 'phishing', 'templates', 'actors', 'intel']) { await openCategory(page, k); console.log(k.padEnd(10), 'skip note', await note()); }
await page.locator('#sc-tile-grid').screenshot({ path: T + 'intel-note.png' });
const st = await page.evaluate(() => { const e = document.querySelector('.sc-skip-note'); const c = getComputedStyle(e); return c.backgroundColor + ' | ' + c.padding + ' | ' + c.borderRadius; });
console.log('note style', st, '| errors', JSON.stringify(b.errs)); await b.close();
