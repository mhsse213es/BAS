import { boot } from './dblib.mjs';
const b = await boot({ viewport: { width: 420, height: 900 } }); await b.go();
console.log(JSON.stringify(await b.page.evaluate(() => ['dbsim-targets', 'dbsim-results'].map((i) => { const w = document.querySelector('#' + i + ' .tbl-wrap'); return i + ' scrollW=' + w.scrollWidth + ' clientW=' + w.clientWidth + ' overflowX=' + getComputedStyle(w).overflowX; }))), '| page h-scroll', await b.page.evaluate(() => document.documentElement.scrollWidth > innerWidth + 1));
await b.page.locator('#dbsim-targets .tbl-wrap').evaluate((w) => { w.scrollLeft = 9999; }); await b.page.locator('#dbsim-targets').screenshot({ path: b.T + 'db-phone-tbl.png' });
await b.close();
