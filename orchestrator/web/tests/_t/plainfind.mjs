import { boot } from './intlib.mjs';
import { addPhishing, openCategory } from './phlib.mjs';
const b = await boot(); const { page } = b; await addPhishing(page); await b.go('scenarios'); await openCategory(page, 'ad');
console.log(JSON.stringify(await page.evaluate(() => [...document.querySelectorAll('#tab-scenarios ul, #tab-scenarios ol, #tab-scenarios h4')].filter((e) => e.offsetHeight > 0 && (getComputedStyle(e).listStyleType === 'disc' || (e.tagName === 'H4' && !e.className))).map((e) => { const r = e.getBoundingClientRect(); return { tag: e.tagName, cls: e.className, parent: e.parentElement.id || e.parentElement.className, text: e.textContent.replace(/\s+/g, ' ').slice(0, 120), y: Math.round(r.top), h: Math.round(r.height) }; }))));
await b.close();
