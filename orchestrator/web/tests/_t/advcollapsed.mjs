import { boot } from './intlib.mjs';
import { openCategory } from './phlib.mjs';
const b = await boot(); await b.page.evaluate(() => localStorage.setItem('adversary_library_collapsed', '1')); await b.page.reload(); await b.page.waitForTimeout(1200);
await b.go('scenarios'); await openCategory(b.page, 'actors'); await b.page.waitForTimeout(500);
console.log('saved-collapsed -> body visible', await b.page.locator('#adversary-body').isVisible(), '| cards', await b.page.locator('#adv-grid .sc-card').count());
await b.close();
