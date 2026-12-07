import { boot } from './dblib.mjs';
const sq = (s) => s.replace(/\s+/g, ' ');
let b = await boot({ role: 'analyst' }); let { page, state } = b; await b.go();
console.log('ANALYST options ->', JSON.stringify(await page.locator('#dbsim-run-target option').allInnerTexts()));
await page.selectOption('#dbsim-run-target', 'my-cards-client'); await page.locator('.dbs-tile').first().click();
console.log('  client target -> disabled', await page.locator('#dbs-start-btn').isDisabled(), '|', await page.locator('#dbs-start-why').innerText());
await b.close();
b = await boot({ data: { identityNotWired: true } }); ({ page, state } = b); await b.go();
await page.locator('#dbsim-targets tbody tr', { hasText: 'New lab DB' }).locator('button', { hasText: 'Check identity' }).click(); await page.waitForTimeout(600);
console.log('IDENTITY 501 ->', await b.toast());
// poll race + start blocked while running
state.finishAfter = 99; state.finishAfter = 99;
await page.selectOption('#dbsim-run-target', 'pg-core-lab'); await page.locator('.dbs-tile').first().click(); await page.locator('#dbsim-lab-confirm').fill('pg-core-lab'); await page.locator('#dbs-start-btn').click(); await page.waitForTimeout(600);
console.log('RUNNING -> start disabled', await page.locator('#dbs-start-btn').isDisabled(), '|', await page.locator('#dbs-start-why').innerText());
// focus kept across a refresh while typing in lab confirm
await page.locator('#dbsim-active button', { hasText: 'Cancel run' }).click(); await page.waitForTimeout(400);
await page.locator('#dbsim-lab-confirm').click(); await page.keyboard.type('pg-co'); 
await page.evaluate(() => window.__x = 1); await page.waitForTimeout(5600); await page.keyboard.type('re-lab');
console.log('FOCUS across refresh ->', await page.evaluate(() => document.activeElement.id), '| value', await page.inputValue('#dbsim-lab-confirm'));
console.log('errors', JSON.stringify(b.errs), '| native', JSON.stringify(state.dialogs), '| csp', JSON.stringify(state.csp)); await b.close();
