import { boot } from './dblib.mjs';
const sq = (s) => s.replace(/\s+/g, ' ');
const isOpen = (page, id) => page.evaluate((i) => !!document.getElementById(i)?.classList.contains('open'), id);
let b = await boot(); let { page, state, T } = b; await b.go();
console.log('NAV reached ->', await page.evaluate(() => !document.getElementById('tab-dbsim').classList.contains('is-hidden') && getComputedStyle(document.getElementById('tab-dbsim')).display !== 'none'));
console.log('HERO ->', sq(await page.locator('#hero-dbsim').innerText()).slice(0, 220));
console.log('SUMMARY ->', sq(await page.locator('#dbsim-summary').innerText()));
console.log('CLIENT ->', sq(await page.locator('#dbsim-client').innerText()));
await page.screenshot({ path: T + 'db-0.png', fullPage: true });
// start run: lab target needs exact id
const btn = page.locator('#dbs-start-btn');
console.log('START initial ->', await btn.isDisabled(), await page.locator('#dbs-start-why').innerText());
await page.selectOption('#dbsim-run-target', 'pg-core-lab'); await page.waitForTimeout(150);
console.log('  target facts ->', sq(await page.locator('.dbs-facts').innerText()));
await page.locator('.dbs-tile', { hasText: 'Audit coverage' }).click(); await page.locator('.dbs-tile', { hasText: 'Suspicious read' }).click(); await page.waitForTimeout(100);
console.log('  2 picked ->', await btn.isDisabled(), '|', await page.locator('#dbs-start-why').innerText(), '|', await page.locator('#dbs-selcount').innerText(), '| tiles on', await page.locator('.dbs-tile.on').count());
await page.locator('#dbsim-lab-confirm').fill('pg-core'); console.log('  partial id ->', await btn.isDisabled());
await page.locator('#dbsim-lab-confirm').pressSequentially('-lab'); console.log('  exact id ->', await btn.isDisabled(), '|', await btn.innerText(), '| focus kept', await page.evaluate(() => document.activeElement.id));
await page.screenshot({ path: T + 'db-start.png' });
state.fail['POST /api/dbsim-runs'] = 'agent agt-db-01 is offline'; state.status['POST /api/dbsim-runs'] = 503;
await btn.click(); await page.waitForTimeout(500); console.log('  REFUSED start ->', await b.toast(), '| banner', JSON.stringify(sq(await page.locator('#dbsim-active').innerText())), '| selection kept', await page.locator('.dbs-tile.on').count());
delete state.fail['POST /api/dbsim-runs'];
await btn.dblclick(); await page.waitForTimeout(600);
console.log('  OK start (dblclick) -> POSTs', state.calls.filter((c) => c.startsWith('POST /api/dbsim-runs ')).length, '|', await b.toast(), '| banner', sq(await page.locator('#dbsim-active').innerText()), '| confirm box cleared', JSON.stringify(await page.inputValue('#dbsim-lab-confirm')));
await page.screenshot({ path: T + 'db-run.png' });
// register dialog typed into while polling must survive
await page.locator('#dbsim-targets button', { hasText: '+ Register target' }).click(); await page.waitForTimeout(300); await page.fill('#dbsim-name', 'Typing during poll');
await page.waitForTimeout(11500);
console.log('  after poll -> banner', sq(await page.locator('#dbsim-active').innerText()), '| dialog still open', await isOpen(page, 'dbsim-register-overlay'), '| typed kept', await page.inputValue('#dbsim-name'), '| results rows', await page.locator('#dbsim-results tbody tr').count());
await page.locator('#dbsim-register-overlay button', { hasText: 'Cancel' }).click();
await page.locator('#dbsim-active button', { hasText: 'Dismiss' }).click(); console.log('  dismiss ->', JSON.stringify(await page.locator('#dbsim-active').innerText()));
// client target needs client mode
await page.selectOption('#dbsim-run-target', 'my-cards-client'); await page.locator('.dbs-tile').first().click();
console.log('CLIENT target -> lab box shown', await page.locator('#dbsim-lab-confirm').count(), '| btn disabled', await btn.isDisabled(), '| why', await page.locator('#dbs-start-why').innerText());
await page.locator('#dbsim-client button', { hasText: 'Turn on' }).click(); await page.waitForTimeout(300);
console.log('  turn on confirm ->', sq(await page.locator('#confirm-diff-overlay').innerText()).slice(0, 140));
await page.locator('#confirm-diff-submit-btn').click(); await page.waitForTimeout(700); console.log('  turned on ->', await b.toast(), '|', sq(await page.locator('#dbsim-client .dbs-mode').innerText()), '| client target why now', await page.locator('#dbs-start-why').innerText(), '| disabled', await btn.isDisabled());
state.fail['PUT /api/dbsim/settings/client-mode'] = 'audit store unavailable'; await page.locator('#dbsim-client button', { hasText: 'Turn off' }).click(); await page.waitForTimeout(600); console.log('  refused off ->', await b.toast(), '| still', sq(await page.locator('#dbsim-client .dbs-mode b').innerText()));
delete state.fail['PUT /api/dbsim/settings/client-mode'];
// cancel a run
state.finishAfter = 99; await page.selectOption('#dbsim-run-target', 'pg-core-lab'); await page.locator('.dbs-tile').first().click(); await page.locator('#dbsim-lab-confirm').fill('pg-core-lab'); await btn.click(); await page.waitForTimeout(500);
await page.locator('#dbsim-active button', { hasText: 'Cancel run' }).click(); await page.waitForTimeout(800); console.log('CANCEL ->', await b.toast(), '|', sq(await page.locator('#dbsim-active').innerText()));
console.log('errors', JSON.stringify(b.errs), '| native', JSON.stringify(state.dialogs)); await b.close();

// targets: register, identity, delete
b = await boot(); ({ page, state, T } = b); await b.go();
await page.locator('#dbsim-hero-register').click(); await page.waitForTimeout(300);
console.log('REGISTER (hero) -> open', await isOpen(page, 'dbsim-register-overlay'), '| focus', await page.evaluate(() => document.activeElement.id), '| lab-confirm shown', await page.locator('#dbsim-labconf-wrap').isVisible(), '| hint', await page.locator('#dbsim-mode-hint').innerText());
await page.screenshot({ path: T + 'db-reg.png' });
await page.locator('#dbsim-reg-btn').click(); await page.waitForTimeout(200); console.log('  empty ->', sq(await page.locator('#dbsim-reg-err').innerText()).slice(0, 120), '| POSTs', state.calls.filter((c) => c.startsWith('POST /api/dbsim-targets')).length);
for (const [id, v] of [['dbsim-id', 'Core Replica'], ['dbsim-name', 'Core banking replica'], ['dbsim-host', 'db02.lab'], ['dbsim-port', '70000'], ['dbsim-database', 'x'], ['dbsim-cred', 'core-ro'], ['dbsim-agent', 'agt-db-03'], ['dbsim-expected', 'bas_probe']]) await page.fill('#' + id, v);
  await page.locator('#dbsim-reg-btn').click(); await page.waitForTimeout(200); console.log('  bad shapes ->', sq(await page.locator('#dbsim-reg-err').innerText()));
  for (const [id, v] of [['dbsim-id', 'core-replica-2'], ['dbsim-cred', 'dbcred:core-ro'], ['dbsim-agent', '0123456789abcdef'], ['dbsim-expected', '7301234567890123456']]) await page.fill('#' + id, v);
await page.locator('#dbsim-reg-btn').click(); await page.waitForTimeout(200); console.log('  bad port ->', sq(await page.locator('#dbsim-reg-err').innerText()));
await page.fill('#dbsim-port', '5432'); await page.locator('#dbsim-reg-btn').click(); await page.waitForTimeout(500); console.log('  REFUSED (dup name) ->', sq(await page.locator('#dbsim-reg-err').innerText()), '| open', await isOpen(page, 'dbsim-register-overlay'));
await page.selectOption('#dbsim-mode', 'client'); console.log('  client mode -> lab-confirm hidden', !(await page.locator('#dbsim-labconf-wrap').isVisible()), '| hint', await page.locator('#dbsim-mode-hint').innerText());
await page.fill('#dbsim-name', 'Payments RO'); await page.selectOption('#dbsim-engine', 'mysql'); await page.fill('#dbsim-expected', '3E11FA47-71CA-11E1-9E33-C80AA9429562'); await page.fill('#dbsim-id', 'payments-ro'); await page.locator('#dbsim-reg-btn').dblclick(); await page.waitForTimeout(700);
console.log('  OK ->', await b.toast(), '| open', await isOpen(page, 'dbsim-register-overlay'), '| POSTs', state.calls.filter((c) => c.startsWith('POST /api/dbsim-targets ')).length, '| body', state.calls.filter((c) => c.startsWith('POST /api/dbsim-targets ')).at(-1).slice(0, 260));
const row = (n) => page.locator('#dbsim-targets tbody tr', { hasText: n });
await row('Cards (client)').locator('button', { hasText: 'Check identity' }).click(); await page.waitForTimeout(600); console.log('IDENTITY fail ->', await b.toast(), '| cell', sq(await row('Cards (client)').locator('td').nth(4).innerText()));
await row('New lab DB').locator('button', { hasText: 'Check identity' }).click(); await page.waitForTimeout(600); console.log('IDENTITY ok ->', await b.toast(), '| hero verified', await page.locator('#dbs-hs-verified').innerText());
state.fail['/identity-check'] = 'agent offline'; await row('New lab DB').locator('button', { hasText: 'Check identity' }).click(); await page.waitForTimeout(600); console.log('IDENTITY refused ->', await b.toast()); delete state.fail['/identity-check'];
await row('New lab DB').locator('button', { hasText: 'Delete' }).click(); await page.waitForTimeout(300); console.log('DELETE confirm ->', sq(await page.locator('#confirm-diff-overlay').innerText()).slice(0, 120), '| native', JSON.stringify(state.dialogs));
state.fail['DELETE /api/dbsim-targets/pg-new-lab'] = 'target has a running job'; state.status['DELETE /api/dbsim-targets/pg-new-lab'] = 409;
await page.locator('#confirm-diff-submit-btn').click(); await page.waitForTimeout(600); console.log('  refused ->', await b.toast(), '| row still', await row('New lab DB').count());
delete state.fail['DELETE /api/dbsim-targets/pg-new-lab'];
await row('New lab DB').locator('button', { hasText: 'Delete' }).click(); await page.waitForTimeout(300); await page.locator('#confirm-diff-submit-btn').click(); await page.waitForTimeout(700); console.log('  ok ->', await b.toast(), '| row gone', (await row('New lab DB').count()) === 0);
// results + report
console.log('RESULTS seg ->', sq(await page.locator('#dbsim-results .rk-seg').innerText()), '| unknown scenario row', sq(await page.locator('#dbsim-results tbody tr', { hasText: 'future' }).innerText()));
await page.locator('#dbsim-results .rk-seg button', { hasText: 'Fail' }).click(); await page.waitForTimeout(150); console.log('  Fail filter ->', await page.locator('#dbsim-results tbody tr').count());
await page.locator('#dbsim-results .rk-seg button', { hasText: 'All' }).click();
await page.locator('#dbsim-results tbody tr', { hasText: 'Audit coverage' }).locator('button', { hasText: 'View report' }).click(); await page.waitForTimeout(900);
const fr = page.frameLocator('#dbsim-report-frame');
console.log('REPORT -> open', await isOpen(page, 'dbsim-report-overlay'), '| title', await page.locator('#dbsim-report-title').innerText(), '| sub', await page.locator('#dbsim-report-sub').innerText(), '| h1', await fr.locator('#rep-h').innerText(), '| inline style applied', await fr.locator('#rep-h').evaluate((e) => getComputedStyle(e).color), '| script ran', await fr.locator('body').evaluate((e) => e.dataset.ran || 'no'), '| open-tab href', await page.locator('#dbsim-report-open').getAttribute('href'));
await page.screenshot({ path: T + 'db-report.png' });
await page.keyboard.press('Escape'); await page.waitForTimeout(300); console.log('  Esc -> open', await isOpen(page, 'dbsim-report-overlay'));
await page.locator('#dbsim-results tbody tr', { hasText: 'Suspicious read' }).locator('button', { hasText: 'View report' }).click(); await page.waitForTimeout(700); console.log('REPORT unreadable ->', await b.toast(), '| drawer open', await isOpen(page, 'dbsim-report-overlay'));
console.log('errors', JSON.stringify(b.errs), '| native', JSON.stringify(state.dialogs), '| csp', JSON.stringify(state.csp)); await b.close();

// load failures, roles, empty, phone, light
for (const [label, key, st] of [['targets 500', 'GET /api/dbsim-targets', 500], ['runs 500', 'GET /api/dbsim-runs', 500], ['settings 403', 'GET /api/dbsim/settings', 403], ['summary 500', 'GET /api/dbsim-summary', 500]]) {
  b = await boot(); ({ page, state } = b); state.fail[key] = 'db down'; state.status[key] = st; await b.go();
  console.log('FAIL', label, '->', ['#dbsim-targets', '#dbsim-results', '#dbsim-client', '#dbsim-summary', '#dbsim-start'].map((s) => s + ':' + 0).length && JSON.stringify(await page.evaluate(() => ['dbsim-targets', 'dbsim-results', 'dbsim-client', 'dbsim-summary', 'dbsim-start'].map((i) => i.slice(6) + '=' + (document.getElementById(i).querySelector('.rk-failed') ? 'FAILED' : 'ok')).join(' '))), '| hero', sq(await page.locator('#hero-dbsim .hero-stats').innerText()));
  if (label === 'targets 500') { delete state.fail[key]; await page.locator('#dbsim-targets button', { hasText: 'Retry' }).click(); await page.waitForTimeout(800); console.log('  retry -> rows', await page.locator('#dbsim-targets tbody tr').count()); }
  await b.close();
}
for (const role of ['analyst', 'viewer']) {
  b = await boot({ role }); ({ page } = b); await b.go();
  console.log('ROLE', role, '-> hero register shown', await page.locator('#dbsim-hero-register').isVisible(), '| target actions', await page.locator('#dbsim-targets .dbs-acts button').count(), '| start form', await page.locator('#dbs-start-btn').count(), '|', sq(await page.locator('#dbsim-start').innerText()).slice(-60), '| client', sq(await page.locator('#dbsim-client').innerText()).slice(-45), '| reports', await page.locator('#dbsim-results button', { hasText: 'View report' }).count());
  await b.close();
}
b = await boot({ data: { targets: [], runs: [], summary: { preventionBlocked: 0, preventionAssessable: 0, detectionCaught: 0, detectionAssessable: 0, unableToAssess: 0 } } }); ({ page, T } = b); await b.go();
console.log('EMPTY ->', sq(await page.locator('#dbsim-start').innerText()).slice(0, 120), '| targets', sq(await page.locator('#dbsim-targets').innerText()).slice(0, 80), '| results', sq(await page.locator('#dbsim-results').innerText()).slice(0, 80), '| summary', sq(await page.locator('#dbsim-summary').innerText()).slice(0, 120));
await page.screenshot({ path: T + 'db-empty.png', fullPage: true }); await b.close();
b = await boot({ viewport: { width: 420, height: 900 } }); ({ page, T } = b); await b.go(); await page.screenshot({ path: T + 'db-phone.png', fullPage: true }); console.log('PHONE h-scroll', await page.evaluate(() => document.documentElement.scrollWidth > innerWidth + 1)); await b.close();
b = await boot({ theme: 'light' }); ({ page, T } = b); await b.go(); await page.screenshot({ path: T + 'db-light.png', fullPage: true }); console.log('LIGHT errors', JSON.stringify(b.errs)); await b.close();
