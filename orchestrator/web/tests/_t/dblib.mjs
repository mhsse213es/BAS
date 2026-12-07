// Stateful dummy backend for the Database Security (dbsim) page. index.html is served with the console's real CSP
// (cmd/server/static.go dashboardCSP) so the report frame is exercised under the production policy.
// Failure switches: state.fail['POST /api/dbsim-runs'] = 'msg' ("METHOD path" exact, or any path containing the key);
// state.status[key] = HTTP status (default 500).
import { chromium } from 'playwright-core';
import { createServer } from 'node:http';
import { join, normalize, resolve } from 'node:path';
import { readFile } from 'node:fs/promises';
import { fixtureSet } from './fixtures-rich.mjs';
const CSP = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; object-src 'none'; frame-ancestors 'none'";
const TYPES = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.png': 'image/png', '.woff2': 'font/woff2', '.svg': 'image/svg+xml' };
const ago = (m) => new Date(Date.now() - m * 60000).toISOString();
export function seed() {
  return {
    settings: { clientModeEnabled: false },
    targets: [
      { id: 'pg-core-lab', displayName: 'Core banking replica', engine: 'postgresql', host: 'db01.lab.local', port: 5432, database: 'corebank', agentId: 'agt-db-01', credentialRef: 'dbsim-pg', expectedIdentity: 'bas_probe', mode: 'lab', labConfirmed: true, identityCheck: { checked: true, passed: true, at: ago(40), reasons: [] } },
      { id: 'my-cards-client', displayName: 'Cards (client)', engine: 'mysql', host: '10.20.1.7', port: 3306, database: 'cards', agentId: 'agt-db-02', credentialRef: 'dbsim-my', expectedIdentity: 'ro_audit', mode: 'client', labConfirmed: false, identityCheck: { checked: true, passed: false, at: ago(300), reasons: ['role has INSERT on cards.txn'] }, clientEligible: false },
      { id: 'pg-new-lab', displayName: 'New lab DB', engine: 'postgresql', host: 'db09.lab.local', port: 5432, database: 'scratch', agentId: 'agt-db-01', credentialRef: 'dbsim-pg2', expectedIdentity: 'bas_probe', mode: 'lab', labConfirmed: false, identityCheck: { checked: false } },
    ],
    runs: [
      { id: 'r1', scenarioId: 'dbsim-db04-audit-coverage', targetId: 'pg-core-lab', engine: 'postgresql', runId: 'job-1', result: 'PASS', createdAt: ago(60) },
      { id: 'r2', scenarioId: 'dbsim-db10-write-delete-prevention', targetId: 'pg-core-lab', engine: 'postgresql', runId: 'job-1', result: 'FAIL', createdAt: ago(61) },
      { id: 'r3', scenarioId: 'dbsim-db05-suspicious-read', targetId: 'my-cards-client', engine: 'mysql', runId: 'job-2', result: 'ERROR', createdAt: ago(300) },
      { id: 'r4', scenarioId: 'dbsim-db01-auth-policy', targetId: 'my-cards-client', engine: 'mysql', runId: 'job-2', result: 'SKIPPED', createdAt: ago(301) },
      { id: 'r5', scenarioId: 'dbsim-db99-future', targetId: 'gone-target', engine: 'postgresql', runId: 'job-0', result: 'PASS', createdAt: ago(9000) },
    ],
    summary: { preventionBlocked: 3, preventionAssessable: 5, detectionCaught: 1, detectionAssessable: 4, unableToAssess: 2, responseTested: false, reportsSkipped: 0 },
    jobs: {},
  };
}
export async function boot(opts = {}) {
  const dist = resolve('dist'), strip = new RegExp('^[/]+');
  const server = createServer(async (q, s) => { const p = decodeURIComponent(new URL(q.url, 'http://x').pathname); const f = join(dist, normalize(p === '/' ? '/index.html' : p).replace(strip, '')); let d; try { d = await readFile(f); } catch { s.writeHead(404); return s.end(); } const ext = f.slice(f.lastIndexOf('.')); const h = { 'content-type': TYPES[ext] || 'application/octet-stream' }; if (ext === '.html') h['content-security-policy'] = CSP; s.writeHead(200, h); s.end(d); });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const origin = 'http://127.0.0.1:' + server.address().port;
  const fx = fixtureSet('rich');
  const browser = await chromium.launch();
  const ctx = await browser.newContext({ viewport: opts.viewport || { width: 1440, height: 900 } });
  const page = await ctx.newPage();
  const state = Object.assign({ fail: {}, status: {}, calls: [], dialogs: [], csp: [] }, seed(), opts.data || {});
  const errs = []; page.on('pageerror', (e) => errs.push(e.message.slice(0, 160)));
  page.on('console', (m) => { if (/Content Security Policy|Refused/i.test(m.text())) state.csp.push(m.text().slice(0, 160)); });
  page.on('dialog', async (d) => { state.dialogs.push(d.type() + ': ' + d.message().slice(0, 80)); await d.accept(); });
  await page.addInitScript((t) => { try { localStorage.setItem('bas_role', t[0]); localStorage.setItem('audspect_theme', t[1]); } catch (e) { /* sandboxed report frame */ } }, [opts.role || 'admin', opts.theme || 'dark']);
  const json = (r, body, status = 200) => r.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
  let seq = 10;
  await page.route('**/*', async (r) => {
    const req = r.request(), u = new URL(req.url()), path = u.pathname, m = req.method();
    if (u.hostname !== '127.0.0.1') return r.fulfill({ status: 204, body: '' });
    if (!path.startsWith('/api/dbsim')) { if (path === '/ready' || path.startsWith('/api/')) return json(r, fx(m, u)); return r.continue(); }
    const body = m === 'GET' || m === 'DELETE' ? null : (() => { try { return JSON.parse(req.postData() || '{}'); } catch { return {}; } })();
    state.calls.push(m + ' ' + path + (body ? ' ' + JSON.stringify(body).slice(0, 220) : ''));
    const fk = Object.keys(state.fail).find((k) => state.fail[k] && (k.includes(' ') ? k === m + ' ' + path : path.includes(k)));
    if (fk) return json(r, { error: state.fail[fk] }, state.status[fk] || 500);
    const seg = path.split('/');
    if (path === '/api/dbsim/settings') return json(r, state.settings);
    if (path === '/api/dbsim/settings/client-mode') { state.settings.clientModeEnabled = !!body.enabled; return json(r, state.settings); }
    if (path === '/api/dbsim-targets' && m === 'GET') return json(r, { targets: state.targets });
    if (path === '/api/dbsim-targets' && m === 'POST') { if (!/^[a-z0-9][a-z0-9._-]{0,62}$/.test(body.id || '')) return json(r, { error: 'id must be 1-63 characters of a-z 0-9 . _ - starting with a letter or digit' }, 400); if (!/^dbcred:/.test(body.credentialRef || '')) return json(r, { error: 'credentialRef must be dbcred:<name>' }, 400); if (state.targets.some((t) => t.displayName === body.displayName)) return json(r, { error: 'a target with that name exists' }, 409); const t = Object.assign({ identityCheck: { checked: false } }, body); state.targets.push(t); return json(r, t, 201); }
    if (seg[3] && path.endsWith('/identity-check')) { if (state.identityNotWired) return json(r, { error: 'the read-only identity check cannot be dispatched yet: no agent dispatch is configured; the target stays unverified' }, 501); const t = state.targets.find((x) => x.id === seg[3]); const ok = !/client/.test(t.mode); t.identityCheck = { checked: true, passed: ok, at: new Date().toISOString(), reasons: ok ? [] : ['role has INSERT on cards.txn'] }; return json(r, { passed: ok, reasons: t.identityCheck.reasons, target: t }); }
    if (seg[3] && path.startsWith('/api/dbsim-targets/') && m === 'DELETE') { state.targets = state.targets.filter((x) => x.id !== seg[3]); return json(r, { deleted: true }); }
    if (path === '/api/dbsim-runs' && m === 'GET') return json(r, { runs: state.runs });
    if (path === '/api/dbsim-runs' && m === 'POST') {
      const t = state.targets.find((x) => x.id === body.targetId);
      if (t.mode === 'lab' && body.labConfirmation !== t.id) return json(r, { error: 'lab confirmation required' }, 400);
      if (t.mode === 'client' && !state.settings.clientModeEnabled) return json(r, { error: 'client mode is disabled' }, 403);
      const id = 'job-' + ++seq; state.jobs[id] = { runId: id, status: 'pending', targetId: t.id, agentId: t.agentId, reason: '', polls: 0, scenarios: body.scenarioIds };
      return json(r, { runId: id, status: 'pending' }, 202);
    }
    if (seg[3] && path.endsWith('/cancel')) { const j = state.jobs[seg[3]]; if (!j) return json(r, { error: 'run not found' }, 404); j.status = 'cancelled'; j.reason = 'cancelled by admin'; return json(r, { cancelled: true }); }
    if (seg[2] === 'dbsim-jobs') {
      const j = state.jobs[seg[3]]; if (!j) return json(r, { error: 'job not found' }, 404);
      if (j.status === 'pending' || j.status === 'running') { j.polls++; j.status = j.polls >= (state.finishAfter || 2) ? 'completed' : 'running'; if (j.status === 'completed') j.scenarios.forEach((s) => state.runs.unshift({ id: 'r' + ++seq, scenarioId: s, targetId: j.targetId, engine: 'postgresql', runId: j.runId, result: 'PASS', createdAt: new Date().toISOString() })); }
      return json(r, { runId: j.runId, status: j.status, reason: j.reason, targetId: j.targetId, agentId: j.agentId });
    }
    if (seg[3] && path.endsWith('/report')) {
      if (seg[3] === 'r3') return json(r, { error: 'stored report is not readable' }, 500);
      return r.fulfill({ status: 200, contentType: 'text/html; charset=utf-8', body: '<!doctype html><html><head><style>body{font:14px sans-serif;color:#123;margin:24px}h1{color:#b00}</style></head><body><h1 id="rep-h">Report for ' + seg[3] + '</h1><p>Prevention: blocked</p><script>document.body.dataset.ran="yes"</script></body></html>' });
    }
    if (path === '/api/dbsim-summary') return json(r, state.summary);
    return json(r, {});
  });
  await page.routeWebSocket(/ws/, () => {});
  await page.goto(origin + '/index.html');
  await page.waitForFunction(() => getComputedStyle(document.getElementById('app')).display !== 'none');
  await page.waitForTimeout(700);
  const go = async () => { await page.evaluate(() => { const el = [...document.querySelectorAll('[data-on-click="showTab"]')].find((e) => JSON.parse(e.getAttribute('data-args') || '[]')[0] === 'dbsim'); el && el.click(); }); await page.waitForTimeout(1200); };
  const toast = () => page.evaluate(() => { const e = document.getElementById('toast'); return e ? (e.className + ': ' + e.textContent).slice(0, 200) : ''; });
  const close = async () => { await browser.close(); server.close(); };
  return { page, state, errs, go, toast, close, T: 'C:/Users/Administrator/AppData/Local/Temp/' };
}
