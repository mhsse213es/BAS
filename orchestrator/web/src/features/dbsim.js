// Database Security Simulation (dbsim) page: summary, client read-only mode, start a run, live run status, targets and
// stored results. Talks only to the /api/dbsim* endpoints. Pure rules live in dbsim-model.js.
//
// Each section paints into its own slot, so live status polling and form input never redraw (and wipe) the rest of the
// page. A failed request is shown as a failure, never as an empty list. The register form and the report viewer are a
// dialog and a drawer outside the tab, so a repaint cannot destroy them either.
import { apicall, apicallOk } from '../core/api.js';
import { x } from '../core/escape.js';
import { on } from '../core/actions.js';
import { showToast, fmtDate, ago } from '../core/util.js';
import { failureOf, failureHtml } from '../core/load-state.js';
import { seg, pill, empty, icon } from '../core/kit.js';
import { setHeroStat } from './shell-ui.js';
import { openConfirmDiffModal } from './compliance.js';
import { ROLE } from './shell.js';
import * as M from './dbsim-model.js';

var POLL_MS = 5000;
var S = {
  settings: null, targets: null, runs: null, summary: null,
  fail: {},              // section -> { kind, status } when its load failed
  selected: {},          // scenario id -> true
  labConfirm: '',        // typed target id for a lab run
  targetId: '',          // target chosen for a new run
  activeRun: null,       // { runId, status, reason, targetId, pollError, lost }
  result: 'all',         // results filter
  busy: {},              // action key -> true while its request is in flight
};
var pollTimer = null;

function el(id) { return document.getElementById(id); }
function put(id, html) { var e = el(id); if (e) e.innerHTML = html; }
function targetById(id) { return (S.targets || []).filter(function(t) { return t.id === id; })[0] || null; }
function targetName(id) { var t = targetById(id); return t ? (t.displayName || t.id) : (id || '—'); }
function selectedIds() {
  var t = targetById(S.targetId);
  return M.catalogFor(t && t.engine).map(function(c) { return c.id; }).filter(function(id) { return S.selected[id]; });
}

// load: the parsed body, or a tagged failure when the request itself failed (network, 401 handled by apicall).
function load(path) { return apicall(path).then(function(r) { return r; }, function() { return { __fail: { kind: 'error' } }; }); }
function failOf(r, key) {
  if (r && r.__fail) return r.__fail;
  var f = failureOf(r);
  if (f) return f;
  if (key && !(Array.isArray(r) || (r && Array.isArray(r[key])))) return { kind: 'error' };
  return null;
}
function listOf(r, key) { return Array.isArray(r) ? r : (r && r[key]) || []; }

export function loadDBSimTab() {
  var hb = el('dbsim-hero-register');
  if (hb) { hb.hidden = !M.canManage(ROLE); hb.style.display = M.canManage(ROLE) ? '' : 'none'; } // .btn's display beats [hidden]
  return Promise.all([load('/api/dbsim/settings'), load('/api/dbsim-targets'), load('/api/dbsim-runs?limit=500'), load('/api/dbsim-summary')])
    .then(function(res) {
      S.fail = { settings: failOf(res[0]), targets: failOf(res[1], 'targets'), runs: failOf(res[2], 'runs'), summary: failOf(res[3]) };
      S.settings = S.fail.settings ? null : res[0];
      S.targets = S.fail.targets ? null : listOf(res[1], 'targets');
      S.runs = S.fail.runs ? null : listOf(res[2], 'runs').slice().sort(function(a, b) { return (Date.parse(b.createdAt) || 0) - (Date.parse(a.createdAt) || 0); });
      S.summary = S.fail.summary ? null : res[3];
      if (S.targetId && !targetById(S.targetId)) { S.targetId = ''; S.labConfirm = ''; }
      paintAll();
    });
}
export function refreshDBSimTab() { return loadDBSimTab(); }

function paintAll() {
  var a = document.activeElement, keep = a && a.id === 'dbsim-lab-confirm' ? a.selectionStart : null;
  paintHero(); paintActive(); paintSummary(); paintClientMode(); paintStart(); paintTargets(); paintResults();
  if (keep != null) { var b = el('dbsim-lab-confirm'); if (b) { b.focus({ preventScroll: true }); b.setSelectionRange(keep, keep); } }
}

function paintHero() {
  var h = M.heroStats(S.targets, S.runs);
  setHeroStat('dbs-hs-targets', S.targets ? h.targets : '—');
  setHeroStat('dbs-hs-verified', S.targets ? h.verified : '—');
  setHeroStat('dbs-hs-runs', S.runs ? (h.runs >= 500 ? '500+' : h.runs) : '—');
  setHeroStat('dbs-hs-latest', S.runs ? (h.latest ? ago(new Date(h.latest).toISOString()) : 'Never') : '—');
}

// ── Summary ──
function metric(label, a, b, tone, none) {
  var p = M.pct(a, b);
  return '<div class="dbs-metric"><div class="dbs-metric-h"><span>' + x(label) + '</span><b>' + (p == null ? '—' : p + '%') + '</b></div>' +
    '<div class="rk-bar"><i class="tone-' + tone + '" data-w="' + (p || 0) + '"></i></div>' +
    '<div class="muted dbs-metric-s">' + (p == null ? x(none) : x(a + ' of ' + b + ' assessable')) + '</div></div>';
}
function paintSummary() {
  if (S.fail.summary) { put('dbsim-summary', '<div class="rk-hd"><h2>Results summary</h2></div>' + failureHtml('the results summary', S.fail.summary, 'refreshDBSimTab')); return; }
  var s = S.summary || {};
  put('dbsim-summary', '<div class="rk-hd"><h2>Results summary</h2><span class="rk-hd-sub">latest run of each scenario and target</span></div>' +
    '<div class="dbs-metrics">' +
      metric('Prevention blocked', s.preventionBlocked, s.preventionAssessable, 'ok', 'Nothing assessable yet') +
      metric('Detection caught', s.detectionCaught, s.detectionAssessable, 'info', 'Nothing assessable yet') +
      '<div class="dbs-metric"><div class="dbs-metric-h"><span>Unable to assess</span><b>' + x(Number(s.unableToAssess) || 0) + '</b></div>' +
      '<div class="muted dbs-metric-s">checks that could not be graded</div></div>' +
    '</div>' +
    '<p class="muted dbs-note">Response is not tested by this product.' +
      (s.reportsSkipped ? ' ' + x(s.reportsSkipped) + ' stored report(s) could not be read and are not counted.' : '') + '</p>');
}

// ── Client read-only mode ──
function paintClientMode() {
  var head = '<div class="rk-hd"><h2>Client read-only mode</h2></div>';
  if (S.fail.settings) { put('dbsim-client', head + failureHtml('the client mode setting', S.fail.settings, 'refreshDBSimTab')); return; }
  var onNow = !!(S.settings && S.settings.clientModeEnabled);
  var ctl = M.canManage(ROLE)
    ? '<button type="button" class="btn ' + (onNow ? 'btn-outline' : 'btn-primary') + ' btn-sm dbs-w-auto"' + (S.busy.client ? ' disabled' : '') + on('click', 'dbsimToggleClientMode', onNow ? 'false' : 'true') + '>' +
      (S.busy.client ? 'Saving…' : onNow ? 'Turn off' : 'Turn on') + '</button>'
    : '<span class="muted dbs-small">Only an administrator can change this.</span>';
  put('dbsim-client', head +
    '<div class="dbs-mode ' + (onNow ? 'is-on' : '') + '"><span class="dbs-mode-dot"></span><div><b>' + (onNow ? 'On' : 'Off') + '</b>' +
    '<span class="muted">' + (onNow ? 'Client targets with a recent passed identity check can be tested, read-only.' : 'Client targets cannot be tested. This is the default.') + '</span></div>' + ctl + '</div>' +
    '<p class="muted dbs-note">Client mode only ever reads. Lab targets are not affected by this setting.</p>');
}

// ── Start a run ──
function runActive() { return !!(S.activeRun && !M.TERMINAL[S.activeRun.status] && !S.activeRun.lost); }
function startProblem(t) {
  if (runActive()) return 'A run is in progress';
  if (!t) return 'Choose a target';
  var cp = M.clientRunProblem(t, ROLE, !!(S.settings && S.settings.clientModeEnabled));
  if (cp) return cp;
  if (!selectedIds().length) return 'Choose at least one scenario';
  if (!M.labConfirmOk(t, S.labConfirm)) return 'Type the target id to confirm this lab run';
  return '';
}
function paintStartState() {
  var t = targetById(S.targetId), why = startProblem(t), n = selectedIds().length;
  var b = el('dbs-start-btn');
  if (b) { b.disabled = !!why || !!S.busy.start; b.textContent = S.busy.start ? 'Starting…' : 'Start run' + (n ? ' · ' + n + ' scenario' + (n === 1 ? '' : 's') : ''); }
  var w = el('dbs-start-why'); if (w) w.textContent = S.busy.start ? '' : why;
  var c = el('dbs-selcount'); if (c) c.textContent = n + ' of ' + M.catalogFor(t && t.engine).length + ' selected';
}
function targetFacts(t) {
  if (!t) return '';
  var ic = t.identityCheck || {};
  return '<div class="dbs-facts">' + modePill(t) + identityPill(ic) +
    '<span class="mono muted">' + x(M.targetWhere(t)) + '</span><span class="muted">agent <span class="mono">' + x(t.agentId || '—') + '</span></span></div>';
}
function paintStart() {
  var head = '<div class="rk-hd"><h2>Start a run</h2><span class="rk-hd-sub">One job runs the chosen scenarios in order on one target; the server grades the results.</span></div>';
  if (!M.canRun(ROLE)) { put('dbsim-start', head + '<p class="muted dbs-note">Your role cannot start runs.</p>'); return; }
  if (S.fail.targets) { put('dbsim-start', head + failureHtml('targets', S.fail.targets, 'refreshDBSimTab')); return; }
  if (!S.targets || !S.targets.length) {
    put('dbsim-start', head + empty('database', 'No targets yet', M.canManage(ROLE) ? 'Register a database target to test it.' : 'An administrator registers database targets.') +
      (M.canManage(ROLE) ? '<div class="dt-empty-act"><button type="button" class="btn btn-primary btn-sm dbs-w-auto"' + on('click', 'dbsimOpenRegister') + '>+ Register target</button></div>' : ''));
    return;
  }
  var t = targetById(S.targetId);
  var opts = '<option value="">Choose a target…</option>' + S.targets.map(function(tg) {
    return '<option value="' + x(tg.id) + '"' + (tg.id === S.targetId ? ' selected' : '') + '>' + x(tg.displayName || tg.id) + ' — ' + x(tg.mode === 'client' ? (M.canManage(ROLE) ? 'client, read-only' : 'client, admin only') : 'lab') + '</option>';
  }).join('');
  var tiles = M.catalogFor(t && t.engine).map(function(c) {
    return '<label class="dbs-tile' + (S.selected[c.id] ? ' on' : '') + '"><input type="checkbox"' + (S.selected[c.id] ? ' checked' : '') + on('change', 'dbsimToggleScenario', c.id) + '>' +
      '<span class="dbs-code">' + x(c.code) + '</span><span class="dbs-tile-n">' + x(c.name) + '</span></label>';
  }).join('');
  var lab = t && t.mode === 'lab'
    ? '<div class="dbs-step"><div class="dbs-step-h"><span class="dbs-n">3</span><b>Confirm the lab run</b></div>' +
      '<label class="dbs-confirm"><span class="muted">Type the target id <code>' + x(t.id) + '</code> to confirm. Lab runs can change the database.</span>' +
      '<input id="dbsim-lab-confirm" class="inp-sm" type="text" autocomplete="off" spellcheck="false" value="' + x(S.labConfirm) + '"' + on('input', 'dbsimLabConfirmInput') + '></label></div>'
    : '';
  put('dbsim-start', head +
    '<div class="dbs-step"><div class="dbs-step-h"><span class="dbs-n">1</span><b>Target</b></div>' +
      '<select id="dbsim-run-target" class="inp-sm dbs-select" aria-label="Target"' + on('change', 'dbsimChooseTarget') + '>' + opts + '</select>' + targetFacts(t) + '</div>' +
    '<div class="dbs-step"><div class="dbs-step-h"><span class="dbs-n">2</span><b>Scenarios</b><span class="muted dbs-small" id="dbs-selcount"></span><span class="grow"></span>' +
      '<button type="button" class="btn btn-ghost btn-sm dbs-w-auto"' + on('click', 'dbsimSelectAll', 'all') + '>Select all</button>' +
      '<button type="button" class="btn btn-ghost btn-sm dbs-w-auto"' + on('click', 'dbsimSelectAll', 'none') + '>Clear</button></div>' +
      '<div class="dbs-tiles">' + tiles + '</div></div>' + lab +
    '<div class="dbs-start-foot"><span class="muted dbs-small" id="dbs-start-why"></span><button type="button" id="dbs-start-btn" class="btn btn-primary dbs-w-auto"' + on('click', 'dbsimStartRun') + '>Start run</button></div>');
  paintStartState();
}

export function dbsimToggleScenario(id, elx) {
  if (elx && elx.checked) S.selected[id] = true; else delete S.selected[id];
  var tile = elx && elx.closest ? elx.closest('.dbs-tile') : null;
  if (tile) tile.classList.toggle('on', !!S.selected[id]);
  paintStartState();
}
export function dbsimSelectAll(which) {
  var t = targetById(S.targetId);
  S.selected = {};
  if (which === 'all') M.catalogFor(t && t.engine).forEach(function(c) { S.selected[c.id] = true; });
  paintStart();
}
export function dbsimChooseTarget(elx) {
  S.targetId = elx ? elx.value : '';
  S.labConfirm = '';
  // A scenario selected for the previous target's engine may not apply to this one: never leave it checked, silently
  // excluded from both the count and the run.
  var t = targetById(S.targetId), ids = M.catalogFor(t && t.engine).map(function(c) { return c.id; });
  for (var id in S.selected) if (ids.indexOf(id) === -1) delete S.selected[id];
  paintStart();
}
// Typing only updates the Start button: a repaint would steal the focus from the box being typed in.
export function dbsimLabConfirmInput(elx) {
  S.labConfirm = elx ? elx.value.trim() : '';
  paintStartState();
}

export function dbsimStartRun() {
  var t = targetById(S.targetId), ids = selectedIds();
  if (S.busy.start) return;
  var why = startProblem(t);
  if (why) { showToast(why, 'err'); return; }
  S.busy.start = true; paintStartState();
  apicallOk('/api/dbsim-runs', { method: 'POST', body: JSON.stringify({ targetId: t.id, scenarioIds: ids, labConfirmation: t.mode === 'lab' ? S.labConfirm : '' }) })
    .then(function(res) {
      S.activeRun = { runId: res.runId, status: res.status || 'pending', reason: '', targetId: t.id };
      S.labConfirm = '';
      showToast('Run started on ' + (t.displayName || t.id), 'ok');
      paintStart(); paintActive(); startPolling();
    })
    .catch(function(e) { showToast('Run not started: ' + e.message, 'err'); })
    .finally(function() { S.busy.start = false; paintStartState(); });
}

// ── Live run status ──
function paintActive() {
  var r = S.activeRun, box = el('dbsim-active');
  if (!box) return;
  if (!r) { box.innerHTML = ''; return; }
  var done = !!M.TERMINAL[r.status] || r.lost;
  var tone = r.lost ? 'warn' : M.statusTone(r.status);
  var title = r.lost ? 'Run status unavailable' : done ? 'Run ' + r.status : 'Run in progress';
  box.innerHTML = '<div class="dbs-run tone-' + tone + '" role="status">' +
    (done ? '' : '<span class="dbs-spin" aria-hidden="true"></span>') +
    '<div class="dbs-run-t"><b>' + x(title) + '</b><span class="muted">' + x(targetName(r.targetId)) + ' · <span class="mono">' + x(r.runId) + '</span>' +
      (r.reason ? ' · ' + x(r.reason) : '') + (r.pollError && !done ? ' · could not refresh the status, retrying' : '') + '</span></div>' +
    pill(r.lost ? 'unknown' : (r.status || 'pending'), tone) +
    (!done && M.canRun(ROLE) ? '<button type="button" class="btn btn-outline btn-sm dbs-w-auto"' + (S.busy.cancel ? ' disabled' : '') + on('click', 'dbsimCancelRun', r.runId) + '>' + (S.busy.cancel ? 'Cancelling…' : 'Cancel run') + '</button>' : '') +
    (done ? '<button type="button" class="btn btn-ghost btn-sm dbs-w-auto" aria-label="Dismiss"' + on('click', 'dbsimDismissRun') + '>Dismiss</button>' : '') +
    '</div>';
}
export function dbsimDismissRun() { stopPolling(); S.activeRun = null; paintActive(); paintStartState(); }

export function dbsimCancelRun(runId) {
  if (S.busy.cancel) return;
  S.busy.cancel = true; paintActive();
  apicallOk('/api/dbsim-runs/' + encodeURIComponent(runId) + '/cancel', { method: 'POST' })
    .then(function() { showToast('Cancel requested', 'ok'); return pollOnce(); })
    .catch(function(e) { showToast('Run not cancelled: ' + e.message, 'err'); })
    .finally(function() { S.busy.cancel = false; paintActive(); });
}

function pollOnce() {
  var r = S.activeRun;
  if (!r || M.TERMINAL[r.status]) return Promise.resolve();
  return apicall('/api/dbsim-jobs/' + encodeURIComponent(r.runId)).then(function(job) {
    if (S.activeRun !== r) return; // a newer run (or a dismiss) replaced this one while the request was in flight
    var f = failureOf(job);
    if (f) {
      // 404: the job is gone, so stop asking. Anything else may be passing: say so and keep trying.
      if (f.status === 404) { r.lost = true; stopPolling(); } else r.pollError = true;
      paintActive();
      return;
    }
    S.activeRun = { runId: job.runId || r.runId, status: job.status, reason: job.reason || '', targetId: job.targetId || r.targetId };
    paintActive();
    if (M.TERMINAL[job.status]) { stopPolling(); return loadDBSimTab(); }
  }, function() { if (S.activeRun !== r) return; r.pollError = true; paintActive(); });
}
function startPolling() { stopPolling(); pollTimer = setInterval(pollOnce, POLL_MS); }
function stopPolling() { if (pollTimer) { clearInterval(pollTimer); pollTimer = null; } }

// ── Targets ──
function modePill(t) {
  if (t.mode === 'client') return pill('Client · read-only', 'info');
  return t.labConfirmed ? pill('Lab', 'ok') : pill('Lab · not confirmed', 'bad');
}
function identityPill(ic) {
  if (!ic || !ic.checked) return pill('Identity not checked', 'muted');
  return ic.passed ? pill('Identity verified', 'ok') : pill('Identity failed', 'bad');
}
function paintTargets() {
  var admin = M.canManage(ROLE);
  var head = '<div class="rk-hd"><h2>Targets' + (S.targets ? ' <span class="rk-seg-n">' + S.targets.length + '</span>' : '') + '</h2>' +
    (admin ? '<div class="rk-hd-actions"><button type="button" class="btn btn-primary btn-sm dbs-w-auto"' + on('click', 'dbsimOpenRegister') + '>+ Register target</button></div>' : '') + '</div>';
  if (S.fail.targets) { put('dbsim-targets', head + failureHtml('targets', S.fail.targets, 'refreshDBSimTab')); return; }
  if (!S.targets.length) { put('dbsim-targets', head + empty('database', 'No targets registered', admin ? 'Register the first database target.' : 'An administrator registers database targets.')); return; }
  var rows = S.targets.map(function(t) {
    var ic = t.identityCheck || {};
    var reasons = (ic.reasons || []).join('; ');
    return '<tr><td><b>' + x(t.displayName || t.id) + '</b><div class="muted dbs-small"><span class="mono">' + x(t.id) + '</span> · ' + x(M.engineLabel(t.engine)) + '</div></td>' +
      '<td class="mono dbs-where">' + x(M.targetWhere(t)) + '</td>' +
      '<td class="mono muted">' + x(t.agentId || '—') + '</td>' +
      '<td>' + modePill(t) + '</td>' +
      '<td><span title="' + x(reasons) + '">' + identityPill(ic) + '</span>' + (ic.checked && ic.at ? '<div class="muted dbs-small">' + x(ago(ic.at)) + '</div>' : '') +
        (ic.checked && !ic.passed && reasons ? '<div class="dbs-reason">' + x(reasons) + '</div>' : '') + '</td>' +
      (admin ? '<td class="dbs-acts"><button type="button" class="btn btn-outline btn-sm dbs-w-auto"' + (S.busy['id:' + t.id] ? ' disabled' : '') + on('click', 'dbsimIdentityCheck', t.id) + '>' + (S.busy['id:' + t.id] ? 'Checking…' : 'Check identity') + '</button>' +
        '<button type="button" class="btn btn-ghost btn-sm dbs-w-auto dbs-del"' + on('click', 'dbsimDeleteTarget', t.id) + '>Delete</button></td>' : '') + '</tr>';
  }).join('');
  put('dbsim-targets', head + '<div class="tbl-wrap"><table><thead><tr><th>Target</th><th>Host / database</th><th>Agent</th><th>Mode</th><th>Identity</th>' + (admin ? '<th class="dbs-acts">Actions</th>' : '') + '</tr></thead><tbody>' + rows + '</tbody></table></div>');
}

export function dbsimIdentityCheck(id) {
  var k = 'id:' + id;
  if (S.busy[k]) return;
  S.busy[k] = true; paintTargets();
  apicallOk('/api/dbsim-targets/' + encodeURIComponent(id) + '/identity-check', { method: 'POST' })
    .then(function(res) {
      var why = (res && res.reasons && res.reasons[0]) ? ': ' + res.reasons[0] : '';
      showToast(res && res.passed ? 'Identity verified' : 'Identity check did not pass' + why, res && res.passed ? 'ok' : 'warn');
      return loadDBSimTab();
    })
    .catch(function(e) { showToast('Identity check not run: ' + e.message, /cannot be dispatched/.test(e.message) ? 'warn' : 'err'); })
    .finally(function() { delete S.busy[k]; paintTargets(); });
}

export function dbsimDeleteTarget(id) {
  var t = targetById(id);
  openConfirmDiffModal('Delete target',
    '<p class="int-sure">Delete <b>' + x(t ? (t.displayName || t.id) : id) + '</b>? Runs can no longer be started against it.</p>',
    function() {
      apicallOk('/api/dbsim-targets/' + encodeURIComponent(id), { method: 'DELETE' })
        .then(function() { if (S.targetId === id) { S.targetId = ''; S.labConfirm = ''; } showToast('Target deleted', 'ok'); return loadDBSimTab(); })
        .catch(function(e) { showToast('Target not deleted: ' + e.message, 'err'); });
    }, { sub: 'This cannot be undone.', confirmLabel: 'Delete target', danger: true });
}

// ── Register dialog ──
function regErr(msgs) {
  var e = el('dbsim-reg-err');
  if (!e) return;
  e.innerHTML = msgs.length ? msgs.map(function(m) { return '<div>' + x(m) + '</div>'; }).join('') : '';
  e.classList.toggle('is-empty', !msgs.length);
}
function syncRegMode() {
  var m = el('dbsim-mode'), wrap = el('dbsim-labconf-wrap'), hint = el('dbsim-mode-hint');
  var lab = !m || m.value === 'lab';
  if (wrap) wrap.hidden = !lab;
  if (hint) hint.textContent = lab
    ? 'Lab: full tests that can create and clean up test data. Each run needs the target id typed to confirm.'
    : 'Client: read-only checks against a customer database, only while client read-only mode is on and after a recent passed identity check.';
}
function syncRegEngine() {
  var eng = el('dbsim-engine'), e = eng ? eng.value : 'postgresql';
  var ei = el('dbsim-expected-i'); if (ei) ei.textContent = M.expectedIdentityHint(e);
  var dl = el('dbsim-database-lbl'); if (dl) dl.textContent = 'Database' + (M.NOSQL_ENGINES.indexOf(e) !== -1 ? ' (not used by this engine)' : '');
}
export function dbsimOpenRegister() {
  ['dbsim-id', 'dbsim-name', 'dbsim-host', 'dbsim-port', 'dbsim-database', 'dbsim-cred', 'dbsim-agent', 'dbsim-expected'].forEach(function(id) { var e = el(id); if (e) e.value = ''; });
  var eng = el('dbsim-engine'); if (eng) eng.value = 'postgresql';
  var md = el('dbsim-mode'); if (md) md.value = 'lab';
  var lc = el('dbsim-lab-confirmed'); if (lc) lc.checked = false;
  regErr([]); syncRegMode(); syncRegEngine();
  var o = el('dbsim-register-overlay'); if (o) o.classList.add('open');
  setTimeout(function() { var n = el('dbsim-name'); if (n) n.focus({ preventScroll: true }); }, 60);
}
export function dbsimCloseRegister() { var o = el('dbsim-register-overlay'); if (o) o.classList.remove('open'); }
export function dbsimRegisterMode() { syncRegMode(); }
export function dbsimRegisterEngine() { syncRegEngine(); }

export function dbsimRegister() {
  if (S.busy.register) return;
  function val(id) { var n = el(id); return n ? n.value.trim() : ''; }
  var body = {
    id: val('dbsim-id'), displayName: val('dbsim-name'), engine: val('dbsim-engine'), host: val('dbsim-host'), port: val('dbsim-port'),
    database: val('dbsim-database'), credentialRef: val('dbsim-cred'), agentId: val('dbsim-agent'), expectedIdentity: val('dbsim-expected'),
    mode: val('dbsim-mode') || 'lab',
  };
  var probs = M.registerProblems(body);
  if (probs.length) { regErr(probs); return; }
  if (body.engine === 'mysql') body.expectedIdentity = body.expectedIdentity.toLowerCase();
  body.port = parseInt(body.port, 10);
  body.labConfirmed = body.mode === 'lab' && !!(el('dbsim-lab-confirmed') || {}).checked;
  regErr([]);
  S.busy.register = true;
  var btn = el('dbsim-reg-btn'); if (btn) { btn.disabled = true; btn.textContent = 'Registering…'; }
  apicallOk('/api/dbsim-targets', { method: 'POST', body: JSON.stringify(body) })
    .then(function() { dbsimCloseRegister(); showToast('Target ' + body.displayName + ' registered', 'ok'); return loadDBSimTab(); })
    .catch(function(e) { regErr([e.message]); })
    .finally(function() { S.busy.register = false; if (btn) { btn.disabled = false; btn.textContent = 'Register target'; } });
}

// ── Client mode ──
function setClientMode(enabled) {
  S.busy.client = true; paintClientMode();
  apicallOk('/api/dbsim/settings/client-mode', { method: 'PUT', body: JSON.stringify({ enabled: enabled }) })
    .then(function() { showToast(enabled ? 'Client read-only mode turned on' : 'Client read-only mode turned off', 'ok'); return loadDBSimTab(); })
    .catch(function(e) { showToast('Could not change client mode: ' + e.message, 'err'); })
    .finally(function() { S.busy.client = false; paintClientMode(); });
}
export function dbsimToggleClientMode(value) {
  if (S.busy.client) return;
  var enabled = value === 'true';
  if (!enabled) { setClientMode(false); return; }
  openConfirmDiffModal('Turn on client read-only mode',
    '<p class="int-sure">Runs will be allowed against <b>client</b> targets, which are customer databases. Those runs only read. Turn it off again when the assessment is over.</p>',
    function() { setClientMode(true); }, { sub: 'Review before you continue.', confirmLabel: 'Turn on' });
}

// ── Results ──
function paintResults() {
  var head = '<div class="rk-hd"><h2>Run results</h2>';
  if (S.fail.runs) { put('dbsim-results', head + '</div>' + failureHtml('run results', S.fail.runs, 'refreshDBSimTab')); return; }
  var c = M.resultCounts(S.runs);
  var opts = [{ id: 'all', label: 'All', count: c.all }].concat(M.RESULTS.map(function(r) { return { id: r, label: M.resultLabel(r), count: c[r] }; }));
  if (c.PENDING) opts.push({ id: 'PENDING', label: 'Pending', count: c.PENDING });
  head += '<div class="rk-hd-actions">' + (c.all ? seg(opts, S.result, 'dbsimSetResult') : '') + '</div></div>';
  if (!c.all) { put('dbsim-results', head + empty('database', 'No results yet', 'Results appear here when a run finishes.')); return; }
  var list = M.filterRuns(S.runs, S.result);
  if (!list.length) { put('dbsim-results', head + empty('search', 'No ' + M.resultLabel(S.result).toLowerCase() + ' results', 'Choose another filter.')); return; }
  var rows = list.map(function(r) {
    var sc = M.scenarioOf(r.scenarioId), res = M.resultOf(r);
    return '<tr><td>' + (sc.code ? '<span class="dbs-code">' + x(sc.code) + '</span> ' : '') + '<b>' + x(sc.name) + '</b></td>' +
      '<td>' + x(targetName(r.targetId)) + '<div class="muted dbs-small">' + x(M.engineLabel(r.engine)) + '</div></td>' +
      '<td>' + pill(M.resultLabel(res), M.resultTone(res)) + '</td>' +
      '<td class="muted">' + x(fmtDate(r.createdAt)) + '</td>' +
      '<td class="dbs-acts">' + (res === 'PENDING' ? '' : '<button type="button" class="btn btn-outline btn-sm dbs-w-auto"' + on('click', 'dbsimViewReport', r.id) + '>View report</button>') + '</td></tr>';
  }).join('');
  put('dbsim-results', head + '<div class="tbl-wrap"><table><thead><tr><th>Scenario</th><th>Target</th><th>Result</th><th>When</th><th class="dbs-acts"></th></tr></thead><tbody>' + rows + '</tbody></table></div>');
}
export function dbsimSetResult(id) { S.result = id || 'all'; paintResults(); }

// ── Report viewer ──
// The server renders the report as an HTML page (not JSON), so it is fetched as text and shown in a sandboxed frame
// (no scripts, no same-origin access). "Open in new tab" uses the same URL; the session cookie authorises it.
export function dbsimViewReport(id) {
  var run = (S.runs || []).filter(function(r) { return r.id === id; })[0] || {};
  var sc = M.scenarioOf(run.scenarioId);
  var url = '/api/dbsim-runs/' + encodeURIComponent(id) + '/report';
  fetch(url, { credentials: 'same-origin' }).then(function(r) {
    return r.text().then(function(body) {
      if (!r.ok) {
        var msg = 'HTTP ' + r.status;
        try { var j = JSON.parse(body); if (j && j.error) msg = j.error; } catch (e) { /* not JSON */ }
        throw new Error(msg);
      }
      var t = el('dbsim-report-title'); if (t) t.textContent = (sc.code ? sc.code + ' · ' : '') + sc.name;
      var s = el('dbsim-report-sub'); if (s) s.textContent = targetName(run.targetId) + (run.createdAt ? ' · ' + fmtDate(run.createdAt) : '');
      var a = el('dbsim-report-open'); if (a) a.setAttribute('href', url);
      var f = el('dbsim-report-frame'); if (f) f.srcdoc = body;
      var o = el('dbsim-report-overlay'); if (o) o.classList.add('open');
    });
  }).catch(function(e) { showToast('Report unavailable: ' + e.message, 'err'); });
}
export function dbsimCloseReport() {
  var o = el('dbsim-report-overlay'); if (o) o.classList.remove('open');
  var f = el('dbsim-report-frame'); if (f) f.srcdoc = '';
}
export function dbsimCloseReportOnBackdrop(elx, event) { if (event && event.target === elx) dbsimCloseReport(); }
