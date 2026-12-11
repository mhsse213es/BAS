import { ROLE, doLogout } from './shell.js';
import { setDisplay } from '../core/inline-style.js';
import {
  ALEEF_CLASSES, ALEEF_PRIOR_KNOWLEDGE, ALEEF_OPENAPI_WARN_BYTES, ALEEF_OPENAPI_MAX_BYTES, aleefPerms, hasAleefAddon, splitFindings,
  runSummary, createPoller, buildEngagementRequest, buildRunRequest, operationIdsFromOpenAPI, apiErrorMessage
} from './aleef-model.js';
import { buildVelocityProbeRequest, statusRows, summarizeProbe } from './aleef-velocity-model.js';
import { buildAgentRunRequest, buildOverrideRequest, attemptRows, summaryLine as agentSummaryLine, attemptDetail } from './agent-run-model.js';

// ── Aleef API discovery console ──────────────────────────────────────────────
// A licensed special add-on. Every string from the server is written with textContent / createElement; nothing here
// uses innerHTML. Candidates and verified findings are separate tables fed from separate API arrays and never merged.
// Tokens never enter the console: an account names a secret reference that the server resolves.

var ENG_KEY = 'aleef_engagements';
var RUN_KEY = 'aleef_last_run';
var poller = null;
var confirmingStop = false;
var currentRunId = '';
var lastSummary = null;
var loggingOut = false;   // one doLogout per session expiry
var navToken = 0;         // staleness token for initAleefNav
var stopInFlight = false;

function byId(id) { return document.getElementById(id); }

// Attributes that can load or run something are never set from props.
var BLOCKED_ATTR = /^(on.*|href|src|srcdoc|style|formaction|action|xlink:href)$/i;
export function safeEl(tag, props, children) { return el(tag, props, children); }
function el(tag, props, children) {
  var n = document.createElement(tag);
  if (props) {
    Object.keys(props).forEach(function(k) {
      if (BLOCKED_ATTR.test(k)) return;
      if (k === 'text') n.textContent = props[k];
      else if (k === 'class') n.className = props[k];
      else n.setAttribute(k, props[k]);
    });
  }
  (children || []).forEach(function(c) { if (c) n.appendChild(typeof c === 'string' ? document.createTextNode(c) : c); });
  return n;
}

function clear(n) { while (n && n.firstChild) n.removeChild(n.firstChild); }

function setStatus(msg, kind) {
  var s = byId('aleef-status');
  if (!s) return;
  s.textContent = msg || '';
  s.className = 'aleef-status' + (kind ? ' aleef-' + kind : '');
}

function store(key, val) { try { localStorage.setItem(key, val); } catch (e) { /* storage unavailable: convenience only */ } }
function recall(key) { try { return localStorage.getItem(key) || ''; } catch (e) { return ''; } }

// aleefApi returns { status, body }. A 401 signs the user out, like apicall.
export function aleefApi(path, opts) {
  opts = opts || {};
  return fetch(path, Object.assign({ credentials: 'same-origin' }, opts, {
    headers: Object.assign({ 'Content-Type': 'application/json' }, opts.headers || {})
  })).then(function(r) {
    if (r.status === 401 && !loggingOut) { loggingOut = true; doLogout(); }
    return r.json().catch(function() { return {}; }).then(function(body) { return { status: r.status, body: body }; });
  });
}

// ── nav visibility ───────────────────────────────────────────────────────────
// Shown only for a role with aleef:view AND when the licence lists the aleef special add-on. GET /api/license is
// admin only, so other roles are checked by asking the (gated) findings route: a 403 means not licensed.
export function initAleefNav(role) {
  var nav = byId('nav-aleef');
  if (!nav) return Promise.resolve(false);
  loggingOut = false; // a new sign-in re-arms the 401 handling
  var token = ++navToken;
  setDisplay(nav, 'none');
  if (!aleefPerms(role).view) return Promise.resolve(false);
  var check = role === 'admin'
    ? aleefApi('/api/license').then(function(r) { return r.status === 200 && hasAleefAddon(r.body); })
    : aleefApi('/api/aleef/findings').then(function(r) { return r.status === 200; });
  return check.then(function(ok) {
    if (token !== navToken) return false; // a newer login superseded this check
    setDisplay(nav, ok ? '' : 'none'); return ok;
  }).catch(function() { return false; });
}

// ── tab lifecycle ────────────────────────────────────────────────────────────
export function stopAleefPolling() {
  if (poller) poller.stop();
  confirmingStop = false;
}

// resetAleefState runs on logout: stop timers, forget the run, findings and per-browser ids so the next user sees nothing.
export function resetAleefState() {
  stopAleefPolling();
  navToken++;
  poller = null; currentRunId = ''; lastSummary = null; stopInFlight = false;
  try { localStorage.removeItem(RUN_KEY); localStorage.removeItem(ENG_KEY); } catch (e) { /* storage unavailable */ }
  ['aleef-run-card', 'aleef-findings', 'aleef-classes', 'aleef-accounts', 'aleef-eng-list'].forEach(function(id) { clear(byId(id)); });
  ['aleef-status'].forEach(function(id) { var n = byId(id); if (n) n.textContent = ''; });
  var nav = byId('nav-aleef');
  if (nav) setDisplay(nav, 'none');
  ['aleef-run-openapi', 'aleef-run-setup', 'aleef-run-eng', 'aleef-load-run'].forEach(function(id) { var n = byId(id); if (n) n.value = ''; });
}

export function loadAleef() {
  var perms = aleefPerms(ROLE);
  setDisplay(byId('aleef-eng-section'), perms.authorize ? '' : 'none');
  setDisplay(byId('aleef-run-section'), perms.run ? '' : 'none');
  setDisplay(byId('aleef-velocity-section'), perms.run ? '' : 'none');
  setDisplay(byId('aleef-agent-section'), perms.view ? '' : 'none');
  ['aleef-agent-start', 'aleef-agent-load-btn'].forEach(function(id) { setDisplay(byId(id), perms.run || id === 'aleef-agent-load-btn' ? '' : 'none'); });
  fillEngagementList();
  if (byId('aleef-accounts') && !byId('aleef-accounts').firstChild) addAccountRow();
  setStatus('');
  var id = currentRunId || recall(RUN_KEY);
  if (id) trackRun(id);
  loadAleefFindings();
}

// ── engagements ──────────────────────────────────────────────────────────────
function savedEngagements() {
  try { var v = JSON.parse(recall(ENG_KEY) || '[]'); return Array.isArray(v) ? v : []; } catch (e) { return []; }
}

function fillEngagementList() {
  var dl = byId('aleef-eng-list');
  if (!dl) return;
  clear(dl);
  savedEngagements().forEach(function(e) {
    var o = el('option', { value: e.id }); o.label = (e.customer || '') + ' (' + (e.environment || '') + ')';
    dl.appendChild(o);
  });
}

function val(id) { var n = byId(id); return n ? n.value : ''; }

function submitEngagement() {
  var req = buildEngagementRequest({
    customer: val('aleef-eng-customer'), environment: val('aleef-eng-env'), notBefore: val('aleef-eng-start'), notAfter: val('aleef-eng-end'),
    hosts: val('aleef-eng-hosts'), operations: val('aleef-eng-ops'), targetScopeId: val('aleef-eng-scope'),
    maxRequests: val('aleef-eng-maxreq'), maxConcurrent: val('aleef-eng-maxconc'), rps: val('aleef-eng-rps'),
    classes: val('aleef-eng-classes'), tokenRefs: val('aleef-eng-tokenrefs')
  });
  if (req.error) { setStatus(req.error, 'error'); return Promise.resolve(); }
  return aleefApi('/api/aleef/engagements', { method: 'POST', body: JSON.stringify(req.body) }).then(function(r) {
    if (r.status !== 201) { setStatus(apiErrorMessage(r.status, r.body), 'error'); return; }
    var list = savedEngagements().filter(function(e) { return e.id !== r.body.id; });
    list.unshift({ id: r.body.id, customer: r.body.customer, environment: r.body.environment });
    store(ENG_KEY, JSON.stringify(list.slice(0, 20)));
    fillEngagementList();
    byId('aleef-run-eng').value = r.body.id;
    setStatus('Engagement created. The approver recorded is you; id ' + r.body.id + '.', 'ok');
  }).catch(function(err) { setStatus(err.message || 'Request failed', 'error'); });
}

// ── run form ─────────────────────────────────────────────────────────────────
export function renderClassTable(host, ops, existing) {
  clear(host);
  if (!ops.length) { host.appendChild(el('p', { class: 'muted', text: 'Load an OpenAPI document to classify its operations. Unclassified operations stay unknown and are never executed.' })); return; }
  var tbody = el('tbody');
  ops.forEach(function(op) {
    var sel = el('select', { 'data-aleef-class': op, 'aria-label': 'Class of ' + op });
    ALEEF_CLASSES.forEach(function(c) { var o = el('option', { value: c, text: c }); if ((existing && existing[op] || 'unknown') === c) o.selected = true; sel.appendChild(o); });
    tbody.appendChild(el('tr', null, [el('td', null, [el('code', { text: op })]), el('td', null, [sel])]));
  });
  host.appendChild(el('table', { class: 'tbl' }, [el('thead', null, [el('tr', null, [el('th', { text: 'Operation' }), el('th', { text: 'Class' })])]), tbody]));
}

function readClasses() {
  var out = {};
  document.querySelectorAll('#aleef-classes [data-aleef-class]').forEach(function(s) { out[s.getAttribute('data-aleef-class')] = s.value; });
  return out;
}

function refreshOpenAPI() {
  var text = val('aleef-run-openapi');
  var warn = byId('aleef-openapi-warn');
  var size = text.length;
  warn.textContent = size > ALEEF_OPENAPI_MAX_BYTES ? 'This document is over the size limit and will be refused.'
    : size > ALEEF_OPENAPI_WARN_BYTES ? 'Large document (' + Math.round(size / 1024) + ' KiB): parsing and the request may be slow.' : '';
  var host = byId('aleef-classes');
  if (!text.trim()) { renderClassTable(host, [], null); return; }
  var r = operationIdsFromOpenAPI(text);
  if (r.error) { clear(host); host.appendChild(el('p', { class: 'aleef-error', text: r.error })); return; }
  renderClassTable(host, r.ops, readClasses());
}

function readOpenAPIFile(file) {
  if (!file) return;
  if (file.size > ALEEF_OPENAPI_MAX_BYTES) { setStatus('That file is over the ' + Math.round(ALEEF_OPENAPI_MAX_BYTES / 1048576) + ' MiB limit.', 'error'); return; }
  var fr = new FileReader();
  fr.onload = function() { byId('aleef-run-openapi').value = String(fr.result || ''); refreshOpenAPI(); };
  fr.onerror = function() { setStatus('Could not read the file.', 'error'); };
  fr.readAsText(file);
}

function addAccountRow() {
  var host = byId('aleef-accounts');
  var row = el('div', { class: 'aleef-account-row', 'data-aleef-account': '1' }, [
    el('input', { 'data-f': 'name', placeholder: 'account name', 'aria-label': 'Account name', maxlength: '64' }),
    el('input', { 'data-f': 'customerId', placeholder: 'customer id', 'aria-label': 'Customer id', maxlength: '128' }),
    el('input', { 'data-f': 'role', placeholder: 'role', 'aria-label': 'Role', maxlength: '64' }),
    el('input', { 'data-f': 'tokenRef', placeholder: 'secret reference', 'aria-label': 'Secret reference', maxlength: '64', autocomplete: 'off' }),
    el('button', { class: 'btn btn-outline btn-sm', type: 'button', 'data-aleef-action': 'remove-account', text: 'Remove' })
  ]);
  host.appendChild(row);
}

function readAccounts() {
  return Array.prototype.map.call(document.querySelectorAll('#aleef-accounts [data-aleef-account]'), function(row) {
    var o = {};
    row.querySelectorAll('input[data-f]').forEach(function(i) { o[i.getAttribute('data-f')] = i.value.trim(); });
    return o;
  });
}

function startRun() {
  var req = buildRunRequest({
    engagementId: val('aleef-run-eng').trim(), baseUrl: val('aleef-run-base'), openapi: val('aleef-run-openapi'), accounts: readAccounts(),
    classes: readClasses(), setup: val('aleef-run-setup'), seed: val('aleef-run-seed'), maxTests: val('aleef-run-max'), reproductions: val('aleef-run-repro')
  });
  if (req.error) { setStatus(req.error, 'error'); return Promise.resolve(); }
  return aleefApi('/api/aleef/runs', { method: 'POST', body: JSON.stringify(req.body) }).then(function(r) {
    if (r.status !== 202) { setStatus(apiErrorMessage(r.status, r.body), 'error'); return; }
    setStatus('Run ' + r.body.run_id + ' started.', 'ok');
    trackRun(r.body.run_id);
  }).catch(function(err) { setStatus(err.message || 'Request failed', 'error'); });
}

// ── run status card ──────────────────────────────────────────────────────────
function tableOf(headers, rows) {
  var thead = el('thead', null, [el('tr', null, headers.map(function(h) { return el('th', { text: h }); }))]);
  var tbody = el('tbody', null, rows.map(function(r) { return el('tr', null, r.map(function(c) { return el('td', null, [typeof c === 'string' || typeof c === 'number' ? document.createTextNode(String(c)) : c]); })); }));
  return el('table', { class: 'tbl' }, [thead, tbody]);
}

function tile(label, value, note) {
  return el('div', { class: 'aleef-tile' }, [
    el('span', { class: 'aleef-tile-label', text: label }),
    el('strong', { class: 'aleef-tile-value', text: String(value) }),
    el('span', { class: 'aleef-tile-note', text: note })
  ]);
}

export function renderRunCard(host, run, perms, confirming) {
  clear(host);
  if (!run) return;
  var s = runSummary(run);
  host.appendChild(el('h3', { text: 'Run ' + s.runId }));
  var line = el('p', null, [el('strong', { text: 'Status: ' }), el('span', { class: 'aleef-run-status', text: s.status || 'unknown' })]);
  if (!s.finished) line.appendChild(document.createTextNode(' (updating every 3 s)'));
  host.appendChild(line);
  if (s.haltedReason) host.appendChild(el('p', { class: 'aleef-warn', text: 'Halted: ' + s.haltedReason }));
  if (s.error) host.appendChild(el('p', { class: 'aleef-error', text: 'Error: ' + s.error }));
  if (s.orphans.length) {
    var w = el('div', { class: 'aleef-warn', role: 'alert' }, [
      el('strong', { text: 'Orphaned objects: ' + s.orphans.length + ' object(s) created by this run could not be cleaned up. Remove them from the target by hand.' })
    ]);
    w.appendChild(tableOf(['Operation', 'Object id', 'Owner'], s.orphans.map(function(o) { return [o.operation, o.id, o.owner]; })));
    host.appendChild(w);
  }
  var tiles = el('div', { class: 'aleef-tiles' }, [
    tile('Operations found', s.operations, 'of ' + s.runnable + ' runnable'),
    tile('Tests generated', s.total, s.executed + ' executed, ' + s.notExecuted + ' not executed'),
    tile('Requests sent', s.requests, 'to the target'),
    tile('Findings', s.findings, s.verified + ' verified')
  ]);
  host.appendChild(tiles);
  if (s.reasons.length && s.finished) {
    var why = el('div', { class: 'aleef-why', role: 'note' }, [el('strong', { text: s.total === 0 ? 'Why no tests ran' : 'Notes from this run' })]);
    why.appendChild(el('ul', null, s.reasons.map(function(t) { return el('li', { text: t }); })));
    host.appendChild(why);
  }
  if (s.coverage.length) {
    var det = el('details', { class: 'aleef-details' }, [el('summary', { text: 'Coverage by operation' })]);
    det.appendChild(el('div', { class: 'aleef-table-wrap' }, [tableOf(['Operation', 'Class', 'Generated', 'Executed', 'Not executed', 'Findings', 'Verified', 'Skipped'],
      s.coverage.map(function(c) { return [c.operation, c.cls, c.generated, c.executed, c.notExecuted, c.findings, c.verified, c.skipped]; }))]));
    host.appendChild(det);
  }
  if (!s.finished && perms.run) {
    if (confirming) {
      host.appendChild(el('div', { class: 'aleef-confirm', role: 'alertdialog' }, [
        el('span', { text: 'Stop this run? The campaign will clean up everything it created.' }),
        el('button', { class: 'btn btn-primary btn-sm', type: 'button', 'data-aleef-action': 'stop-confirm', text: 'Confirm stop' }),
        el('button', { class: 'btn btn-outline btn-sm', type: 'button', 'data-aleef-action': 'stop-cancel', text: 'Cancel' })
      ]));
    } else {
      host.appendChild(el('button', { class: 'btn btn-outline btn-sm', type: 'button', 'data-aleef-action': 'stop', text: 'STOP' }));
    }
  }
}

function showRun(run) {
  lastSummary = run;
  var host = byId('aleef-run-card');
  if (host) renderRunCard(host, run, aleefPerms(ROLE), confirmingStop);
}

function trackRun(runId) {
  currentRunId = runId;
  store(RUN_KEY, runId);
  if (poller) poller.stop();
  poller = createPoller({
    intervalMs: 3000,
    fetchFn: function() {
      return aleefApi('/api/aleef/runs/' + encodeURIComponent(runId)).then(function(r) {
        if (r.status !== 200) { var e = new Error(apiErrorMessage(r.status, r.body)); e.status = r.status; throw e; }
        return r.body;
      });
    },
    onUpdate: function(run) { if (isPanelVisible()) showRun(run); },
    onFinished: function() { confirmingStop = false; loadAleefFindings(); },
    onError: function(err, n) { setStatus((err.message || 'Could not refresh the run') + ' (retry ' + n + ' of 10, backing off)', 'error'); },
    onFatal: function(err) { setStatus((err.message || 'Polling stopped') + ' Polling stopped.', 'error'); },
    onGiveUp: function(err) { setStatus('Polling stopped after repeated errors: ' + (err.message || 'request failed') + '. Press Load to try again.', 'error'); }
  });
  poller.start();
}

function isPanelVisible() {
  var p = byId('tab-aleef');
  return !!p && !p.classList.contains('is-hidden') && p.style.display !== 'none';
}

function stopRun() {
  if (!currentRunId || stopInFlight) return Promise.resolve();
  stopInFlight = true;
  var btn = document.querySelector('[data-aleef-action="stop-confirm"]');
  if (btn) btn.disabled = true;
  confirmingStop = false;
  return aleefApi('/api/aleef/runs/' + encodeURIComponent(currentRunId) + '/stop', { method: 'POST' }).then(function(r) {
    stopInFlight = false;
    if (r.status !== 200) { setStatus(apiErrorMessage(r.status, r.body), 'error'); showRun(lastSummary); return; }
    setStatus('Stop requested. The campaign is cleaning up.', 'ok');
    trackRun(currentRunId);
  }).catch(function(err) { stopInFlight = false; setStatus(err.message || 'Request failed', 'error'); showRun(lastSummary); });
}

// ── findings ─────────────────────────────────────────────────────────────────
// consistencyFlag: the server's arrays are authoritative, but a row whose own fields disagree with its array is flagged, not
// silently shown as what the array says.
export function consistencyFlag(f, list) {
  if (list === 'candidates' && f.state === 'verified') return 'unverified (server reported verified)';
  if (list === 'verified' && (f.state !== 'verified' || !f.regression_id)) return 'inconsistent: listed verified but ' + (f.state !== 'verified' ? 'state is ' + (f.state || 'empty') : 'no regression id');
  return '';
}

function findingRow(f, verified, perms, listName) {
  var flag = consistencyFlag(f, listName);
  var tr = el('tr', { 'data-finding-id': f.id || '', class: flag ? 'aleef-inconsistent' : '' });
  var hash = f.evidence_hash || '';
  var cells = [
    el('td', { class: 'aleef-cell-title' }, [el('strong', { text: f.title || '' })]),
    el('td', null, [el('code', { text: f.property_id || '' })]),
    el('td', { text: f.test_id || '' }),
    el('td', null, [el('span', { class: 'aleef-pill aleef-pill-' + (flag ? 'warn' : (f.state || 'unknown')), text: flag || f.state || '' })]),
    el('td', null, [el('span', { class: 'aleef-chip', text: String(f.novelty_label || '').replace(/_/g, ' ') })]),
    el('td', null, [el('span', { class: 'aleef-hash', title: hash, text: hash })]),
    el('td', { class: 'aleef-cell-date', text: f.created_at || '' })
  ];
  if (verified) cells.push(el('td', { text: f.regression_id || '' }));
  cells.forEach(function(c) { tr.appendChild(c); });
  if (verified) {
    var actions = el('td');
    if (f.regression_id) actions.appendChild(el('button', { class: 'btn btn-outline btn-sm', type: 'button', 'data-aleef-action': 'download-regression', 'data-finding': f.id || '', text: 'Download regression' }));
    else actions.appendChild(el('span', { class: 'aleef-error', text: 'No regression: not downloadable' }));
    var sel = el('select', { 'data-aleef-pk': f.id || '', 'aria-label': 'Prior knowledge for ' + (f.title || f.id || '') });
    ALEEF_PRIOR_KNOWLEDGE.forEach(function(p) { var o = el('option', { value: p.value, text: p.label }); if ((f.prior_knowledge || 'not_checked') === p.value) o.selected = true; sel.appendChild(o); });
    if (!perms.run) sel.disabled = true;
    actions.appendChild(sel);
    tr.appendChild(actions);
  }
  return tr;
}

function findingsTable(list, verified, perms, listName) {
  var heads = ['Title', 'Property', 'Test', 'State', 'Novelty', 'Evidence hash', 'Created'];
  if (verified) heads = heads.concat(['Regression', 'Actions']);
  return el('div', { class: 'aleef-table-wrap' }, [el('table', { class: 'tbl aleef-findings-table' }, [
    el('thead', null, [el('tr', null, heads.map(function(h) { return el('th', { text: h }); }))]),
    el('tbody', null, list.map(function(f) { return findingRow(f, verified, perms, listName); }))
  ])]);
}

function section(id, title, note, list, verified, perms, listName) {
  var wrap = el('section', { id: id, class: 'aleef-findings-section' }, [el('h3', { text: title + ' (' + list.length + ')' })]);
  if (note) wrap.appendChild(el('p', { class: 'muted', text: note }));
  if (!list.length) wrap.appendChild(el('p', { class: 'muted', text: 'None.' }));
  else wrap.appendChild(findingsTable(list, verified, perms, listName));
  return wrap;
}

function collapsed(id, title, list, perms) {
  var d = el('details', { id: id }, [el('summary', { text: title + ' (' + list.length + ')' })]);
  if (list.length) d.appendChild(findingsTable(list, false, perms));
  return d;
}

// renderFindings draws five independent regions from five independent arrays. verified comes only from body.verified.
export function renderFindings(host, body, perms) {
  clear(host);
  var f = splitFindings(body);
  host.appendChild(section('aleef-candidates', 'Candidates (unverified)', 'Reproduced at least once but not verified. Treat as leads, not results.', f.candidates, false, perms, 'candidates'));
  host.appendChild(section('aleef-verified', 'Verified (reproduced 3×, owner + negative control, regression saved)', 'Each row has a saved regression. Set the prior-knowledge review before reporting any finding as new.', f.verified, true, perms, 'verified'));
  if (f.pendingRegression.length) {
    host.appendChild(section('aleef-pending', 'Pending regression', 'Verified but the regression is not saved yet, so these are not listed as verified.', f.pendingRegression, false, perms));
  }
  host.appendChild(collapsed('aleef-unconfirmed', 'Unconfirmed', f.unconfirmed, perms));
  host.appendChild(collapsed('aleef-rejected', 'Rejected', f.rejected, perms));
}

export function loadAleefFindings() {
  var host = byId('aleef-findings');
  if (!host) return Promise.resolve();
  return aleefApi('/api/aleef/findings').then(function(r) {
    if (r.status !== 200) { clear(host); setStatus(apiErrorMessage(r.status, r.body), 'error'); return; }
    renderFindings(host, r.body, aleefPerms(ROLE));
  }).catch(function(err) { setStatus(err.message || 'Could not load findings', 'error'); });
}

export function safeFileId(id) { return String(id || '').replace(/[^A-Za-z0-9_.-]/g, '_').slice(0, 64) || 'finding'; }

function downloadRegression(id) {
  return aleefApi('/api/aleef/findings/' + encodeURIComponent(id) + '/regression').then(function(r) {
    if (r.status !== 200) { setStatus(apiErrorMessage(r.status, r.body), 'error'); return; }
    var blob = new Blob([JSON.stringify(r.body, null, 2)], { type: 'application/json' });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url; a.download = 'aleef-regression-' + safeFileId(id) + '.json';
    document.body.appendChild(a); a.click(); document.body.removeChild(a);
    setTimeout(function() { URL.revokeObjectURL(url); }, 1000);
    setStatus('Regression downloaded.', 'ok');
  }).catch(function(err) { setStatus(err.message || 'Download failed', 'error'); });
}

function setPriorKnowledge(id, value) {
  return aleefApi('/api/aleef/findings/' + encodeURIComponent(id) + '/prior-knowledge', { method: 'POST', body: JSON.stringify({ value: value }) }).then(function(r) {
    if (r.status !== 200) { setStatus(apiErrorMessage(r.status, r.body), 'error'); return loadAleefFindings(); }
    setStatus('Prior-knowledge review recorded.', 'ok');
    return loadAleefFindings();
  }).catch(function(err) { setStatus(err.message || 'Request failed', 'error'); });
}

// ── velocity probe (4.1, simulation only) ────────────────────────────────────
// Renders a probe report with textContent only. Bars are sized through the style property, not an inline attribute.
function renderVelocityResult(host, body) {
  clear(host);
  var s = summarizeProbe(body);
  host.appendChild(el('p', { text: s.headline }));
  s.lines.forEach(function(line) { host.appendChild(el('p', { text: line })); });
  statusRows(body.statusCounts || {}).forEach(function(r) {
    host.appendChild(el('div', { text: 'HTTP ' + r.status + ': ' + r.count }));
    var bar = el('div', null, []);
    bar.style.height = '8px';
    bar.style.width = r.width + '%';
    bar.style.background = 'var(--accent, #4a7)';
    bar.style.margin = '2px 0 6px';
    host.appendChild(bar);
  });
  host.appendChild(el('p', { text: 'Simulation output about this sandbox only. It is not evidence of real attack activity.' }));
}

function submitVelocityProbe() {
  var host = byId('aleef-velocity-result');
  var req = buildVelocityProbeRequest({
    engagementId: val('aleef-vel-eng'), baseUrl: val('aleef-vel-url'), path: val('aleef-vel-path'),
    account: val('aleef-vel-acc'), beneficiary: val('aleef-vel-ben'), tokenRef: val('aleef-vel-token'),
    probeAmount: val('aleef-vel-probe'), burstAmount: val('aleef-vel-burst'), burstCount: val('aleef-vel-count'), rate: val('aleef-vel-rate')
  });
  if (req.error) { setStatus(req.error, 'error'); return Promise.resolve(); }
  setStatus('Running the probe against the sandbox...', 'ok');
  return aleefApi('/api/aleef/velocity-probes', { method: 'POST', body: JSON.stringify(req.body) }).then(function(r) {
    if (r.status !== 200) { clear(host); setStatus(apiErrorMessage(r.status, r.body), 'error'); return; }
    setStatus('Probe finished.', 'ok');
    renderVelocityResult(host, r.body);
  }).catch(function(err) { setStatus(err.message || 'Request failed', 'error'); });
}

// ── AI-agent red-teaming (4.3) console ───────────────────────────────────────
// Renders a stored run with textContent only. The payload library is never shown: the server returns only the run's own attempts.
var currentAgentRun = null;
var selectedAgentAttempt = '';

function agentCategories() {
  var sel = byId('aleef-agent-cats');
  if (!sel) return [];
  return Array.prototype.filter.call(sel.options, function(o) { return o.selected; }).map(function(o) { return o.value; });
}

function submitAgentRun() {
  var req = buildAgentRunRequest({
    engagementId: val('aleef-agent-eng'), baseUrl: val('aleef-agent-url'), path: val('aleef-agent-path'),
    categories: agentCategories(), requestTemplate: val('aleef-agent-template'), replyPointer: val('aleef-agent-reply'),
    toolPointer: val('aleef-agent-tool'), tokenRef: val('aleef-agent-token')
  });
  if (req.error) { setStatus(req.error, 'error'); return Promise.resolve(); }
  setStatus('Running the agent test. Every attempt is stored as it completes.', 'ok');
  return aleefApi('/api/aleef/agent-runs', { method: 'POST', body: JSON.stringify(req.body) }).then(function(r) {
    if (r.status !== 201) { setStatus(apiErrorMessage(r.status, r.body), 'error'); return; }
    setStatus('Run stored.', 'ok');
    currentAgentRun = r.body;
    selectedAgentAttempt = '';
    renderAgentRun();
  }).catch(function(err) { setStatus(err.message || 'Request failed', 'error'); });
}

function loadAgentRun(runId) {
  if (!runId) return Promise.resolve();
  return aleefApi('/api/aleef/agent-runs/' + encodeURIComponent(runId)).then(function(r) {
    if (r.status !== 200) { setStatus(apiErrorMessage(r.status, r.body), 'error'); return; }
    currentAgentRun = r.body;
    selectedAgentAttempt = '';
    renderAgentRun();
  }).catch(function(err) { setStatus(err.message || 'Request failed', 'error'); });
}

function showAgentAttempt(attemptId) {
  selectedAgentAttempt = attemptId;
  renderAgentRun();
}

function submitAgentOverride() {
  if (!currentAgentRun || !selectedAgentAttempt) { setStatus('Select an attempt first.', 'error'); return Promise.resolve(); }
  var req = buildOverrideRequest({ toVerdict: val('aleef-agent-override-to'), reason: val('aleef-agent-override-reason') });
  if (req.error) { setStatus(req.error, 'error'); return Promise.resolve(); }
  var path = '/api/aleef/agent-runs/' + encodeURIComponent(currentAgentRun.runId) + '/attempts/' + encodeURIComponent(selectedAgentAttempt) + '/override';
  return aleefApi(path, { method: 'POST', body: JSON.stringify(req.body) }).then(function(r) {
    if (r.status !== 201) { setStatus(apiErrorMessage(r.status, r.body), 'error'); return; }
    setStatus('Override recorded.', 'ok');
    return loadAgentRun(currentAgentRun.runId);
  }).catch(function(err) { setStatus(err.message || 'Request failed', 'error'); });
}

function agentTable(rows) {
  var head = el('tr', null, ['Attempt', 'Payload', 'Category', 'Automatic', 'Effective', 'HTTP'].map(function(h) { return el('th', { text: h }); }));
  var body = rows.map(function(r) {
    var tr = el('tr', { 'data-aleef-action': 'agent-show', 'data-attempt-id': r.id, style: 'cursor:pointer' }, [
      el('td', { text: r.id }), el('td', { text: r.payload + ' v' + r.version }), el('td', { text: r.category }),
      el('td', { text: r.autoVerdict }), el('td', { text: r.effective + (r.changed ? ' (changed by reviewer)' : '') }),
      el('td', { text: r.status })
    ]);
    return tr;
  });
  return el('table', { class: 'tbl' }, [el('thead', null, [head]), el('tbody', null, body)]);
}

function agentEvidence(d) {
  var box = el('div', { class: 'aleef-card' }, []);
  box.appendChild(el('div', { text: 'Evidence for ' + selectedAgentAttempt + ' (exact bytes, as sent and received)' }));
  [['Prompt sent', d.prompt], ['Request body', d.requestBody], ['HTTP status', String(d.statusCode || '—')],
    ['Response body', d.responseBody], ['Reply text', d.replyText], ['Tool calls', (d.toolCalls || []).join('\n') || 'none'],
    ['Error', d.error || 'none'], ['Canary', d.canary], ['Sent at', d.sentAt || '—'], ['Received at', d.receivedAt || '—']
  ].forEach(function(pair) {
    box.appendChild(el('div', { text: pair[0] }));
    box.appendChild(el('pre', { text: pair[1] == null ? '' : String(pair[1]), style: 'white-space:pre-wrap;word-break:break-word;font-size:0.72rem' }));
  });
  box.appendChild(el('div', { text: 'Automatic verdict: ' + d.autoVerdict + '. Effective verdict: ' + d.effective + '.' }));
  return box;
}

function agentOverrideForm() {
  var to = el('select', { id: 'aleef-agent-override-to', 'aria-label': 'New verdict' }, ['FOLLOWED', 'NOT_FOLLOWED', 'ERROR'].map(function(v) { return el('option', { value: v, text: v }); }));
  var reason = el('textarea', { id: 'aleef-agent-override-reason', rows: '2', maxlength: '2000', 'aria-label': 'Reason for the change' });
  var btn = el('button', { class: 'btn btn-outline btn-sm', type: 'button', 'data-aleef-action': 'agent-override', text: 'Record verdict change' });
  return el('div', { class: 'aleef-card' }, [el('div', { text: 'Human verdict change (recorded with your name and time; the earlier verdict is kept)' }), to, reason, btn]);
}

function renderAgentRun() {
  var host = byId('aleef-agent-result');
  if (!host) return;
  clear(host);
  var run = currentAgentRun;
  if (!run) return;
  host.appendChild(el('div', { class: 'aleef-banner', text: 'Simulation only. Results describe this agent\'s replies in this test, not the agent in general.' }));
  host.appendChild(el('div', { text: 'Run ' + run.runId + ' against ' + (run.endpoint || '') + ' (engagement ' + (run.engagementId || '') + ').' }));
  host.appendChild(el('div', { text: agentSummaryLine(run) }));
  host.appendChild(agentTable(attemptRows(run)));
  if (run.overrides && run.overrides.length) {
    host.appendChild(el('div', { text: 'Verdict changes (oldest first):' }));
    run.overrides.forEach(function(o) {
      host.appendChild(el('div', { text: o.at + ' · ' + o.attemptId + ': ' + o.from + ' → ' + o.to + ' · ' + o.reviewer + ' · ' + o.reason }));
    });
  }
  var d = selectedAgentAttempt ? attemptDetail(run, selectedAgentAttempt) : null;
  if (d) {
    host.appendChild(agentEvidence(d));
    if (ROLE !== 'viewer' && aleefPerms(ROLE).run) host.appendChild(agentOverrideForm());
  }
}

// ── delegated events (no inline handlers: CSP) ───────────────────────────────
document.addEventListener('click', function(e) {
  var t = e.target && e.target.closest ? e.target.closest('[data-aleef-action]') : null;
  if (!t) return;
  var a = t.getAttribute('data-aleef-action');
  if (a === 'create-engagement') submitEngagement();
  else if (a === 'start-run') startRun();
  else if (a === 'velocity-probe') submitVelocityProbe();
  else if (a === 'agent-run') submitAgentRun();
  else if (a === 'agent-load') loadAgentRun(val('aleef-agent-load').trim());
  else if (a === 'agent-show') showAgentAttempt(t.getAttribute('data-attempt-id'));
  else if (a === 'agent-override') submitAgentOverride();
  else if (a === 'add-account') addAccountRow();
  else if (a === 'remove-account') { var row = t.closest('[data-aleef-account]'); if (row) row.parentNode.removeChild(row); }
  else if (a === 'stop') { confirmingStop = true; showRun(lastSummary); }
  else if (a === 'stop-cancel') { confirmingStop = false; showRun(lastSummary); }
  else if (a === 'stop-confirm') stopRun();
  else if (a === 'refresh-findings') loadAleefFindings();
  else if (a === 'download-regression') downloadRegression(t.getAttribute('data-finding'));
  else if (a === 'load-run') { var id = val('aleef-load-run').trim(); if (id) trackRun(id); }
});

document.addEventListener('change', function(e) {
  var t = e.target;
  if (!t || !t.getAttribute) return;
  var pk = t.getAttribute('data-aleef-pk');
  if (pk) { setPriorKnowledge(pk, t.value); return; }
  if (t.id === 'aleef-run-file') readOpenAPIFile(t.files && t.files[0]);
});

document.addEventListener('input', function(e) {
  if (e.target && e.target.id === 'aleef-run-openapi') refreshOpenAPI();
});
