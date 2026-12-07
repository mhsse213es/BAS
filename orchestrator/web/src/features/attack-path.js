import { state } from '../core/state.js';
import { on } from '../core/actions.js';
import { apicall, apicallOk } from '../core/api.js';
import { failureOf, failureHtml } from '../core/load-state.js';
import { x } from '../core/escape.js';
import { debCommand } from './deb-command.js';
import { ago, fmtDate, showToast } from '../core/util.js';
import { _templates, _adversaries, renderTemplateGrid, syncAdversaryVisibility, renderAdversaryLibrary, scenarioQuery, matchesScenarioQuery } from './adversaries.js';
import { _agtDetailId, downloadAuditPack, downloadBoardScorecard, downloadFullReportCSV, downloadFullReportJSON, downloadFullReportPDF, downloadNavigatorLayer, loadAgtAttackPath, openAgentDetail, openFullReport, safeScan } from './agent-drawer.js';
import { openAllowReinstallModal, openReinstateAgentModal, openRemoveAgentModal, openRevokeAgentModal, openStopAgentModal, openUninstallAgentModal } from './agent-actions.js';
import { loadAuditLogs, loadBackups, loadLicenseInfo } from './audit-logs.js';
import { loadCalderaStatus, openConfirmDiffModal, askText } from './compliance.js';
import { syncDisplayPrefControls } from './display-prefs.js';
import { loadUsers } from './evidence.js';
import { loadOpenAEVConfig, renderAttackPath } from './openaev.js';
import { setHeroStat } from './shell-ui.js';
import { heroValues } from './dash-model.js';
import { seg } from '../core/kit.js';
import { loadRuns, loadSIEMCorrelationPanel, openModal, viewRunResults } from './reports.js';
import { SCHED, renderScheduledAssessmentsList } from './scheduled.js';
import { describePhishingRun } from './phishing-run-view.js';
import { LIBRARY_TYPE_PHISHING, buildDispatchFields, buildPhishingRunRequest, withExecutionLink, libraryEntryRoute, phishingLibraryCounts, showNoScenariosMessage } from './scenario-library-route.js';
import { ROLE, setAgentsView, showTab } from './shell.js';
import { skippedNote as scnSkippedNote, allView as scnAllView, sourceOf as scnSourceOf, heroStats as scnHeroStats, filterList as scnFilterList, sortList as scnSortList, categoryRows as scnCategoryRows, showing as scnShowing, breakdownItems as scnBreakdownItems } from './scn-model.js';
import { catsHtml as scnCatsHtml, toolbarHtml as scnToolbarHtml, gridHtml as scnGridHtml, emptyHtml as scnEmptyHtml, scnUi, setScenarioViewMode, setScenarioSortMode, setScenarioCatOffMode, hideFilterSelects, openDrawer as openScnDrawer, closeDrawer as closeScnDrawer, drawerTab, drawerScenarioId, paintDrawer, bindApproveButton, runById as scnRunById } from './scn-rich.js';
import { loadARTContentStatus, loadConnectorStatus, loadTAXIIConnectors, loadThreatIntelConfig } from './threat-intel.js';
import { displayOf, setCssText, setDisplay } from '../core/inline-style.js';
import { agentInsightsHtml, agentOperationalHtml, migrationPanelHtml } from './agents-insights.js';
import { kpi, card, chip, pill as kitPill, empty as kitEmpty, icon as kitIcon } from '../core/kit.js';
import { paintAgentTable, statusCellHtml, resetAgtFilters, agtOsFilter, setAgtOs } from './agt-view.js';
import { osOptions as agtOsOptions, fleetCount as agtFleetCount, trayMenuEntries, fleetTrayLabel, fleetTrayConfirm } from './agt-model.js';
import { renderExecAll, renderRangeSeg } from './dash-exec.js';
import { recLimit, renderRecControls, renderRecError, renderRecLoading, setRecLimitState, showRecommendations } from './recommendations.js';


// ── Attack Path Validation ─────────────────────────────────────────────────
export function loadAttackPath() { apLoad(false); }
// apLoad(quiet): quiet keeps the current cards on screen while the refresh runs (after a save or a finished
// collection), so the page does not collapse to "Loading…" and jump.
function apLoad(quiet) {
  var body = document.getElementById('ap-body');
  if (body && !quiet) body.innerHTML = '<div class="empty" style="padding:2rem">Loading…</div>';
  Promise.all([
    apicallOk('/api/attackpath/summary'),
    apicall('/api/attackpath/correlation').catch(function() { return null; })
  ]).then(function(res) {
    var d = res[0], corr = res[1];
    var fail = failureOf(d);
    if (fail) { attackPathUnavailable(fail); return; }
    // Restore in-flight job state from server after a page reload.
    var saved = _apLoadJobId();
    if (saved && saved.jobId && !_apCurrentJobId) {
      apicall('/api/attackpath/jobs/' + saved.jobId).then(function(job) {
        var terminal = ['completed','failed','timed_out','delivery_failed','cancelled'];
        if (terminal.indexOf(job.status) === -1) {
          // Job still active — restore progress panel so the user can watch it.
          _apCurrentJobId = job.id;
          _apCollectAgentId = job.agentId;
          var panel = document.getElementById('ap-collect');
          if (panel) {
            setDisplay(panel, '');
            setDisplay(document.getElementById('ap-form'), 'none');
            setDisplay(document.getElementById('ap-progress'), '');
            _apRenderJobState(job);
          }
        } else if (job.status === 'completed') {
          _apClearJobId();
          showToast('Attack-path collection completed while you were away — results ready.', 'ok');
        } else {
          _apClearJobId();
          showToast('Attack-path job ended with status: ' + job.status, 'warn');
        }
      }).catch(function() { _apClearJobId(); });
    }
    renderAttackPath(d, corr);
  }).catch(function(e) {
    if (body && !quiet) body.innerHTML = '<section class="rk-card"><div class="empty">Could not load attack-path data: ' + x(e.message || 'error') +
      '<div class="ap-retry"><button class="btn btn-outline btn-sm" data-on-click="loadAttackPath">Try again</button></div></div></section>';
    else showToast('Could not refresh attack-path data: ' + (e.message || 'error'), 'err');
  });
}
export function apColor(score) {
  return score >= 80 ? 'var(--success)' : score >= 60 ? 'var(--warning)' : score >= 40 ? '#f0883e' : 'var(--danger)';
}
export function apBandColor(band) {
  return band === 'Low' ? 'var(--success)' : band === 'Medium' ? 'var(--warning)' : band === 'High' ? '#f0883e' : 'var(--danger)';
}
export function apFreshness(ageMs) {
  if (ageMs == null || ageMs < 0) return { label: '—', color: 'var(--muted)' };
  var hours = ageMs / 3600000;
  if (hours < 24) return { label: 'Fresh', color: 'var(--success)' };
  if (hours < 24 * 7) return { label: 'Aging', color: 'var(--warning)' };
  return { label: 'Stale', color: 'var(--danger)' };
}
export function apCard(label, val, col, sub) {
  return '<div class="kpi-card"><div class="kpi-label">' + label + '</div>' +
    '<div class="kpi-value" style="color:' + col + '">' + val + '</div>' +
    '<div class="tiny muted">' + (sub || '') + '</div></div>';
}

// Exposure Explorer (table, charts and detail drawer) lives in exp-view.js; re-exported so existing imports keep working.
export { loadExposureAssets, setExposureFilter, onExposureSearch, openExposureDetail, closeExposureDetail, closeExposureDetailOnBackdrop } from './exp-view.js';

var EXEC_DAYS = '90';
export function setExecRange(id) { EXEC_DAYS = id; renderRangeSeg(EXEC_DAYS); loadExecDashboard(); }

export function loadExecDashboard() {
  var days = EXEC_DAYS;
  var ev = document.getElementById('dash-view-executive');
  if (ev) ev.classList.remove('is-unavailable');
  renderRangeSeg(days);
  Promise.all([
    apicall('/api/dashboard/current'),
    apicall('/api/dashboard/trends?days=' + encodeURIComponent(days)),
    apicall('/api/predict/risk'),
    apicall('/api/findings').catch(function() { return []; })
  ]).then(function(res) {
    var fail = failureOf(res[0]) || failureOf(res[1]) || failureOf(res[2]);
    if (fail) { execUnavailable(fail); return; }
    var cur = res[0] || {};
    var hero = heroValues(cur);
    setHeroStat('hs-exec-risk', hero.risk);
    setHeroStat('hs-exec-exposure', hero.exposure);
    setHeroStat('hs-exec-detect', hero.detection);
    setHeroStat('hs-exec-fleet', cur.assetCount != null ? cur.assetCount : '—');
    renderExecAll({ current: cur, trends: res[1], predict: res[2], findings: Array.isArray(res[3]) ? res[3] : null, days: days });
    renderExecAll({ current: cur, trends: res[1], predict: res[2], findings: Array.isArray(res[3]) ? res[3] : [], days: days });
  }).catch(function(e) { execUnavailable({ kind: 'error' }); showToast(e.message, 'err'); });
}
// Failed load: banner with Retry and "—" counters; the cards that would show zeros are hidden until a reload succeeds.
function execUnavailable(fail) {
  ['hs-exec-risk', 'hs-exec-exposure', 'hs-exec-detect', 'hs-exec-fleet'].forEach(function(id) { setHeroStat(id, '—'); });
  var k = document.getElementById('ed-kpi-row');
  if (k) k.innerHTML = failureHtml('the executive dashboard', fail, 'loadExecDashboard');
  var v = document.getElementById('dash-view-executive');
  if (v) v.classList.add('is-unavailable');
}

var REC_SCENARIO = null;

// Technique Coverage (actor card, charts, table) lives in tcv-view.js; re-exported so existing imports keep working.
export { loadCoverageActors, loadCoverageMatrix, setCoverageFilter } from './tcv-view.js';

// Threat Prioritization (tier tiles, actor table and detail drawer) lives in tp-view.js; re-exported so existing imports keep working.
export { loadThreatPriorityActors, setThreatPriorityTier, showThreatPriorityDetail, showThreatPriorityList } from './tp-view.js';

export function loadRecommendations() {
  renderRecControls();
  renderRecLoading();
  apicall('/api/recommend/simulations?limit=' + encodeURIComponent(recLimit()))
    .then(function(data) {
      var fail = failureOf(data) || (data && data.techniques !== undefined && !Array.isArray(data.techniques) ? { kind: 'error' } : null);
      if (fail) { renderRecError(fail); return; }
      renderRecommendations(data);
    })
    .catch(function(e) { renderRecError(e.message); });
}

export function setRecLimit(v) {
  setRecLimitState(v);
  loadRecommendations();
}

function renderRecommendations(data) {
  REC_SCENARIO = (data && data.suggestedScenario) || null;
  showRecommendations(data);
}

export function copyRecommendedScenario() {
  if (!REC_SCENARIO || !REC_SCENARIO.artTechniques || !REC_SCENARIO.artTechniques.length) {
    showToast('Nothing to copy yet — load recommendations first.', 'err');
    return;
  }
  var text = REC_SCENARIO.artTechniques.join(', ');
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(function() {
      showToast('Copied ' + REC_SCENARIO.artTechniques.length + ' technique IDs — paste into the scenario builder.');
    }).catch(function() { showToast('Could not copy automatically — select and copy: ' + text, 'warn'); });
  } else {
    showToast('Clipboard is not available here — select and copy: ' + text, 'warn');
  }
}

// ── Attack Path Collection — job-based execution with full state machine ────────

var _apCollectAgentId = null; // agentId currently being collected (for WS matching)
var _apCurrentJobId   = null; // current job ID for WS event matching
var _apJobActive      = false; // a dispatched collection has not reached a final state yet
var apActiveJobs      = {};   // agentId → {jobId,status} for agent-table badge

// Persist just the current job ID across page reloads so we can restore state from the server.
function _apSaveJobId(jobId, agentId) {
  try { localStorage.setItem('_apCurrentJob', JSON.stringify({jobId: jobId, agentId: agentId})); } catch(e) {}
}
function _apClearJobId() {
  try { localStorage.removeItem('_apCurrentJob'); } catch(e) {}
}
function _apLoadJobId() {
  try { return JSON.parse(localStorage.getItem('_apCurrentJob') || 'null'); } catch(e) { return null; }
}

// Legacy helpers kept for backward compat with loadAttackPath
function _apSavePending(agentId, agentLabel, targets, shEnabled, sharpHoundDelivered) {}
function _apClearPending() { _apClearJobId(); }
function _apLoadPending() { return null; }

// One work panel at a time: opening one closes the others so they never stack and push the results off screen.
function apClosePanels(except) {
  ['ap-collect', 'ap-assets', 'ap-schedule', 'ap-history-panel'].forEach(function(id) {
    if (id !== except) setDisplay(document.getElementById(id), 'none');
  });
}
export { apClosePanels };

export function apCollectClose() {
  _apJobActive = false;
  setDisplay(document.getElementById('ap-collect'), 'none');
  _apCollectAgentId = null;
  _apCurrentJobId = null;
  _apClearJobId();
  // reset to form mode for next open
  setDisplay(document.getElementById('ap-form'), '');
  setDisplay(document.getElementById('ap-progress'), 'none');
  setDisplay(document.getElementById('ap-done-actions'), 'none');
}
export function apCollectViewResults() { apLoad(true); apCollectClose(); }
export function apAssetsClose() { setDisplay(document.getElementById('ap-assets'), 'none'); }
export function apScheduleClose() { setDisplay(document.getElementById('ap-schedule'), 'none'); }

export function openAPCollect() {
  var sel = document.getElementById('ap-agent');
  var panel = document.getElementById('ap-collect');
  apClosePanels('ap-collect');
  // A collection is still running: bring its progress back instead of resetting to an empty form.
  if (_apJobActive && _apCurrentJobId) { setDisplay(panel, ''); return; }
  // reset to configure mode
  setDisplay(document.getElementById('ap-form'), '');
  setDisplay(document.getElementById('ap-progress'), 'none');
  setDisplay(document.getElementById('ap-done-actions'), 'none');
  document.getElementById('ap-targets').value = '';
  document.getElementById('ap-target-count').textContent = '';

  // Show neutral current-graph context note if we have metadata
  var ctxEl = document.getElementById('ap-current-ctx');
  var ctxTs = document.getElementById('ap-current-ctx-ts');
  var metaTs = document.getElementById('ap-meta-ts');
  if (metaTs && metaTs.textContent && metaTs.textContent !== '—') {
    if (ctxTs) ctxTs.textContent = metaTs.textContent;
    if (ctxEl) setDisplay(ctxEl, '');
  } else {
    if (ctxEl) setDisplay(ctxEl, 'none');
  }

  function fill() {
    sel.innerHTML = (state.agents || []).map(function(a) {
      return '<option value="' + x(a.agentId) + '">' + x(a.hostname || a.agentId) + (a.status === 'offline' ? ' (offline)' : '') + '</option>';
    }).join('') || '<option value="">No agents enrolled</option>';
    setDisplay(panel, '');
  }
  if (!state.agents || !state.agents.length) {
    apicall('/api/agents').then(function(d) { state.agents = d || []; fill(); }).catch(function(e) { showToast(e.message, 'err'); });
  } else fill();
}

export function apCountTargets() {
  var lines = document.getElementById('ap-targets').value.split('\n').map(function(t) { return t.trim(); }).filter(Boolean);
  var el = document.getElementById('ap-target-count');
  el.textContent = lines.length ? lines.length + ' host' + (lines.length === 1 ? '' : 's') : '';
}

export function apDiscoverSubnet() {
  var agentId = document.getElementById('ap-agent').value;
  if (!agentId) { showToast('Select an agent first', 'err'); return; }
  var btn = document.getElementById('ap-discover-btn');
  btn.disabled = true;
  btn.textContent = 'Discovering…';
  apicallOk('/api/attackpath/subnet/' + encodeURIComponent(agentId)).then(function(r) {
    btn.disabled = false;
    btn.innerHTML = '&#128270; Discover Subnet';
    if (!r.targets || !r.targets.length) {
      showToast('No subnet info available for this agent yet — try heartbeating first.', 'err');
      return;
    }
    document.getElementById('ap-targets').value = r.targets.join('\n');
    apCountTargets();
    showToast('Populated ' + r.targets.length + ' hosts from ' + r.subnet + ' — review and edit before dispatching.', 'ok');
  }).catch(function(e) {
    btn.disabled = false;
    btn.innerHTML = '&#128270; Discover Subnet';
    showToast(e.message, 'err');
  });
}

// Renders a timeline step. state: 'done' | 'active' | 'pending' | 'warn'
function _apStep(stepState, title, detail) {
  var icon = stepState === 'done' ? '\u2713' : stepState === 'active' ? '<span class="ap-spin">&#9696;</span>'
    : stepState === 'warn' ? '&#9888;' : stepState === 'fail' ? '\u2715' : stepState === 'skip' ? '\u2013' : '&#9675;';
  return '<div class="ap-step ap-step-' + stepState + '"><span class="ap-step-i">' + icon + '</span>' +
    '<div><div class="ap-step-t">' + title + '</div>' + (detail ? '<div class="ap-step-d">' + detail + '</div>' : '') + '</div></div>';
}

function _apTimestamp() {
  return new Date().toLocaleTimeString([], {hour:'2-digit',minute:'2-digit',second:'2-digit'});
}

export function dispatchAPCollect() {
  var agentId = document.getElementById('ap-agent').value;
  if (!agentId) { showToast('Select an agent', 'err'); return; }
  var targets = document.getElementById('ap-targets').value.split('\n').map(function(t) { return t.trim(); }).filter(Boolean);
  if (!targets.length) {
    showToast('Add at least one target host, or use Discover Subnet. The agent only probes the hosts you list.', 'err');
    document.getElementById('ap-targets').focus();
    return;
  }
  var agentLabel = document.getElementById('ap-agent').options[document.getElementById('ap-agent').selectedIndex].text;
  var payload = { agentId: agentId, targets: targets, segment: document.getElementById('ap-segment').value.trim(), runSharpHound: document.getElementById('ap-sharphound').checked };
  var shEnabled = payload.runSharpHound;

  apicallOk('/api/attackpath/jobs', { method: 'POST', body: JSON.stringify(payload) }).then(function(r) {
    _apJobActive = true;
    _apCollectAgentId = agentId;
    _apCurrentJobId = r.job && r.job.id;
    if (_apCurrentJobId) _apSaveJobId(_apCurrentJobId, agentId);

    // Switch panel to progress timeline
    setDisplay(document.getElementById('ap-form'), 'none');
    setDisplay(document.getElementById('ap-progress'), '');

    var tl = document.getElementById('ap-timeline');
    var shNote = shEnabled ? (r.sharpHoundDelivered ? ' + SharpHound domain mapping' : ' (SharpHound binary not configured server-side — skipping)') : '';
    var shDetail = shEnabled && !r.sharpHoundDelivered ? 'SharpHound was requested but the binary is not configured on the server. TCP-only collection will proceed.' : '';

    var jobStatus = r.job && r.job.status;
    tl.innerHTML =
      _apStep('done', 'Collection started for ' + x(agentLabel) + ' at ' + _apTimestamp(),
        targets.length + ' target' + (targets.length === 1 ? '' : 's') + ' queued — job ' + (r.job ? r.job.id.slice(0,8) : '')) +
      (shDetail ? _apStep('warn', 'SharpHound notice', shDetail) : '') +
      _apStep(jobStatus === 'dispatched' || jobStatus === 'running' ? 'done' : 'active',
        jobStatus === 'dispatched' ? 'WS command sent — waiting for agent ACK…'
          : jobStatus === 'running' ? 'Agent acknowledged — probing the network…'
          : 'Dispatching to agent…',
        'TCP connect on SMB (445), WinRM (5985), RDP (3389)' + shNote) +
      _apStep('pending', 'Agent acknowledged (running)', '') +
      _apStep('pending', 'Collection received by server', '') +
      _apStep('pending', 'Graph built &amp; analysis complete', '');

    // Wire retry button if it exists in the panel
    var retryBtn = document.getElementById('ap-retry-btn');
    if (retryBtn) { retryBtn.onclick = function() { _apRetryJob(r.job && r.job.id); }; }
  }).catch(function(e) {
    showToast('Dispatch failed: ' + e.message, 'err');
  });
}

// Retry a failed or timed-out job by creating a new one from the same payload.
function _apRetryJob(jobId) {
  if (!jobId) return;
  apicallOk('/api/attackpath/jobs/' + jobId + '/retry', { method: 'POST' }).then(function(r) {
    _apCurrentJobId = r.id;
    if (r.id) _apSaveJobId(r.id, _apCollectAgentId);
    showToast('Retry job created — ' + r.id.slice(0,8), 'ok');
    _apRenderJobState(r);
  }).catch(function(e) { showToast('Retry failed: ' + e.message, 'err'); });
}

var _apStageLabels = {
  initializing:          'Initializing…',
  probing:               'Probing targets',
  enumerating_admins:    'Enumerating local admins',
  enumerating_sessions:  'Enumerating active sessions',
  running_sharphound:    'Running SharpHound',
  building_graph:        'Building graph',
  uploading:             'Uploading results'
};

// Render the timeline from a job object (status, progress, error).
function _apRenderJobState(job) {
  if (!job) return;
  var tl = document.getElementById('ap-timeline');
  if (!tl) return;
  var s = job.status;
  var prog = job.progress;

  var stageLabel = prog && prog.stage ? (_apStageLabels[prog.stage] || x(prog.stage)) : '';
  var pct = prog && prog.progressPercent > 0 ? prog.progressPercent : 0;
  var pctBar = (pct > 0 && pct < 100)
    ? '<div style="margin-top:0.3rem;width:100%;max-width:220px;background:var(--border);border-radius:4px;height:6px;overflow:hidden">' +
      '<div style="width:' + pct + '%;background:var(--accent);height:100%;border-radius:4px;transition:width 0.4s"></div></div>' +
      '<span style="font-size:0.72rem;color:var(--muted)">' + pct + '%</span>'
    : '';
  var progDetail = stageLabel
    + (prog && prog.targetsTotal > 0 ? ' — ' + prog.targetsCompleted + '/' + prog.targetsTotal + ' targets' : '')
    + (pctBar ? '<br>' + pctBar : '');

  var isTerminal = (s === 'completed' || s === 'failed' || s === 'timed_out' || s === 'delivery_failed' || s === 'cancelled');
  _apJobActive = !isTerminal;

  // Cancel button: visible while job is active (dispatched or running), hidden once terminal.
  var cancelEl = document.getElementById('ap-cancel-action');
  if (cancelEl) setDisplay(cancelEl, (!isTerminal && s !== 'queued') ? '' : 'none');

  // Step states by job status: dispatch, ack, execute, upload, graph.
  var failedEnd = (s === 'failed' || s === 'timed_out' || s === 'delivery_failed' || s === 'cancelled');
  var st;
  if (s === 'completed') st = ['done', 'done', 'done', 'done', 'done'];
  else if (s === 'queued') st = ['active', 'pending', 'pending', 'pending', 'pending'];
  else if (s === 'dispatched') st = ['done', 'active', 'pending', 'pending', 'pending'];
  else if (prog && prog.stage === 'uploading') st = ['done', 'done', 'done', 'active', 'pending'];
  else st = ['done', 'done', 'active', 'pending', 'pending'];
  if (failedEnd) {
    // The step that was in progress is the one that stopped; everything after it never ran.
    var at = s === 'delivery_failed' ? 1 : (prog && prog.stage === 'uploading') ? 3 : 2;
    st = st.map(function(v, i) { return i < at ? 'done' : i === at ? (s === 'cancelled' ? 'warn' : 'fail') : 'skip'; });
  }

  var failReasonMap = {
    delivery_failed: 'Agent did not ACK the command — check agent connectivity.',
    timeout: 'Execution exceeded the allocated time window.',
    agent_offline: 'Agent went offline during collection.',
    upload_failed: 'Results upload failed.',
    cancelled: 'Cancelled by operator.',
    network_error: 'Network error during collection.',
    authentication_failed: 'Agent authentication failed.',
    permission_denied: 'Permission denied on the agent.'
  };
  var errorDisplay = failReasonMap[job.error] || (job.error ? x(job.error) : '');
  var banner = {
    queued: ['info', 'Queued', 'Waiting for the agent to connect.'],
    dispatched: ['info', 'Command delivered', 'Waiting for the agent to acknowledge it.'],
    running: ['info', stageLabel || 'Running', 'The agent is collecting. This panel updates by itself.'],
    completed: ['ok', 'Collection complete', 'The attack-path graph has been rebuilt from this collection.'],
    failed: ['bad', 'Collection failed', errorDisplay || 'The collection stopped before it finished.'],
    timed_out: ['bad', 'Collection timed out', errorDisplay || 'The agent did not finish in time.'],
    delivery_failed: ['bad', 'Command not delivered', errorDisplay || 'The agent did not acknowledge the command.'],
    cancelled: ['warn', 'Collection cancelled', errorDisplay || 'Cancelled by operator.']
  }[s] || ['info', String(s || 'Unknown'), ''];

  tl.innerHTML = '<div class="exd-note tone-' + banner[0] + ' ap-banner"><b>' + x(banner[1]) + '</b><p>' + banner[2] + '</p></div>' +
    _apStep(st[0], 'Job dispatched — ' + job.id.slice(0,8),
      job.targetCount > 0 ? job.targetCount + ' target' + (job.targetCount === 1 ? '' : 's') + ' queued' : '') +
    _apStep(st[1], 'Agent acknowledged', '') +
    _apStep(st[2], 'Executing on agent', st[2] === 'active' ? progDetail : '') +
    _apStep(st[3], 'Uploading results', '') +
    _apStep(st[4], 'Graph built &amp; analysis complete',
      job.metrics ? job.metrics.nodeCount + ' nodes · ' + job.metrics.edgeCount + ' edges' : '');

  if (isTerminal) {
    if (cancelEl) setDisplay(cancelEl, 'none');
    var doneDiv = document.getElementById('ap-done-actions');
    if (doneDiv) setDisplay(doneDiv, 'flex');
    var retryBtn2 = document.getElementById('ap-retry-btn');
    if (retryBtn2) setDisplay(retryBtn2, (s === 'completed') ? 'none' : '');
    var viewBtn = doneDiv && doneDiv.querySelector('button.btn-primary');
    if (viewBtn) setDisplay(viewBtn, (s === 'completed') ? '' : 'none');
  }
}

export function _apCancelJob() {
  if (!_apCurrentJobId) return;
  var jobId = _apCurrentJobId;
  openConfirmDiffModal('Cancel this collection?',
    '<p class="exd-desc">The agent will finish any probe already in progress, but no results will be stored and the current graph stays as it is.</p>',
    function() {
      apicallOk('/api/attackpath/jobs/' + jobId + '/cancel', { method: 'POST' })
        .then(function(r) { if (r && r.job) _apRenderJobState(r.job); showToast('Collection cancelled', 'ok'); })
        .catch(function(e) { showToast('Cancel failed: ' + e.message, 'err'); });
    }, { sub: 'This stops the collection now.', confirmLabel: 'Cancel collection' });
}

// Called from the WS onmessage handler for job lifecycle changes.
export function _apOnJobUpdate(msg) {
  if (!msg || !msg.data) return;
  var job = msg.data;
  var agentId = job.agentId || msg.agentId;
  // Update per-agent badge in the agents table regardless of panel state.
  var terminalStates = ['completed','failed','timed_out','delivery_failed','cancelled'];
  if (terminalStates.indexOf(job.status) !== -1) {
    delete apActiveJobs[agentId];
  } else if (agentId) {
    apActiveJobs[agentId] = { jobId: job.id, status: job.status };
  }
  renderAgentRows();
  // Refresh Attack Path tab in the agent detail drawer if it's showing this agent.
  if (_agtDetailId && _agtDetailId === agentId) {
    var apPane = document.getElementById('agt-tab-attackpath');
    if (apPane && displayOf(apPane) !== 'none') loadAgtAttackPath(agentId);
  }
  // Only update the progress panel if this is the panel's current job.
  if (_apCurrentJobId && job.id !== _apCurrentJobId) return;
  if (!_apCurrentJobId && job.id) {
    // Restore from WS if page was reloaded — only if panel is showing progress
    var saved = _apLoadJobId();
    if (!saved || saved.jobId !== job.id) return;
    _apCurrentJobId = job.id;
    _apCollectAgentId = agentId;
    setDisplay(document.getElementById('ap-form'), 'none');
    setDisplay(document.getElementById('ap-progress'), '');
  }
  _apRenderJobState(job);
  if (job.status === 'completed') {
    apLoad(true);
    _apClearJobId();
    var da = document.getElementById('ap-done-actions');
    if (da) { setDisplay(da, 'flex'); var rb = document.getElementById('ap-retry-btn'); if (rb) setDisplay(rb, 'none'); }
    showToast('Attack-path collection complete — graph updated.', 'ok');
  } else if (job.status === 'failed') {
    showToast('Attack-path collection failed' + (job.error ? ': ' + job.error : '.'), 'err');
  } else if (job.status === 'timed_out') {
    showToast('Attack-path job timed out — agent did not complete in time.', 'warn');
  } else if (job.status === 'delivery_failed') {
    showToast('Attack-path delivery failed — check agent connectivity.', 'err');
  }
}

// Called from WS for real-time progress updates from agent heartbeats.
export function _apOnProgress(msg) {
  if (!msg || !msg.data) return;
  var d = msg.data;
  if (_apCurrentJobId && d.jobId !== _apCurrentJobId) return;
  if (displayOf(document.getElementById('ap-progress')) === 'none') return;
  // Synthesise a minimal job object so _apRenderJobState can re-render fully.
  _apRenderJobState({
    id: d.jobId || _apCurrentJobId || '',
    agentId: d.agentId || _apCollectAgentId || '',
    status: 'running',
    targetCount: 0,
    progress: d.progress || {}
  });
}

// Called from the WS handler when the server confirms a collection is stored (legacy event).
export function _apOnCollected(msg) {
  if (!msg || !msg.data) return;
  _apClearJobId();
  var d = msg.data;
  var tl = document.getElementById('ap-timeline');
  if (!tl) return;
  // If the job update already rendered completion, skip double-render.
  if (displayOf(document.getElementById('ap-done-actions')) !== 'none') return;

  var label = d.hostname || msg.agentId || 'agent';
  var nodes = d.nodes || 0;
  var edges = d.edges || 0;
  var step1Html = tl.children.length > 0 ? tl.children[0].outerHTML : _apStep('done', 'Command dispatched', '');
  step1Html = step1Html.replace(/animation:spin[^"]+/g, '').replace(/<span[^>]*>&#9696;<\/span>/, '<span class="u-success">&#10003;</span>').replace(/<span[^>]*>&#9675;<\/span>/, '<span class="u-success">&#10003;</span>');
  tl.innerHTML =
    step1Html +
    _apStep('done', 'Agent finished probing at ' + _apTimestamp(), x(label) + ' completed TCP probes across all targets.') +
    _apStep('done', 'Collection received — ' + nodes + ' node' + (nodes === 1 ? '' : 's') + ', ' + edges + ' lateral edge' + (edges === 1 ? '' : 's') + ' mapped',
      'The server has built the updated graph. Previous collection (if any) has been superseded by this result.') +
    _apStep('done', 'Graph analysis complete — results are ready', 'Attack path score, lateral movement risk, and domain reachability have been recalculated. Click View Results to review.');

  var doneDiv2 = document.getElementById('ap-done-actions');
  if (doneDiv2) { setDisplay(doneDiv2, 'flex'); var rb = document.getElementById('ap-retry-btn'); if (rb) setDisplay(rb, 'none'); }
  apLoad(true);
  showToast(label + ': ' + nodes + ' nodes collected — attack path updated.', 'ok');
}

export function _onSIEMCorrelationComplete(msg) {
  if (!msg || !msg.data) return;
  var d = msg.data;
  var rate = d.detectionRate || 0;
  showToast('SIEM (' + (d.provider || 'qradar') + '): ' + rate + '% detection rate — ' +
    (d.detected || 0) + ' detected, ' + (d.undetected || 0) + ' missed.', rate >= 50 ? 'ok' : 'warn');
  if (d.runId) loadSIEMCorrelationPanel(d.runId);
}

export function _onRevalidationStarted(msg) {
  if (!msg || !msg.data) return;
  var d = msg.data;
  var status = d.status || '';
  var tech = d.techniqueId || '';
  var name = d.techniqueName ? (' — ' + d.techniqueName) : '';
  if (status === 'dispatched') {
    showToast('Auto-revalidation started: ' + tech + name + '. Check Live Runs for progress.', 'ok');
    loadRuns();
  } else if (status === 'no_scenario') {
    showToast('Auto-revalidation: no scenario for ' + tech + ' — re-validate manually via Remediations.', 'warn');
  } else if (status === 'error') {
    // Content Registry gate denial (revalidation.content_not_executable): the
    // scenario is not approved, so this is terminal until an operator approves it.
    showToast(d.message || ('Auto-revalidation of ' + tech + ' was blocked.'), 'err');
  }
}

var AP_ASSETS = [];
var AP_INPUT_STYLE = 'width:100%;padding:0.35rem 0.5rem;background:var(--surface);color:var(--text);border:1px solid var(--border);border-radius:5px;font-size:0.78rem';
export function openAPAssets() {
  apClosePanels('ap-assets');
  setDisplay(document.getElementById('ap-assets'), '');
  document.getElementById('ap-assets-body').innerHTML = '<tr><td colspan="5" class="empty">Loading…</td></tr>';
  apicallOk('/api/attackpath/assets').then(function(d) {
    AP_ASSETS = (d && d.assets) || [];
    renderAPAssets();
  }).catch(function(e) {
    document.getElementById('ap-assets-body').innerHTML = '<tr><td colspan="7" class="empty">Could not load hosts: ' + x(e.message || 'error') + '</td></tr>';
  });
}
var AP_CRIT_TIERS = ['', 'low', 'medium', 'high', 'critical'];
function renderAPAssets() {
  var tb = document.getElementById('ap-assets-body');
  if (!AP_ASSETS.length) {
    tb.innerHTML = '<tr><td colspan="7" class="empty">No hosts discovered yet — run a collection first.</td></tr>';
    return;
  }
  tb.innerHTML = AP_ASSETS.map(function(a, i) {
    var tierOpts = AP_CRIT_TIERS.map(function(t) {
      return '<option value="' + t + '"' + (a.criticalityTier === t ? ' selected' : '') + '>' + (t || '—') + '</option>';
    }).join('');
    return '<tr>' +
      '<td style="font-family:var(--font-mono);font-size:0.76rem">' + x(a.label || a.hostKey) +
        (a.label && a.label.toUpperCase() !== (a.hostKey || '').toUpperCase() ? '<div class="tiny muted">' + x(a.hostKey) + '</div>' : '') + '</td>' +
      '<td><input id="apt-cj-' + i + '" value="' + x(a.crownJewel || '') + '" placeholder="e.g. ERP, FileServer" style="' + AP_INPUT_STYLE + '"></td>' +
      '<td><input id="apt-seg-' + i + '" value="' + x(a.segment || '') + '" placeholder="e.g. server-vlan" style="' + AP_INPUT_STYLE + '"></td>' +
      '<td class="u-center"><input type="checkbox" id="apt-hv-' + i + '"' + (a.highValue ? ' checked' : '') + '></td>' +
      '<td><select id="apt-crit-' + i + '" style="' + AP_INPUT_STYLE + '">' + tierOpts + '</select></td>' +
      '<td style="font-size:0.72rem;white-space:nowrap">' +
        '<label style="margin-right:0.4rem"><input type="checkbox" id="apt-if-' + i + '"' + (a.internetFacing ? ' checked' : '') + '> Internet</label>' +
        '<label style="margin-right:0.4rem"><input type="checkbox" id="apt-ie-' + i + '"' + (a.identityExposed ? ' checked' : '') + '> Identity</label>' +
        '<label style="margin-right:0.4rem"><input type="checkbox" id="apt-prod-' + i + '"' + (a.production ? ' checked' : '') + '> Prod</label>' +
        '<input id="apt-cs-' + i + '" value="' + x((a.complianceScope || []).join(', ')) + '" placeholder="PCI-DSS, HIPAA" style="' + AP_INPUT_STYLE + ';margin-top:0.2rem;display:block;width:160px">' +
      '</td>' +
      '<td><button class="btn btn-outline btn-sm"' + on('click', 'saveAPAsset', i) + '>Save</button></td>' +
    '</tr>';
  }).join('');
}
export function saveAPAsset(i) {
  var a = AP_ASSETS[i];
  if (!a) return;
  var cs = document.getElementById('apt-cs-' + i).value.split(',').map(function(s) { return s.trim(); }).filter(Boolean);
  var payload = {
    hostKey: a.hostKey, label: a.label || '',
    crownJewel: document.getElementById('apt-cj-' + i).value.trim(),
    segment: document.getElementById('apt-seg-' + i).value.trim(),
    highValue: document.getElementById('apt-hv-' + i).checked,
    criticalityTier: document.getElementById('apt-crit-' + i).value,
    internetFacing: document.getElementById('apt-if-' + i).checked,
    identityExposed: document.getElementById('apt-ie-' + i).checked,
    production: document.getElementById('apt-prod-' + i).checked,
    complianceScope: cs
  };
  apicallOk('/api/attackpath/assets', { method: 'POST', body: JSON.stringify(payload) }).then(function() {
    a.crownJewel = payload.crownJewel; a.segment = payload.segment; a.highValue = payload.highValue;
    a.criticalityTier = payload.criticalityTier; a.internetFacing = payload.internetFacing;
    a.identityExposed = payload.identityExposed; a.production = payload.production; a.complianceScope = payload.complianceScope;
    showToast('Saved ' + (a.label || a.hostKey), 'ok');
    apLoad(true);
  }).catch(function(e) { showToast('Save failed: ' + e.message, 'err'); });
}

export function openAPAbout() {
  setDisplay(document.getElementById('ap-about-backdrop'), '');
  setDisplay(document.getElementById('ap-about-modal'), '');
  document.getElementById('ap-about-modal').scrollTop = 0;
}
export function closeAPAbout() {
  setDisplay(document.getElementById('ap-about-backdrop'), 'none');
  setDisplay(document.getElementById('ap-about-modal'), 'none');
}

export function openAPSchedule() {
  var panel = document.getElementById('ap-schedule');
  apClosePanels('ap-schedule');
  setDisplay(panel, '');
  document.getElementById('ap-sched-last').textContent = '';
  apicallOk('/api/attackpath/schedule').then(function(s) {
    document.getElementById('ap-sched-enabled').checked = !!s.enabled;
    document.getElementById('ap-sched-interval').value = s.intervalMinutes || 1440;
    document.getElementById('ap-sched-targets').value = (s.targets || []).join('\n');
    document.getElementById('ap-sched-segment').value = s.segment || '';
    document.getElementById('ap-sched-sharphound').checked = !!s.runSharpHound;
    document.getElementById('ap-sched-last').textContent =
      s.lastRunAt ? 'Last run: ' + new Date(s.lastRunAt).toLocaleString() : 'Never run';
  }).catch(function(e) { showToast('Could not load the schedule: ' + e.message, 'err'); });
}
export function saveAPSchedule() {
  var interval = parseInt(document.getElementById('ap-sched-interval').value, 10);
  if (!interval || interval < 60) { showToast('Minimum interval is 60 minutes', 'err'); return; }
  var payload = {
    enabled: document.getElementById('ap-sched-enabled').checked,
    intervalMinutes: interval,
    targets: document.getElementById('ap-sched-targets').value.split('\n').map(function(t) { return t.trim(); }).filter(Boolean),
    segment: document.getElementById('ap-sched-segment').value.trim(),
    runSharpHound: document.getElementById('ap-sched-sharphound').checked
  };
  apicallOk('/api/attackpath/schedule', { method: 'POST', body: JSON.stringify(payload) }).then(function(r) {
    setDisplay(document.getElementById('ap-schedule'), 'none');
    showToast(r.enabled ? 'Scheduled collection enabled (every ' + r.intervalMinutes + ' min)' : 'Scheduled collection disabled', 'ok');
  }).catch(function(e) { showToast('Save failed: ' + e.message, 'err'); });
}


// Settings sub-section switcher — toggles the body panels + lazily loads each.
export function showSettingsSection(name) {
  state.SETTINGS_SECTION = name;
  ['users', 'engine', 'intel', 'taxii', 'art', 'audit', 'theme', 'dashprefs', 'license', 'backup'].forEach(function(s) {
    var el = document.getElementById('set-' + s);
    if (el) setDisplay(el, s === name ? '' : 'none');
    var nav = document.querySelector('[data-set="' + s + '"]');
    if (nav) nav.classList.toggle('active', s === name);
  });
  if (name === 'users') loadUsers();
  else if (name === 'engine') loadCalderaStatus();
  else if (name === 'intel') { loadConnectorStatus(); loadThreatIntelConfig('misp'); loadThreatIntelConfig('opencti'); loadThreatIntelConfig('otx'); loadTAXIIConnectors(); loadOpenAEVConfig(); }
  else if (name === 'taxii') loadTAXIIConnectors();
  else if (name === 'art') loadARTContentStatus();
  else if (name === 'audit') loadAuditLogs();
  else if (name === 'license') loadLicenseInfo();
  else if (name === 'theme') syncDisplayPrefControls();
  else if (name === 'dashprefs') syncDashPrefCards();
  else if (name === 'backup') loadBackups();
}
export function manageUsersLink() { showTab('settings'); showSettingsSection('users'); }

export function selectDashPref(pref) {
  localStorage.setItem('bas_dash_pref', pref);
  syncDashPrefCards();
}

function syncDashPrefCards() {
  var pref = localStorage.getItem('bas_dash_pref') || 'operational';
  ['operational', 'executive', 'last'].forEach(function(p) {
    var el = document.getElementById('dashpref-card-' + p);
    if (el) el.classList.toggle('active', p === pref);
  });
}

export function selectTheme(themeName) {
  // Only Dark and Light exist; a theme saved by an older build (cyberpunk, slate) falls back to Dark.
  if (themeName !== 'light') themeName = 'dark';
  document.body.classList.remove('theme-light');
  if (themeName !== 'dark') {
    document.body.classList.add('theme-' + themeName);
  }
  localStorage.setItem('audspect_theme', themeName);
  document.querySelectorAll('.theme-card').forEach(function(c) {
    c.classList.toggle('active', c.id === 'theme-card-' + themeName);
  });
}

var AGENT_FILTER = 'all';
// agentBucket: retired = uninstalled (see POST /api/agents/unenroll), excluded
// from every other bucket and from the default "All" list -- reachable only
// via the explicit Retired filter, so audit history stays visible without
// cluttering the live endpoint list; online = reachable + active; degraded =
// reachable but lifecycle state != active (quarantined/restricted); offline =
// no heartbeat.
export function agentBucket(a) {
  if (a.state === 'retired' || a.state === 'uninstalled') return 'retired';
  if (a.status === 'offline') return 'offline';
  if (a.state && a.state !== 'active') return 'degraded';
  return 'online';
}
function agentDotColor(b) { return b === 'online' ? 'var(--success)' : b === 'degraded' ? 'var(--warning)' : 'var(--muted)'; }

export var agentGroupTree = [];
var activeAgentGroupId = null; // null = "All" (no filter), otherwise a group id
var _groupsFailed = false;

export function loadAgentGroupTree() {
  _groupsFailed = false;
  apicall('/api/agent-groups').then(function(tree) {
    if (!Array.isArray(tree)) throw new Error((tree && tree.error) || 'unexpected answer');
    agentGroupTree = tree;
    renderAgentGroupTree();
  }).catch(function() { agentGroupTree = []; _groupsFailed = true; renderAgentGroupTree(); });
}

function renderAgentGroupTree() {
  var root = document.getElementById('agent-tree-root');
  if (!root) return;
  var fleet = state.agentTotals ? agtFleetCount(state.agentTotals) : 0;
  var allRow = '<div class="at-node' + (activeAgentGroupId === null ? ' active' : '') + '"' + on('click', 'selectAgentGroup', null) + '>' +
    '<span class="at-caret"></span><span class="at-ico">' + kitIcon('layers') + '</span><span class="at-name">All agents</span>' +
    (fleet ? '<span class="at-count">' + fleet + '</span>' : '') + '</div>';
  var ng = document.querySelector('.agt-newgroup'); if (ng) ng.hidden = ROLE !== 'admin';
  root.innerHTML = allRow + (_groupsFailed ? '<div class="tiny muted at-err">Could not load the groups. <button type="button" class="btn btn-ghost btn-sm"' + on('click', 'loadAgentGroupTree') + '>Retry</button></div>' : agentGroupTree.map(renderAgentGroupNode).join(''));
}

function renderAgentGroupNode(node) {
  var hasChildren = node.children && node.children.length;
  var caret = hasChildren ? '&#9662;' : '';
  var active = activeAgentGroupId === node.id ? ' active' : '';
  var html = '<div class="at-node' + active + '"' + on('click', 'selectAgentGroup', node.id) + '>' +
    '<span class="at-caret">' + caret + '</span>' +
    '<span class="at-ico">' + kitIcon('server') + '</span>' +
    '<span class="at-name">' + x(node.name) + '</span>' +
    '<span class="at-count">' + node.totalAgentCount + '</span>' +
    (ROLE === 'admin' ? '<button type="button" class="at-menu" aria-label="Group actions" aria-haspopup="menu"' + on('click', 'openAgentGroupMenuStop', node.id) + '>&#8942;</button>' : '') +
    '</div>';
  if (hasChildren) {
    html += '<div class="at-children">' + node.children.map(renderAgentGroupNode).join('') + '</div>';
  }
  return html;
}

export function selectAgentGroup(groupId) {
  activeAgentGroupId = groupId;
  renderAgentGroupTree();
  loadAgents();
}

export function openAgentGroupMenuStop(id, el, event) { event.stopPropagation(); openAgentGroupMenu(el, id); }

function closeAgentGroupMenu() { var m = document.getElementById('ag-menu'); if (m) m.remove(); }
document.addEventListener('click', closeAgentGroupMenu);
document.addEventListener('keydown', function(e) { if (e.key === 'Escape') closeAgentGroupMenu(); });
var _agMenuAt = 0;
// A scroll caused by opening the menu itself (focus / scroll-into-view) must not close it.
window.addEventListener('scroll', function() { if (Date.now() - _agMenuAt > 400) closeAgentGroupMenu(); }, true);
window.addEventListener('resize', closeAgentGroupMenu);

// A small popover with the four things you can do to a group (it replaced a prompt() that asked you to type the verb).
export function openAgentGroupMenu(el, groupId) {
  closeAgentGroupMenu();
  var r = el.getBoundingClientRect();
  var m = document.createElement('div');
  m.id = 'ag-menu'; m.className = 'ag-menu'; m.setAttribute('role', 'menu');
  m.style.top = Math.min(r.bottom + 4, window.innerHeight - 170) + 'px';
  m.style.left = Math.min(r.left, window.innerWidth - 190) + 'px';
  m.innerHTML = [['rename', 'Rename'], ['new', 'New subgroup'], ['move', 'Move to…'], ['delete', 'Delete']].map(function(i) {
    return '<button type="button" role="menuitem" class="ag-menu-i' + (i[0] === 'delete' ? ' is-danger' : '') + '"' + on('click', 'agentGroupMenuPick', i[0], groupId) + '>' + i[1] + '</button>';
  }).join('');
  document.body.appendChild(m);
  _agMenuAt = Date.now();
  var f = m.querySelector('button'); if (f) f.focus({ preventScroll: true });
}
export function agentGroupMenuPick(action, groupId) {
  closeAgentGroupMenu();
  if (action === 'rename') renameAgentGroupPrompt(groupId);
  else if (action === 'new') createAgentGroupPrompt(groupId);
  else if (action === 'move') moveAgentGroupPrompt(groupId);
  else if (action === 'delete') deleteAgentGroupConfirm(groupId);
}

export function createAgentGroupPrompt(parentId) {
  askText(parentId == null ? 'New group' : 'New subgroup', 'Group name', '', 'Create', function(name) {
    apicallOk('/api/agent-groups', { method: 'POST', body: JSON.stringify({ name: name, parentId: parentId }) })
      .then(function() { showToast('Group "' + name + '" created', 'ok'); loadAgentGroupTree(); })
      .catch(function(e) { showToast('Could not create the group: ' + e.message, 'err'); });
  });
}

function renameAgentGroupPrompt(groupId) {
  var cur = agtGroupName(agentGroupTree, groupId);
  askText('Rename group', 'Group name', cur, 'Rename', function(name) {
    apicallOk('/api/agent-groups/' + groupId, { method: 'PATCH', body: JSON.stringify({ name: name }) })
      .then(function() { showToast('Group renamed', 'ok'); loadAgentGroupTree(); loadAgents(); })
      .catch(function(e) { showToast('Could not rename the group: ' + e.message, 'err'); });
  });
}
function agtGroupName(nodes, id) {
  for (var i = 0; i < (nodes || []).length; i++) {
    if (nodes[i].id === id) return nodes[i].name;
    var r = agtGroupName(nodes[i].children, id); if (r) return r;
  }
  return '';
}

// gpFlattenGroups walks the nested group tree depth-first into a flat list
// of {id, label} entries for the picker's <select>, indenting each label by
// its depth so the hierarchy stays legible in a flat list. excludeId (used
// only for the group-reparent flow) skips that one node's own entry -- its
// children are still included, since the backend's existing cycle check
// (agent_groups_handlers.go's UpdateAgentGroup) is the real guard against
// picking a deeper invalid target, not this client-side list.
export function gpFlattenGroups(nodes, depth, excludeId, out) {
  (nodes || []).forEach(function(n) {
    if (n.id !== excludeId) {
      out.push({ id: n.id, label: (depth > 0 ? '— '.repeat(depth) : '') + n.name });
    }
    if (n.children && n.children.length) gpFlattenGroups(n.children, depth + 1, excludeId, out);
  });
  return out;
}

// buildGroupDescendantMap walks the group tree once and returns, for every
// group id, the list of that group's own id plus every descendant group's id
// (post-order: children are resolved before their parent so parents can just
// concatenate their already-computed children's lists). Mirrors the same
// "selecting a parent surfaces its children's agents too" rule the backend
// applies in GET /api/agents?groupId= and jobs.Store.ResolveGroupAgentIDs.
function buildGroupDescendantMap(nodes) {
  var map = {};
  function walk(list) {
    (list || []).forEach(function(n) {
      var ids = [n.id];
      if (n.children && n.children.length) {
        walk(n.children);
        n.children.forEach(function(c) { ids = ids.concat(map[c.id]); });
      }
      map[n.id] = ids;
    });
  }
  walk(nodes);
  return map;
}

// resolveGroupTargetAgents returns every agent (from the global `agents` array)
// belonging to any of selectedGroupIds or their descendant groups. Pure client-side
// set math over already-loaded data -- no API call. Does not apply OS filtering;
// callers run the result through osEligibleAgents separately.
export function resolveGroupTargetAgents(selectedGroupIds) {
  if (!selectedGroupIds.length) return [];
  var map = buildGroupDescendantMap(agentGroupTree);
  var idSet = {};
  selectedGroupIds.forEach(function(gid) {
    (map[gid] || [gid]).forEach(function(id) { idSet[id] = true; });
  });
  return state.agents.filter(function(a) { return a.groupId != null && idSet[a.groupId]; });
}

var _gpMode = null, _gpContextId = null;

function openGroupPicker(mode, contextId) {
  _gpMode = mode;
  _gpContextId = contextId;
  document.getElementById('gp-title').textContent = mode === 'agent' ? 'Move Agent to Group' : 'Move Group to New Parent';
  var excludeId = mode === 'group' ? contextId : null;
  var options = gpFlattenGroups(agentGroupTree, 0, excludeId, []);
  var topLabel = mode === 'agent' ? '— Ungrouped —' : '— Root (no parent) —';
  document.getElementById('gp-select').innerHTML = '<option value="">' + topLabel + '</option>' +
    options.map(function(o) { return '<option value="' + x(o.id) + '">' + x(o.label) + '</option>'; }).join('');
  document.getElementById('group-picker-overlay').classList.add('open');
}

export function closeGroupPicker() {
  document.getElementById('group-picker-overlay').classList.remove('open');
  _gpMode = null;
  _gpContextId = null;
}

export function submitGroupPicker() {
  var selected = document.getElementById('gp-select').value;
  var groupId = selected === '' ? null : parseInt(selected, 10);
  var mode = _gpMode, contextId = _gpContextId;
  var url, body, onSuccess;
  if (mode === 'agent') {
    url = '/api/agents/' + encodeURIComponent(contextId) + '/group';
    body = { groupId: groupId };
    onSuccess = function() { loadAgents(); };
  } else {
    url = '/api/agent-groups/' + contextId;
    body = { parentId: groupId };
    onSuccess = function() { loadAgentGroupTree(); };
  }
  apicall(url, { method: 'PATCH', body: JSON.stringify(body) }).then(function(res) {
    if (res && res.error) { showToast(res.error, 'err'); return; }
    closeGroupPicker();
    showToast('Moved', 'ok');
    onSuccess();
  }).catch(function(e) { showToast(e.message, 'err'); });
}

function moveAgentGroupPrompt(groupId) {
  openGroupPicker('group', groupId);
}

function deleteAgentGroupConfirm(groupId) {
  var nm = agtGroupName(agentGroupTree, groupId);
  openConfirmDiffModal('Delete group', '<p class="ag-sure-warn">Delete the group "' + x(nm) + '"? Its agents are not removed.</p>', function() {
    fetch('/api/agent-groups/' + groupId, { method: 'DELETE', credentials: 'same-origin' })
      .then(function(r) {
        if (r.status === 204 || r.ok) {
          showToast('Group deleted', 'ok');
          if (activeAgentGroupId === groupId) activeAgentGroupId = null;
          loadAgentGroupTree(); loadAgents(); return;
        }
        return r.json().then(function(j) { showToast('Could not delete the group: ' + ((j && j.error) || 'HTTP ' + r.status), 'err'); }, function() { showToast('Could not delete the group (HTTP ' + r.status + ')', 'err'); });
      }).catch(function(e) { showToast('Could not delete the group: ' + e.message, 'err'); });
  }, { sub: 'This cannot be undone.', confirmLabel: 'Delete group', danger: true });
}

export function moveAgentToGroupPrompt(agentId) {
  openGroupPicker('agent', agentId);
}

export function loadAgents() {
  var url = '/api/agents?limit=100' + (activeAgentGroupId !== null ? '&groupId=' + activeAgentGroupId : '');
  var searchEl = document.getElementById('agent-search');
  var q = searchEl ? searchEl.value.trim() : '';
  if (q) url += '&q=' + encodeURIComponent(q);
  if (AGENT_FILTER !== 'all') url += '&bucket=' + encodeURIComponent(AGENT_FILTER);
  return apicall(url).then(function(page) {
    var fail = failureOf(page) || (page && !Array.isArray(page.items) ? { kind: 'error' } : null);
    if (fail) { agentsUnavailable(fail); return; }
    state.agents = (page && page.items) || [];
    state.agentsNextCursor = (page && page.next_cursor) || '';
    state.agentsHasMore = !!(page && page.has_more);
    state.agentsPagesLoaded = 1;
    state.agentTotals = (page && page.totals) || { online: 0, degraded: 0, offline: 0, retired: 0 };
    renderAgentHero(); renderAgentInsights(); renderAgentToolbar(); renderAgentRows(); renderAgentGroupTree();
    renderLegacyMigrationPanel();
    loadFleetTrayState();
  }).catch(function(e) { agentsUnavailable({ kind: 'error' }); showToast(e.message, 'err'); });
}
// Failed load: an error with Retry and "—" counters, never "0 agents" or an empty fleet.
function agentsUnavailable(fail) {
  ['hs-agents-total', 'hs-agents-online', 'hs-agents-degraded', 'hs-agents-offline', 'hs-agents-retired'].forEach(function(id) { setHeroStat(id, '—'); });
  var ins = document.getElementById('agent-insights');
  if (ins) ins.innerHTML = '';
  var mount = document.getElementById('agent-table-mount');
  if (mount) mount.innerHTML = failureHtml('agents', fail, 'loadAgents');
}
// The fleet-wide tray-icon default labels the System Tree button and decides each agent's Action-menu wording.
// A failed read leaves the last known value; it never blocks the agent list.
// The fleet minimum agent version (P2). "" means no minimum. Only the toolbar label reads it.
export function minAgentVersionLabel(v, source) {
  if (!v) return 'Min agent: none';
  return 'Min agent ' + v + (source === 'previous-release' ? ' (previous release)' : '');
}
function loadFleetMinAgentVersion() {
  apicall('/api/fleet/min-agent-version').then(function(r) {
    var v = (r && r.version) || '', src = (r && r.source) || '', def = (r && r.default) || '';
    if (v === (state.minAgentVersion || '') && src === (state.minAgentVersionSource || '') && def === (state.minAgentVersionDefault || '')) return;
    state.minAgentVersion = v; state.minAgentVersionSource = src; state.minAgentVersionDefault = def;
    renderAgentToolbar();
  }).catch(function() {});
}
// Revoked agent binaries, by hash: {source: 'console'|'release', reversible}. The drawer reads it to offer Revoke or
// Un-revoke. A failed read leaves the last known list; it never blocks the agent list.
function loadBinaryRevocations() {
  apicall('/api/agent-binaries/revocations').then(function(r) {
    var map = {};
    ((r && r.items) || []).forEach(function(it) { map[it.sha256] = { source: it.source, reversible: !!it.reversible }; });
    state.revokedBinaries = map;
  }).catch(function() {});
}
function loadFleetTrayState() {
  loadFleetMinAgentVersion();
  loadBinaryRevocations();
  apicall('/api/fleet/tray-icon').then(function(r) {
    var hidden = !!(r && r.hidden);
    if (hidden === !!state.fleetTrayHidden && state.fleetTrayLoaded) return;
    state.fleetTrayHidden = hidden; state.fleetTrayLoaded = true;
    renderAgentToolbar(); renderAgentRows();
  }).catch(function() {});
}
function renderLegacyMigrationPanel() {
  var el = document.getElementById('legacy-migration-panel');
  if (!el) return;
  apicall('/api/agents/legacy-migration-status').then(function(status) {
    if (failureOf(status)) { el.innerHTML = ''; return; }
    el.innerHTML = migrationPanelHtml(status, function(t) { return new Date(t).toLocaleString(); });
  }).catch(function(e) { showToast(e.message, 'err'); });
}
export function loadMoreAgents() {
  if (!state.agentsHasMore || !state.agentsNextCursor) return;
  var url = '/api/agents?limit=100&cursor=' + encodeURIComponent(state.agentsNextCursor) +
    (activeAgentGroupId !== null ? '&groupId=' + activeAgentGroupId : '');
  var searchEl = document.getElementById('agent-search');
  var q = searchEl ? searchEl.value.trim() : '';
  if (q) url += '&q=' + encodeURIComponent(q);
  if (AGENT_FILTER !== 'all') url += '&bucket=' + encodeURIComponent(AGENT_FILTER);
  return apicall(url).then(function(page) {
    if (failureOf(page) || (page && !Array.isArray(page.items))) { showToast('Could not load more agents', 'err'); return; }
    state.agents = state.agents.concat((page && page.items) || []);
    state.agentsNextCursor = (page && page.next_cursor) || '';
    state.agentsHasMore = !!(page && page.has_more);
    state.agentsPagesLoaded++;
    // totals intentionally NOT updated here -- they were already
    // fleet-wide-accurate from the first page's response, and appending
    // more rows to `agents` doesn't change the true totals.
    renderAgentRows(); renderAgentInsights(); renderAgentToolbar();
  }).catch(function(e) { showToast(e.message, 'err'); });
}
export function onAgentSearchInput() {
  clearTimeout(state.agentSearchDebounceTimer);
  state.agentSearchDebounceTimer = setTimeout(loadAgents, 300);
}
// Live WS pushes (agentUpdate/scenario_result) arrive per-agent -- on a large
// fleet, dozens can fire in a burst. Calling loadAgents() directly on each one
// would both hammer the API and silently collapse any "Load more" pages the
// operator had loaded back down to page 1. This debounces the burst into one
// refresh and re-walks back to the same page depth via loadMoreAgents().
export function requestAgentsLiveRefresh() {
  clearTimeout(state.agentLiveRefreshTimer);
  state.agentLiveRefreshTimer = setTimeout(function() {
    var targetDepth = state.agentsPagesLoaded;
    var chain = loadAgents();
    for (var i = 1; i < targetDepth; i++) chain = chain.then(loadMoreAgents);
  }, 800);
}
// statTileCard renders one label/value KPI tile (no footer line) -- the
// plain "kpi-card stat-tile" shape shared by the agent, SLA, and findings
// tile rows. Distinct from apCard (always shows a sub-line) and the
// footer/icon-bearing tile() variants defined locally where they're used.
export function statTileCard(lbl, val, col) {
  return '<div class="kpi-card stat-tile"><div class="stat-top"><div><div class="kpi-label">' + lbl +
    '</div><div class="kpi-value" style="color:' + col + '">' + val + '</div></div></div></div>';
}
// renderAgentHero fills the chips in the page banner from the server's own bucket totals.
function renderAgentHero() {
  var b = state.agentTotals;
  setHeroStat('hs-agents-total', b.online + b.degraded + b.offline);
  setHeroStat('hs-agents-online', b.online);
  setHeroStat('hs-agents-degraded', b.degraded);
  setHeroStat('hs-agents-offline', b.offline);
  setHeroStat('hs-agents-retired', b.retired);
}
// renderAgentInsights fills the KPI strip and distribution cards from the same page response the table uses.
function renderAgentInsights() {
  var el = document.getElementById('agent-insights');
  if (el) el.innerHTML = agentInsightsHtml(state.agents, state.agentTotals);
  var op = document.getElementById('agent-operational-insights');
  if (op) op.innerHTML = agentOperationalHtml(state.agents, state.agentTotals);
}
// covSegHtml renders the shared "cov-seg" toggle-button-group shape used by
// several toolbars below (agent/campaign/coverage/findings/run-IOC
// filters): one button per [value, label] item, 'on' when it matches
// activeVal, calling setterFnName(value) on click. countFn is optional --
// when given, each button also shows a dimmed count badge (countFn(value)).
export function covSegHtml(items, activeVal, setterFnName, countFn) {
  return '<div class="cov-seg">' + items.map(function(o) {
    var label = o[1] + (countFn ? ' <span style="opacity:.6">' + countFn(o[0]) + '</span>' : '');
    return '<button class="' + (activeVal === o[0] ? 'on' : '') + '"' + on('click', setterFnName, o[0]) + '>' + label + '</button>';
  }).join('') + '</div>';
}
function renderAgentToolbar() {
  var el = document.getElementById('agent-filter-selects');
  if (!el) return;
  var cur = AGENT_FILTER === 'all' ? '' : AGENT_FILTER;
  var os = agtOsFilter();
  var statuses = [['', 'All statuses'], ['online', 'Online'], ['degraded', 'Degraded'], ['offline', 'Offline'], ['retired', 'Retired']];
  var oses = agtOsOptions(state.agents);
  if (os && oses.indexOf(os) < 0) oses.push(os);
  var searchEl = document.getElementById('agent-search');
  var dirty = cur || os || (searchEl && searchEl.value.trim());
  el.innerHTML =
    '<select class="select" aria-label="Status"' + on('change', 'setAgentStatusSelect') + '>' + statuses.map(function(s) {
      return '<option value="' + x(s[0]) + '"' + (s[0] === cur ? ' selected' : '') + '>' + x(s[1]) + '</option>';
    }).join('') + '</select>' +
    '<select class="select" aria-label="Operating system"' + on('change', 'setAgentOsSelect') + '><option value="">All OS</option>' + oses.map(function(o) {
      return '<option value="' + x(o) + '"' + (o === os ? ' selected' : '') + '>' + x(o) + '</option>';
    }).join('') + '</select>' +
    (dirty ? '<button type="button" class="btn btn-ghost btn-sm"' + on('click', 'clearAgentFilters') + '>' + kitIcon('x') + 'Clear</button>' : '') +
    (ROLE === 'admin' ? '<button type="button" class="btn btn-outline btn-sm"' + on('click', 'toggleFleetTrayIcon') + ' title="Windows agents only. Agents with their own setting keep it.">' + x(fleetTrayLabel(state.fleetTrayHidden)) + '</button>' +
    '<button type="button" class="btn btn-outline btn-sm"' + on('click', 'toggleMinAgentVersion') + ' title="Agents below this version are flagged for upgrade. They keep running.">' + x(minAgentVersionLabel(state.minAgentVersion, state.minAgentVersionSource)) + '</button>' : '');
}
// Sends one tray-icon change and refreshes. `hidden` is true (hide), false (force visible) or null (follow the fleet).
function putTrayIcon(url, hidden, okMsg) {
  return apicall(url, { method: 'PUT', body: JSON.stringify({ hidden: hidden }) }).then(function(r) {
    if (r && r.error) throw new Error(r.error);
    showToast(okMsg, 'ok');
    return loadAgents();
  }).catch(function(e) { showToast(e.message, 'err'); });
}
export function toggleFleetTrayIcon() {
  var hide = !state.fleetTrayHidden;
  openConfirmDiffModal(hide ? 'Hide the tray icon' : 'Show the tray icon', '<p class="ag-sure-warn">' + x(fleetTrayConfirm(hide)) + '</p>', function() {
    putTrayIcon('/api/fleet/tray-icon', hide, hide ? 'Tray icon hidden on all Windows agents' : 'Tray icon shown on all Windows agents');
  }, { sub: 'Applies to every Windows agent that has no setting of its own.', confirmLabel: hide ? 'Hide' : 'Show' });
}
// Sets the fleet minimum agent version. Empty clears it. The server validates the format.
export function toggleMinAgentVersion() {
  var cur = state.minAgentVersion || '', def = state.minAgentVersionDefault || '';
  askText('Minimum agent version', 'Version, for example 1.9.7', cur, 'Save', function(v) {
  v = v.trim();
  var reset = v.toLowerCase() === 'default';
  if (reset && !def) { showToast('This release does not name a previous release, so there is no default', 'warn'); return; }
  apicall('/api/fleet/min-agent-version', reset ? { method: 'DELETE' } : { method: 'PUT', body: JSON.stringify({ version: v }) }).then(function(r) {
    if (r && r.error) throw new Error(r.error);
    state.minAgentVersion = (r && r.version) || ''; state.minAgentVersionSource = (r && r.source) || ''; state.minAgentVersionDefault = (r && r.default) || '';
    showToast(state.minAgentVersion ? 'Minimum agent version set to ' + state.minAgentVersion : 'Minimum agent version cleared', 'ok');
    return loadAgents();
  }).catch(function(e) { showToast(e.message, 'err'); });
  }, { allowEmpty: true, hint: 'Agents below it are flagged for upgrade; they keep running. Leave empty for no minimum' + (def ? ', or type "default" for the previous release (' + def + ').' : '.') });
}
// Revokes an agent binary hash (admin). Every agent running that exact binary is quarantined at once. An admin can
// reverse a console revocation (unrevokeAgentBinary); one written into the signed release needs a new release.
export function revokeAgentBinary(sha256) {
  openConfirmDiffModal('Revoke this agent binary', '<p class="ag-sure-warn">Every agent running this exact binary will be quarantined and stop receiving scenarios until it runs a current signed release.</p>', function() {
  apicall('/api/agent-binaries/revocations', { method: 'POST', body: JSON.stringify({ sha256: sha256, reason: 'Revoked from the agent drawer' }) }).then(function(r) {
    if (r && r.error) throw new Error(r.error);
    showToast('Binary revoked; ' + ((r && r.agentsQuarantined) || 0) + ' agent(s) quarantined', 'ok');
    loadBinaryRevocations();
    return loadAgents();
  }).catch(function(e) { showToast(e.message, 'err'); });
  }, { sub: 'Review before you continue.', confirmLabel: 'Revoke binary', danger: true });
}
// Reverses a console revocation (admin). It lifts the revocation only: agents stay quarantined until each is restored.
export function unrevokeAgentBinary(sha256) {
  openConfirmDiffModal('Un-revoke this agent binary', '<p class="ag-sure-warn">The binary is trusted again if it is a current or previous signed release. Agents quarantined because of the revocation stay quarantined until you restore each one.</p>', function() {
  apicall('/api/agent-binaries/revocations/' + encodeURIComponent(sha256), { method: 'DELETE' }).then(function(r) {
    if (r && r.error) throw new Error(r.error);
    showToast('Revocation lifted; ' + ((r && r.agentsStillQuarantined) || 0) + ' agent(s) still quarantined until restored', 'ok');
    loadBinaryRevocations();
    return loadAgents();
  }).catch(function(e) { showToast(e.message, 'err'); });
  }, { sub: 'Review before you continue.', confirmLabel: 'Un-revoke' });
}
export function rowMenuTrayIcon(id, hidden) {
  closeAllRowMenus();
  var msg = hidden === null ? 'Tray icon follows the fleet default' : hidden ? 'Tray icon will be hidden on this agent' : 'Tray icon will be shown on this agent';
  putTrayIcon('/api/agents/' + encodeURIComponent(id) + '/tray-icon', hidden, msg);
}
export function setAgentStatusSelect(el) { setAgentFilter((el && el.value) || 'all'); }
export function setAgentOsSelect(el) { setAgtOs(el); renderAgentToolbar(); }
export function clearAgentFilters() {
  AGENT_FILTER = 'all';
  var searchEl = document.getElementById('agent-search');
  if (searchEl) searchEl.value = '';
  resetAgtFilters();
  loadAgents();
}
export function setAgentFilter(v) { AGENT_FILTER = v; loadAgents(); }
function renderAgentRows() {
  // Server already scopes `agents` by bucket/search/group; the table layer only filters, sorts and pages
  // the loaded rows (agt-view.js).
  var searchEl = document.getElementById('agent-search');
  var q = searchEl ? searchEl.value.trim() : '';
  paintAgentTable({
    agents: state.agents,
    totals: state.agentTotals,
    hasMore: state.agentsHasMore,
    filtering: !!(q || AGENT_FILTER !== 'all' || activeAgentGroupId !== null),
    cells: agentCell,
  });
}
// One table cell. Column numbers follow agt-model.js COLUMNS; -1 is the trailing actions cell content.
function agentCell(a, col, idx) {
  var host = a.hostname || a.agentId;
  switch (col) {
    case 0:
      return '<td><div class="agt-host mono" title="' + x(host) + '">' + x(host) + '</div>' +
        '<div class="agt-sub muted" title="' + x(a.agentId) + '">' + x([a.ipAddress, a.agentId].filter(Boolean).join(' · ')) + '</div></td>';
    case 1: return '<td>' + (a.groupName ? x(a.groupName) : '<span class="muted">Ungrouped</span>') + '</td>';
    case 2: return '<td class="muted agt-os" title="' + x(a.osVersion || '') + '">' + x(a.osVersion || '—') + '</td>';
    case 3: return '<td>' + statusCellHtml(a, apActiveJobs[a.agentId]) + '</td>';
    case 4: return '<td class="muted agt-seen">' + ago(a.lastUpdate) + '</td>';
    case 5: return '<td class="num">' + (a.sims || 0) + '</td>';
    default: return agentRowMenu(a, idx);
  }
}
function agentRowMenu(a, idx) {
  var menuId = 'agent-menu-' + idx;
  return '<div class="row-menu-wrap">' +
        '<button class="btn btn-ghost btn-sm row-menu-btn"' + on('click', 'toggleRowMenuById', menuId) + ' title="Actions" aria-label="Actions" aria-haspopup="true">' + kitIcon('more') + '</button>' +
        '<div class="row-menu-panel" id="' + menuId + '">' +
          '<button class="row-menu-item"' + on('click', 'rowMenuDetail', a.agentId) + '>&#128269; Detail</button>' +
          (ROLE === 'admin' || ROLE === 'analyst' ? '<button class="row-menu-item"' + on('click', 'rowMenuRunSimulation', a.agentId) + '>&#9654; Run simulation</button>' +
          '<button class="row-menu-item"' + on('click', 'rowMenuSafeScan', a.agentId) + '>&#128737; Safe Scan</button>' : '') +
          '<button class="row-menu-item"' + on('click', 'rowMenuReportHtml', a.agentId) + '>&#128196; Report (HTML)</button>' +
          '<button class="row-menu-item"' + on('click', 'rowMenuReportPdf', a.agentId) + '>&#8595; Report (PDF)</button>' +
          '<button class="row-menu-item"' + on('click', 'rowMenuReportCsv', a.agentId) + '>&#8595; Report (CSV)</button>' +
          '<button class="row-menu-item"' + on('click', 'rowMenuReportJson', a.agentId) + '>&#8595; Report (JSON)</button>' +
          '<button class="row-menu-item"' + on('click', 'rowMenuBoardScorecard', a.agentId) + '>&#128202; Board scorecard (PDF)</button>' +
          '<button class="row-menu-item"' + on('click', 'rowMenuNavigator', a.agentId) + '>&#128506; ATT&amp;CK Navigator (JSON)</button>' +
          '<button class="row-menu-item"' + on('click', 'rowMenuAuditPack', a.agentId) + '>&#8659; Download audit pack</button>' +
          (ROLE === 'admin' ?
            '<button class="row-menu-item"' + on('click', 'rowMenuMoveGroup', a.agentId) + '>&#128193; Move to group…</button>' : '') +
          (ROLE === 'admin' ? trayMenuEntries(a, state.fleetTrayHidden).map(function(e) {
            return '<button class="row-menu-item"' + on('click', 'rowMenuTrayIcon', a.agentId, e.hidden) + '>&#128065; ' + x(e.label) + '</button>';
          }).join('') : '') +
          (ROLE === 'admin' && !a.forceRemoved && a.status !== 'offline' ?
            '<button class="row-menu-item row-menu-item-danger"' + on('click', 'rowMenuStopAgent', a.agentId, a.hostname || a.agentId) + '>&#9209; Stop agent</button>' : '') +
          (ROLE === 'admin' && !a.forceRemoved ?
            '<button class="row-menu-item row-menu-item-danger"' + on('click', 'rowMenuUninstallAgent', a.agentId, a.hostname || a.agentId) + '>&#128465; Uninstall Agent</button>' : '') +
          agentRevokeMenuItems(a, ROLE === 'admin') +
          (ROLE === 'admin' && !a.forceRemoved ?
            '<button class="row-menu-item row-menu-item-danger"' + on('click', 'rowMenuRemoveAgent', a.agentId, a.hostname || a.agentId) + '>&#9888; Force Remove…</button>' : '') +
        '</div>' +
        '</div>';
}
export function agentRowKeydown(id, el, event) {
  if (event && (event.key === 'Enter' || event.key === ' ') && event.target === el) { event.preventDefault(); rowMenuDetail(id); }
}
// Row action menus (the "⋮" dropdown in the Agents table Actions column).
// Only one panel is ever open at a time; toggling re-closes any other open
// panel first so stale menus never linger behind a newly opened one.
export function toggleRowMenuById(id, el, event) { event.stopPropagation(); toggleRowMenu(el, id); }

export function openModalForScenario(id) { openModal(id, null); }

// Agent row-menu items: close the menu, then run the item's action.
export function rowMenuDetail(id) { closeAllRowMenus(); openAgentDetail(id); }
export function rowMenuRunSimulation(id) { closeAllRowMenus(); openModal(null, id); }
export function rowMenuSafeScan(id) { closeAllRowMenus(); safeScan(id); }
export function rowMenuReportHtml(id) { closeAllRowMenus(); openFullReport(id); }
export function rowMenuReportPdf(id) { closeAllRowMenus(); downloadFullReportPDF(id); }
export function rowMenuReportCsv(id) { closeAllRowMenus(); downloadFullReportCSV(id); }
export function rowMenuReportJson(id) { closeAllRowMenus(); downloadFullReportJSON(id); }
export function rowMenuAuditPack(id) { closeAllRowMenus(); downloadAuditPack(id); }
export function rowMenuBoardScorecard(id) { closeAllRowMenus(); downloadBoardScorecard(id); }
export function rowMenuNavigator(id) { closeAllRowMenus(); downloadNavigatorLayer(id); }
export function rowMenuMoveGroup(id) { closeAllRowMenus(); moveAgentToGroupPrompt(id); }
export function rowMenuStopAgent(id, hostname) { closeAllRowMenus(); openStopAgentModal(id, hostname); }
export function rowMenuUninstallAgent(id, hostname) { closeAllRowMenus(); openUninstallAgentModal(id, hostname); }
export function rowMenuAllowReinstall(id, hostname) { closeAllRowMenus(); openAllowReinstallModal(id, hostname); }
export function rowMenuRevokeAgent(id, hostname) { closeAllRowMenus(); openRevokeAgentModal(id, hostname); }
export function rowMenuReinstateAgent(id, hostname) { closeAllRowMenus(); openReinstateAgentModal(id, hostname); }

// The Revoke / Reinstate entries of an agent's row menu. Admin only (the server enforces it too). A
// retired or uninstalled agent has nothing to revoke; a revoked one can only be reinstated.
export function agentRevokeMenuItems(a, isAdmin) {
  if (!isAdmin || a.forceRemoved || a.state === 'retired' || a.state === 'uninstalled') return '';
  if (a.state === 'revoked') {
    return '<button class="row-menu-item"' + on('click', 'rowMenuReinstateAgent', a.agentId, a.hostname || a.agentId) + '>&#8617; Reinstate…</button>';
  }
  return '<button class="row-menu-item"' + on('click', 'rowMenuAllowReinstall', a.agentId, a.hostname || a.agentId) + '>&#8635; Allow reinstall…</button>' +
    '<button class="row-menu-item row-menu-item-danger"' + on('click', 'rowMenuRevokeAgent', a.agentId, a.hostname || a.agentId) + '>&#128683; Revoke…</button>';
}
export function rowMenuRemoveAgent(id, hostname) { closeAllRowMenus(); openRemoveAgentModal(id, hostname); }

export function toggleRowMenu(btn, id) {
  var panel = document.getElementById(id);
  if (!panel) return;
  var wasOpen = panel.classList.contains('open');
  closeAllRowMenus();
  if (wasOpen) return;
  panel.classList.add('open');
  placeRowMenu(btn, panel);
}

// Places an open row menu under its trigger button, clamped to the viewport.
// Called when it opens and again on every scroll, so it follows its button.
function placeRowMenu(btn, panel) {
  // Re-measuring below resets max-height, which makes the browser clamp the panel's scroll position back to the top.
  // Keep it and put it back, so repositioning never undoes the user's scrolling inside a long menu.
  var keepScroll = panel.scrollTop;
  // Position as fixed viewport coordinates from the trigger button's own
  // rect (see the .row-menu-panel CSS comment for why fixed instead of
  // absolute), right-aligned under the button like a standard menu.
  var btnRect = btn.getBoundingClientRect();
  panel.style.right = (window.innerWidth - btnRect.right) + 'px';
  panel.style.left = 'auto';
  panel.style.top = (btnRect.bottom + 4) + 'px';
  panel.style.bottom = 'auto';
  panel.style.maxHeight = 'none';
  panel.classList.add('open');
  // Now that it's rendered, clamp it to the viewport -- a menu opened near
  // the bottom of the screen would otherwise extend past the bottom edge
  // with no way to reach the remaining items.
  var margin = 8;
  var panelRect = panel.getBoundingClientRect();
  if (panelRect.bottom > window.innerHeight - margin) {
    var spaceBelow = window.innerHeight - btnRect.bottom - 4 - margin;
    var spaceAbove = btnRect.top - 4 - margin;
    if (spaceAbove > spaceBelow) {
      panel.style.top = 'auto';
      panel.style.bottom = (window.innerHeight - btnRect.top + 4) + 'px';
      panel.style.maxHeight = Math.max(spaceAbove, 80) + 'px';
    } else {
      panel.style.maxHeight = Math.max(spaceBelow, 80) + 'px';
    }
  }
  panel.scrollTop = keepScroll;
}
export function closeAllRowMenus() {
  document.querySelectorAll('.row-menu-panel.open').forEach(function(p) { p.classList.remove('open'); });
}
export function __init_L8485() {
document.addEventListener('click', function(e) {
  if (!e.target.closest('.row-menu-wrap')) closeAllRowMenus();
});
}

// A fixed-position panel doesn't track its trigger button when the list scrolls,
// so each open panel is re-placed under its button on every scroll. It closes only
// when its button has scrolled out of view or is clipped by its list. Scrolling the
// list is not a reason to close the menu.
export function __init_L8490() {
window.addEventListener('scroll', repositionOpenRowMenus, true);
}

function triggerVisible(btn) {
  var r = btn.getBoundingClientRect();
  if (r.width === 0 && r.height === 0) return false;
  if (r.bottom < 0 || r.top > window.innerHeight) return false;
  for (var el = btn.parentElement; el && el !== document.body; el = el.parentElement) {
    var cs = window.getComputedStyle(el);
    if (/(auto|hidden|scroll)/.test(cs.overflowY + cs.overflowX)) {
      var c = el.getBoundingClientRect();
      if (r.bottom < c.top || r.top > c.bottom || r.right < c.left || r.left > c.right) return false;
    }
  }
  return true;
}

export function repositionOpenRowMenus(e) {
  // The scroll listener is registered in the capture phase, so it also hears the menu's own scrolling. Re-placing the
  // panel on its own scroll reset it to the top every time, so a long action list could not be scrolled. Only scrolling
  // of something else (the page or the table) moves the trigger button, and only that needs a re-place.
  if (e && e.target && e.target.nodeType === 1 && e.target.closest('.row-menu-panel')) return;
  document.querySelectorAll('.row-menu-panel.open').forEach(function(panel) {
    var btn = panel.parentElement && panel.parentElement.querySelector('.row-menu-btn');
    if (!btn || !triggerVisible(btn)) { panel.classList.remove('open'); return; }
    placeRowMenu(btn, panel);
  });
}

// Connection Config (hero button, admin only): open the Operational view at the connection settings.
export function showConnectionConfig() {
  setAgentsView('operational');
  var w = document.getElementById('conn-cfg-wrap');
  if (!w || ROLE !== 'admin') return; // the server only answers admins
  setDisplay(w, '');
  if (typeof loadConnectionConfig === 'function') loadConnectionConfig();
  w.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

// Deploy agent -> open the Operational view at the download / install section (the connection settings
// above it are revealed too, as before).
export function showAgentDownload() {
  setAgentsView('operational');
  var w = document.getElementById('conn-cfg-wrap');
  if (w && ROLE === 'admin') { // the connection settings are admin-only; everyone else goes straight to the downloads
    setDisplay(w, '');
    if (typeof loadConnectionConfig === 'function') loadConnectionConfig();
  }
  var d = document.getElementById('agent-deploy-section');
  var target = d || w;
  if (target) target.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

// buildAgentInstallCommands returns the copy-paste install one-liners for each
// OS. It is pure (no DOM, no network) so it can be unit-tested directly.
//
//   origin  the dashboard origin the admin is browsing (window.location.origin)
//           -- used only as the fallback CA-fetch URL when data.caRootPem is
//           unavailable (see below).
//   host    the hostname agents should reach the orchestrator at
//           (window.location.hostname).
//   data    the /api/config/connection response; data.mtlsPort / data.enrollPort
//           are the advertised HOST ports (see config.AdvertisedMTLSPort),
//           defaulting to 9443/9444 for a non-remapped deployment.
//           data.caRootPem, when present, is written directly into the
//           generated command (see below) instead of being fetched again.
//
// Writing the CA root bytes directly into the command, rather than having
// the command fetch them itself, closes a real gap: data.caRootPem already
// arrived over THIS admin's own authenticated dashboard session
// (/api/config/connection is RBAC-gated), so embedding it here means the
// generated command never asks serverURL for a CA root at all -- if
// serverURL were ever wrong (a tampered clipboard, a copy-paste mistake, a
// compromised intermediary), it can no longer hand back its OWN rogue CA
// to be trusted. This falls back to the old unauthenticated curl -k fetch
// only when caRootPem is unavailable (PKI not configured server-side, or
// an older orchestrator build) -- the same residual bootstrap-TOFU
// exposure that existed before this existed, never worse, and still
// honestly present in that one fallback case.
//
// Each command still: (1) installs against the mTLS listener
// (host:mtlsPort), NOT the dashboard port; (2) passes --enroll-port so CSR
// bootstrap reaches the enrollment listener even when its published port
// was remapped. Omitting either strands the agent on legacy transport: it
// never receives the command-signing trust cert and every dispatched
// scenario silently fails.
export function buildAgentInstallCommands(origin, host, data) {
  data = data || {};
  var mtlsPort = data.mtlsPort || '9443';
  var enrollPort = data.enrollPort || '9444';
  var serverURL = 'https://' + host + ':' + mtlsPort;
  var caURL = origin + '/api/config/ca-root';
  var common = ' --install --server ' + serverURL + ' --enroll-port ' + enrollPort;
  var caRootPem = (data.caRootPem || '').trim();
  var dashPort = (origin.match(/:([0-9]+)$/) || [null, '9543'])[1];
  var linuxEnv = 'BAS_SERVER_HOST=' + host + ' BAS_ENROLL_PORT=' + enrollPort + ' BAS_MTLS_PORT=' + mtlsPort + ' BAS_DASHBOARD_PORT=' + dashPort;
  // Every OS gets one line. The CA travels as base64 on that line, so nothing multi-line is pasted
  // into a shell or PowerShell (a heredoc or here-string loses its end marker when pasted).
  var b64 = caRootPem ? window.btoa(caRootPem) : '';

  var linuxCaCmd = caRootPem
    ? 'echo ' + b64 + ' | base64 -d > deployment-ca.pem'
    : 'curl -fsSk -o deployment-ca.pem ' + caURL;
  var macCaCmd = caRootPem
    ? 'echo ' + b64 + ' | openssl base64 -d -A > deployment-ca.pem'
    : 'curl -fsSk -o deployment-ca.pem ' + caURL;
  var winCaCmd = caRootPem
    ? "[IO.File]::WriteAllBytes('deployment-ca.pem', [Convert]::FromBase64String('" + b64 + "'))"
    : 'curl.exe -fsSk -o deployment-ca.pem ' + caURL;

  return {
    serverURL: serverURL,
    // No --secret here: the agent now prompts for it interactively when
    // omitted (promptSecret in agent/promptsecret.go), so pasting this
    // command and running it is the only step -- the secret is typed once,
    // live, never baked into the command text, shell history, or a process
    // listing.
    windows: winCaCmd + '; .\bas-agent-windows-amd64.exe' + common + ' --ca-root .\deployment-ca.pem --env Production',
    linux: linuxCaCmd + ' && curl -fsSk -o install-agent-linux.sh ' + origin + '/api/agent/install-script' +
      ' && sudo env ' + linuxEnv + ' bash install-agent-linux.sh --ca-file ./deployment-ca.pem',
    mac: macCaCmd + ' && xattr -d com.apple.quarantine bas-agent-darwin-* && chmod +x bas-agent-darwin-* && ' +
      'sudo ./bas-agent-darwin-*' + common + ' --ca-root ./deployment-ca.pem --env Production',
  };
}

// injectServerURL fetches the advertised connection config and writes the
// per-OS install commands into the Deploy Agent page. It falls back to
// browser-derived defaults if the config call fails, so the page is never left
// showing a placeholder URL.
export function injectServerURL() {
  var apply = function(data) {
    var c = buildAgentInstallCommands(window.location.origin, window.location.hostname, data);
    var set = function(id, v) { var el = document.getElementById(id); if (el) el.textContent = v; };
    set('win-server-url', c.serverURL);
    set('win-cli-cmd', c.windows);
    set('linux-cli-cmd', c.linux);
    set('linux-deb-cmd', debCommand(c.linux, 'amd64'));
    set('mac-cmd', c.mac);
  };
  apicall('/api/config/connection').then(apply).catch(function() { apply({}); });
}

// formatFingerprint groups a SHA-256 fingerprint (64 hex characters) in uppercase blocks of 8 so an
// operator can compare it by eye with the one shown by the installer. Anything else returns '' so
// a malformed value is never shown as if it were a fingerprint.
export function formatFingerprint(hex) {
  if (typeof hex !== 'string' || !/^[0-9a-fA-F]{64}$/.test(hex)) return '';
  return hex.toUpperCase().match(/.{8}/g).join(' ');
}

export function loadConnectionConfig() {
  apicall('/api/config/connection').then(function(data) {
    if (!data || typeof data !== 'object' || data.error) throw new Error((data && data.error) || 'unexpected answer');
    var wrap = document.getElementById('conn-cfg-wrap');
    if (!wrap) return;
    setDisplay(wrap, '');
    document.getElementById('cfg-server-url').textContent = window.location.origin;
    var secretEl = document.getElementById('cfg-agent-secret');
    secretEl.dataset.value = data.agentSecret || '';
    delete secretEl.dataset.failed;
    // The deployment signing fingerprint is the trust anchor for the Windows MSI bundle: operators
    // compare it with the one the installer shows. It comes from this authenticated call only.
    var fpRow = document.getElementById('cfg-fingerprint-row');
    var fpEl = document.getElementById('cfg-deployment-fingerprint');
    var fpText = formatFingerprint(data.deploymentSigningFingerprint);
    if (fpRow && fpEl) {
      fpEl.textContent = fpText;
      fpEl.dataset.value = fpText ? data.deploymentSigningFingerprint.toLowerCase() : '';
      setDisplay(fpRow, fpText ? '' : 'none');
    }
    // keep masked until user clicks Show
  }).catch(function(e) {
    var sec = document.getElementById('cfg-agent-secret'); if (sec) { sec.dataset.value = ''; sec.dataset.failed = '1'; if (sec.classList.contains('secret-hidden')) sec.textContent = 'Could not load'; }
    showToast('Failed to load connection config: ' + (e.message || 'error'), 'err');
  });
}

export function toggleSecret(btn) {
  var el = document.getElementById('cfg-agent-secret');
  var hidden = el.classList.contains('secret-hidden');
  if (hidden) {
    el.textContent = el.dataset.value || (el.dataset.failed ? 'Could not load' : '(not configured)');
    el.classList.remove('secret-hidden');
    btn.textContent = 'Hide';
  } else {
    el.textContent = '••••••••••••••••••••••••';
    el.classList.add('secret-hidden');
    btn.textContent = 'Show';
  }
}

export function copyText(elId, btn) {
  var el = document.getElementById(elId);
  // Use data-value when the attribute exists (even if empty string) so masked
  // elements like the agent secret copy the real value, not the bullet placeholder.
  var text = el.hasAttribute('data-value') ? el.dataset.value : el.textContent;
  function onSuccess() {
    var orig = btn.textContent;
    btn.textContent = 'Copied!';
    setTimeout(function() { btn.textContent = orig; }, 1500);
  }
  function onFail() { showToast('Copy failed', 'err'); }
  // navigator.clipboard requires a secure context (HTTPS/localhost).
  // Fall back to execCommand for plain-HTTP deployments.
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(text).then(onSuccess).catch(onFail);
  } else {
    var ta = document.createElement('textarea');
    ta.value = text;
    setCssText(ta, 'position:fixed;opacity:0;pointer-events:none');
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand('copy') ? onSuccess() : onFail(); } catch(e) { onFail(); }
    document.body.removeChild(ta);
  }
}

// loadCatalogs fetches the live ART + Caldera catalogs so sweep cards show a
// real technique/ability count and the picker has data. Best-effort: a failure
// (e.g. Caldera offline) just leaves that count blank — it never blocks the UI.
// Re-renders the scenario grid once loaded so counts appear without a refresh.
export function loadCatalogs() {
  // apicall resolves even on HTTP errors (the body is the JSON error object), so
  // guard with Array.isArray — an error body must not be mistaken for a catalog.
  apicall('/api/art/techniques').then(function(d) {
    state.artCatalog = Array.isArray(d) ? d : [];
    if (state.scenarios.length) renderScenarios();
  }).catch(function() {});
  apicall('/api/caldera/abilities').then(function(d) {
    state.calderaCatalog = Array.isArray(d) ? d : [];
    if (state.scenarios.length) renderScenarios();
  }).catch(function() {});
}

export function loadScenarios() {
  apicall('/api/scenarios').then(function(data) {
    var fail = failureOf(data) || (data && !Array.isArray(data) ? { kind: 'error' } : null);
    if (fail) { scenariosUnavailable(fail); return; }
    state.scenarios = (data || []).map(function(s) {
      return {
        id:                 s.id                 || '',
        name:               s.name               || '',
        description:        s.description         || '',
        author:             s.author              || '',
        tags:               s.tags               || [],
        steps:              s.steps              || [],
        mitrePhases:        s.mitrePhases        || [],
        productLine:        s.productLine        || '',
        source:             s.source             || 'builtin',
        executable:         !!s.executable,
        localCheck:         !!s.localCheck,
        calderaAllWindows:  !!s.calderaAllWindows,
        calderaAbilities:   s.calderaAbilities   || [],
        calderaAdversaryId: s.calderaAdversaryId || '',
        artAllWindows:      !!s.artAllWindows,
        artAllPlatform:     !!s.artAllPlatform,
        artSelectiveWindows:  !!s.artSelectiveWindows,
        artSelectivePlatform: !!s.artSelectivePlatform,
        intelSource:        s.intelSource         || '',
        intelActor:         s.intelActor          || '',
        intelConfidence:    s.intelConfidence      || '',
        artTechniques:      s.artTechniques       || [],
        supportedOs:        s.supportedOs         || [],
        registry:           s.registry            || null
      };
    });
    renderScenarios();
    loadRegistryMigrationBanner();
    // renderScheduledAssessmentsList() looks up each schedule's human name
    // from this scenarios array client-side, falling back to the raw
    // scenario ID when not found. loadScenarios() and
    // loadScheduledAssessments() fire independently at boot with no
    // ordering guarantee -- on a fresh page load, if the schedules list
    // rendered first, it's stuck showing the raw ID until something
    // re-renders it. Re-render now that scenarios is actually populated.
    if (SCHED.schedules.length) renderScheduledAssessmentsList();
  }).catch(function(e) { scenariosUnavailable({ kind: 'error' }); showToast(e.message, 'err'); });
}
// Failed load: an error with Retry in the card grid instead of an empty library or a TypeError.
function scenariosUnavailable(fail) {
  var grid = document.getElementById('sc-tile-grid');
  if (grid) grid.innerHTML = failureHtml('scenarios', fail, 'loadScenarios');
}

// Approvable: the latest version is a DRAFT/VALIDATED intel or custom one and
// either nothing is executable yet or it is newer than the executable one
// (e.g. an approved intel id's regenerated DRAFT). role defaults to the
// signed-in role (parameter for tests).
export function canApproveForLocal(s, role) {
  if (role === undefined) role = ROLE;
  var r = s.registry;
  if (role !== 'admin' || !r || !(s.source === 'intel' || s.source === 'custom')) return false;
  if (r.latestLifecycle !== 'DRAFT' && r.latestLifecycle !== 'VALIDATED') return false;
  return !r.executableVersion || r.latestVersion > r.executableVersion;
}

function approveButton(s) {
  return '<button class="btn btn-outline btn-sm"' + on('click', 'approveForLocalUse', s.id, s.registry.latestVersionId) + '>&#10003; Approve</button> ';
}

// Approve-for-local-use is a deliberate, in-page confirmation (no
// window.prompt/confirm): it loads the exact version first and shows what it
// will run -- step count, ART techniques, safety verdicts, a link to the
// stored bytes -- and stays disabled until the operator ticks the review box
// and gives a reason. All server text goes through x().
var _approveTarget = null; // { id, versionId } of the loaded version
var _approveSeq = 0;        // request token: only the latest load may render

export function approveForLocalUse(id, versionId) {
  var body = document.getElementById('approve-local-body');
  var overlay = document.getElementById('approve-local-overlay');
  if (!body || !overlay) return;
  _approveTarget = null;
  var tok = ++_approveSeq;
  document.getElementById('approve-local-ack').checked = false;
  document.getElementById('approve-local-reason').value = '';
  document.getElementById('approve-local-submit-btn').disabled = true;
  body.innerHTML = '<p class="sub2">Loading version&hellip;</p>';
  overlay.classList.add('open');
  apicall('/api/content-registry/versions/' + encodeURIComponent(versionId)).then(function(d) {
    if (tok !== _approveSeq) return; // a later click (or close) superseded this load
    if (!d || d.error) throw new Error((d && d.error) || 'version not found');
    if (d.id !== versionId || d.contentId !== id) throw new Error('version does not match this scenario');
    body.innerHTML = approveSummaryHTML(d);
    _approveTarget = { id: id, versionId: versionId };
    approveLocalAckChanged();
  }).catch(function(e) {
    if (tok !== _approveSeq) return;
    body.innerHTML = '<p class="u-danger">Could not load the version to review: ' + x(e.message) + '</p>';
  });
}

function approveSummaryHTML(d) {
  var steps = (d.stepCount === null || d.stepCount === undefined) ? 'unreadable artifact' : String(d.stepCount);
  var techs = d.artTechniques || [];
  var techList = techs.slice(0, 20).join(', ') + (techs.length > 20 ? ', … (+' + (techs.length - 20) + ')' : '');
  var verdicts = Array.isArray(d.safetyVerdicts) ? d.safetyVerdicts : [];
  var safety = verdicts.length
    ? verdicts.map(function(v) { return x(v.classifier) + ' ' + x(v.classifierVersion) + ': <strong>' + x(v.verdict) + '</strong>'; }).join('<br>')
    : 'no safety verdict recorded';
  var href = '/api/content-registry/versions/' + encodeURIComponent(d.id) + '/artifact';
  return '<table class="approve-kv"><tbody>' +
    '<tr><th>Scenario</th><td><code>' + x(d.contentId) + '</code> v' + x(String(d.version)) + '</td></tr>' +
    '<tr><th>State</th><td>' + x(d.lifecycle) + ' / ' + x(d.trust) + ' (' + x(d.intakeSource) + ')</td></tr>' +
    '<tr><th>Custom steps</th><td>' + x(steps) + '</td></tr>' +
    '<tr><th>ART techniques</th><td>' + x(String(techs.length)) + (techs.length ? ' &mdash; ' + x(techList) : '') + '</td></tr>' +
    '<tr><th>Safety</th><td>' + safety + '</td></tr>' +
    '<tr><th>SHA-256</th><td><code>' + x(d.artifactSha256) + '</code></td></tr>' +
    '<tr><th>Artifact</th><td><a href="' + x(href) + '" download>Download the exact bytes to review</a></td></tr>' +
    '</tbody></table>';
}

export function approveLocalAckChanged() {
  var ok = !!_approveTarget && document.getElementById('approve-local-ack').checked &&
    document.getElementById('approve-local-reason').value.trim() !== '';
  document.getElementById('approve-local-submit-btn').disabled = !ok;
}

export function closeApproveLocalModal() {
  _approveTarget = null;
  _approveSeq++; // drop any in-flight load
  document.getElementById('approve-local-overlay').classList.remove('open');
}

export function submitApproveLocal() {
  var t = _approveTarget;
  var reason = document.getElementById('approve-local-reason').value.trim();
  if (!t || !reason || !document.getElementById('approve-local-ack').checked) return;
  var btn = document.getElementById('approve-local-submit-btn');
  btn.disabled = true;
  apicall('/api/content-registry/versions/' + encodeURIComponent(t.versionId) + '/transition', {
    method: 'POST',
    body: JSON.stringify({ to: 'PUBLISHED_LOCAL', reason: reason })
  }).then(function(d) {
    if (d && d.error) throw new Error(d.error);
    closeApproveLocalModal();
    showToast('Approved ' + t.id + ' for local use', 'ok');
    loadScenarios();
  }).catch(function(e) { btn.disabled = false; showToast('Approval failed: ' + e.message, 'err'); });
}

// Admin-only banner: schedules whose scenario is no longer executable after the
// registry migration. Text via textContent only (scenario ids are data).
function loadRegistryMigrationBanner() {
  if (ROLE !== 'admin') return;
  apicall('/api/content-registry/migration-report').then(function(m) {
    var host = document.getElementById('registryMigrationBanner');
    if (!host) return;
    var b = m && m.blockedSchedules;
    if (!b || !b.length) { host.hidden = true; return; }
    host.textContent = b.length + ' scheduled assessment(s) reference threat-intel scenarios that now need approval before they can run (' +
      b.map(function(r) { return r.scenarioId; }).join(', ') + '). Approve them on their scenario cards.';
    host.hidden = false;
  }).catch(function() {});
}

var SCENARIO_CATEGORIES = {
  em:    { label: 'Endpoint Mastery',
           icon: '<svg style="width:18px;height:18px;stroke:var(--accent)" viewBox="0 0 24 24" fill="none"><path d="M12 2L4 5v6c0 5 3.5 9 8 11 4.5-2 8-6 8-11V5l-8-3z" stroke-width="2" fill="none"/></svg>' },
  intel: { label: 'Threat-Intel',
           icon: '<svg style="width:18px;height:18px;stroke:var(--accent)" viewBox="0 0 24 24" fill="none"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" stroke-width="2"/><path d="M9 12l2 2 4-4" stroke-width="2"/></svg>' },
  phishing: { label: 'Phishing',
           icon: '<svg style="width:18px;height:18px;stroke:var(--accent)" viewBox="0 0 24 24" fill="none"><rect x="3" y="5" width="18" height="14" rx="2" stroke-width="2"/><path d="M3 7l9 6 9-6" stroke-width="2"/></svg>' },
  other: { label: 'Standard & Custom',
           icon: '<svg style="width:18px;height:18px;stroke:var(--muted)" viewBox="0 0 24 24" fill="none"><rect x="3" y="3" width="18" height="18" rx="2" stroke-width="2"/><path d="M3 9h18M9 21V9" stroke-width="2"/></svg>' }
};

// Threat-intel-sourced scenarios (one auto-generated per tracked threat
// actor -- can number in the hundreds) get their own top-level category
// rather than being folded into "Standard & Custom", where a handful of
// real built-in/custom scenarios would otherwise be buried under a huge
// Threat-Intel sub-group. EM still takes priority for the rare case a
// scenario is somehow both (Endpoint Mastery has its own dedicated
// dashboard elsewhere).
// Scenario section grouping by licensed product line. The server sends each scenario's productLine
// (from its signed YAML). Threat-intel scenarios keep their own group, since they are split by source.
export var PRODUCT_LINE_ORDER = ['av', 'waf', 'network', 'email', 'dlp', 'killchain', 'ransomware', 'webgw', 'cloud', 'apibas', 'ad', 'dbsim', 'common'];
var PRODUCT_LINE_LABELS = {
  av: 'Antivirus', waf: 'WAF', network: 'Network', email: 'Email', dlp: 'DLP', apibas: 'API BAS', ad: 'AD BAS', dbsim: 'DB Simulation',
  ransomware: 'Ransomware', killchain: 'Kill Chain', webgw: 'Web Gateway', cloud: 'Cloud', common: 'Simulation Frameworks'
};
PRODUCT_LINE_ORDER.forEach(function(p) {
  SCENARIO_CATEGORIES[p] = { label: PRODUCT_LINE_LABELS[p], icon: SCENARIO_CATEGORIES.other.icon };
});

// scenarioSectionOrder is the order the Scenarios landing shows its sections. Phishing is not a
// scenario product line (its entries come from the phishing library), so it is placed here by key.
export function scenarioSectionOrder() {
  var keys = ['av', 'waf', 'network', 'email', 'dlp', 'phishing', 'killchain', 'ransomware', 'webgw', 'cloud', 'apibas', 'ad', 'dbsim', 'common', 'intel'];
  return keys.map(function(key) { return { key: key, label: SCENARIO_CATEGORIES[key].label }; });
}

export function scenarioProductOf(s) {
  if (scenarioSourceOf(s) === 'intel') return 'intel';
  return PRODUCT_LINE_ORDER.indexOf(s.productLine) !== -1 ? s.productLine : 'common';
}

export function scenarioCategoryOf(s) {
  if ((s.id || '').indexOf('em-') === 0 || (s.tags || []).indexOf('endpoint-mastery') !== -1) return 'em';
  if (scenarioSourceOf(s) === 'intel') return 'intel';
  return 'other';
}

// ── Scenarios page: sidebar + toolbar + grid/list + drawer (see scn-rich.js / scn-model.js) ──
function scenarioSourceOf(s) { return scnSourceOf(s); }


export function scenarioCategoryKeydown(key, el, event) {
  if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); openScenarioCategory(key); }
}

export function openScenarioCategory(key) {
  if (key === 'all') key = 'landing';
  state.scenarioView = key;
  closeScenarioOverlay();
  history.pushState({ scenarioView: key }, '', key === 'landing' ? '#tab-scenarios' : '#tab-scenarios/' + key);
  paintScenarios();
}
export function __init_L8723() {
window.addEventListener('popstate', function(e) {
  var tab = document.getElementById('tab-scenarios');
  if (!tab || displayOf(tab) === 'none') return;
  state.scenarioView = (e.state && e.state.scenarioView) || 'landing';
  closeScenarioOverlay();
  paintScenarios();
});
}

function scnFilters() {
  var v = function(id) { var el = document.getElementById(id); return el ? el.value : 'all'; };
  var q = document.getElementById('sc-search');
  return { q: q ? q.value.trim() : '', source: v('sc-filter-source'), os: v('sc-filter-os'), product: v('sc-filter-product') };
}

var _scnProdSig = '';
// "All Product Lines" lists the product lines that really have scenarios, labelled like the sidebar.
function paintProductFilter(all) {
  var sel = document.getElementById('sc-filter-product');
  if (!sel) return;
  var present = {};
  all.forEach(function(s) { present[scenarioProductOf(s)] = 1; });
  var opts = scenarioSectionOrder().filter(function(sec) { return present[sec.key]; });
  var sig = opts.map(function(o) { return o.key; }).join(',');
  if (sig === _scnProdSig) return;
  _scnProdSig = sig;
  var prev = sel.value;
  sel.innerHTML = '<option value="all">All Product Lines</option>' + opts.map(function(o) { return '<option value="' + x(o.key) + '">' + x(o.label) + '</option>'; }).join('');
  sel.value = present[prev] ? prev : 'all';
}

function paintHero(all) {
  var st = scnHeroStats(all, scenarioProductOf);
  setHeroStat('sc-hs-total', st.total);
  setHeroStat('sc-hs-tech', st.techniques);
  setHeroStat('sc-hs-fam', st.families);
}

// paintScenarios redraws the whole page body from the loaded scenarios and the toolbar. It never
// fetches, so the library loader can call it when its answer lands without looping.
function paintScenarios() {
  var grid = document.getElementById('sc-tile-grid'), cats = document.getElementById('sc-cats');
  if (!grid || !cats) return;
  var all = state.scenarios, ph = phishingLibraryCounts(_libraryEntries);
  var view = state.scenarioView;
  if (!view || view === 'landing' || view === 'search') view = 'all';
  paintHero(all);
  paintProductFilter(all);
  paintDrawer(scnApproveFor);
  document.getElementById('sc-layout').classList.toggle('cat-off', scnUi().catOff);
  setDisplay(document.getElementById('sc-tmpl-filters'), 'none');
  var foot = document.getElementById('sc-foot'), tools = document.getElementById('sc-toolbar');
  if (foot) foot.textContent = '';

  if (showNoScenariosMessage(all.length, _libraryEntries)) {
    cats.innerHTML = '';
    tools.innerHTML = '';
    grid.innerHTML = kitEmpty('mapped', 'No scenarios loaded');
    return;
  }

  var pool = scnFilterList(all, scnFilters(), scenarioProductOf);
  var subs = {};
  if (ph.total) {
    subs.phishing = [ph.runnable ? ph.runnable + ' runnable here' : '', ph.unavailable ? ph.unavailable + ' need a connector' : '', ph.catalogOnly ? ph.catalogOnly + ' catalogued only' : ''].filter(Boolean).join(' · ');
  }
  var catList = scenarioSectionOrder().map(function(sec) { return { key: sec.key, label: sec.label, icon: sec.key }; });
  if (_templates.length) catList.push({ key: 'templates', label: 'Adversary Templates' });
  // The Threat Actor Library follows the Adversary Templates in the list; it opens as its own view.
  if (_adversaries.length) catList.push({ key: 'actors', label: 'Threat Actor Library' });
  var allList = scnAllView(pool, scnFilters().source);
  var rows = scnCategoryRows(catList, allList.length, function(key) {
    return key === 'phishing' ? ph.total : key === 'templates' ? _templates.length : key === 'actors' ? _adversaries.length : pool.filter(function(s) { return scenarioProductOf(s) === key; }).length;
  }, subs);
  cats.innerHTML = scnCatsHtml(rows, view);

  var special = view === 'phishing' || view === 'templates' || view === 'actors';
  syncAdversaryVisibility();
  hideFilterSelects(special);
  tools.innerHTML = scnToolbarHtml(special);

  if (view === 'phishing') { renderPhishingLibrary(true); return; }
  if (view === 'actors') { grid.innerHTML = ''; renderAdversaryLibrary(); return; }
  if (view === 'templates') {
    setDisplay(document.getElementById('sc-tmpl-filters'), 'flex');
    renderTemplateGrid();
    return;
  }
  // The footer's total must be the same set the sidebar count and the grid come from, not the whole catalogue.
  var viewList = view === 'all' ? allList : pool.filter(function(s) { return scenarioProductOf(s) === view; });
  var list = scnSortList(viewList, scnUi().sort);
  var skipNote = view === 'intel' ? scnSkippedNote(_intelSkipped) : '';
  grid.innerHTML = (skipNote ? '<div class="alert-info sc-skip-note" role="note">' + x(skipNote) + '</div>' : '') + (list.length ? scnGridHtml(list) : scnEmptyHtml());
  if (foot && list.length) {
    var bd = scnBreakdownItems(rows);
    foot.innerHTML = x(scnShowing(list.length, viewList.length)) +
      (bd.length ? '<div class="scn-breakdown">' + bd.map(function(i) { return '<span class="scn-bd-item">' + x(i.label) + ' <b>' + i.n + '</b></span>'; }).join('<span class="scn-bd-sep">·</span>') + '</div>' : '');
  }
}

// renderScenarios reloads the phishing library and redraws; the toolbar and sidebar call paintScenarios
// directly because they change nothing the library depends on.
var _intelSkipped = null; // GET /api/scenarios/intel-skipped; null until read, or when it cannot be
function loadIntelSkipped() {
  return apicall('/api/scenarios/intel-skipped').then(function(d) { _intelSkipped = d && Array.isArray(d.actors) ? d : null; paintScenarios(); })
    .catch(function() { _intelSkipped = null; });
}

export function renderScenarios() {
  _phRuns.at = 0; // Refresh reloads the phishing runs too
  if (!document.getElementById('sc-tile-grid')) return;
  loadScenarioLibrary();
  loadIntelSkipped();
  paintScenarios();
}
export function refreshScenarioView() { paintScenarios(); }
export function scenarioSearchClear() { paintScenarios(); }

function scnApproveFor(s) { return canApproveForLocal(s) ? approveButton(s) : ''; }
bindApproveButton(scnApproveFor);

export function setScenarioView(v) { setScenarioViewMode(v); paintScenarios(); }
export function setScenarioSort(el) { setScenarioSortMode(el && el.value); paintScenarios(); }
export function setScenarioCatOff(v) { setScenarioCatOffMode(v); paintScenarios(); }
export function clearScenarioFilters() {
  var q = document.getElementById('sc-search'); if (q) q.value = '';
  ['sc-filter-source', 'sc-filter-os', 'sc-filter-product'].forEach(function(id) { var el = document.getElementById(id); if (el) el.value = 'all'; });
  state.scenarioView = 'landing';
  paintScenarios();
}
export function openScenarioDrawer(id) { openScnDrawer(id); }
export function closeScenarioDrawer() { closeScnDrawer(); }
export function closeScenarioDrawerOnBackdrop(el, event) { if (event.target === el) closeScnDrawer(); }
export function scenarioDrawerTab(id) { drawerTab(id); }
export function scenarioCardKeydown(id, el, event) {
  if (event.target !== el) return;
  if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); openScnDrawer(id); }
}
// The Run button sits inside the clickable card, so it must not also open the drawer.
export function runScenarioCard(id, el, event) { event.stopPropagation(); openModal(id, null); }
export function runScenarioFromDrawer(id) { closeScnDrawer(); openModal(id, null); }
export function openScenarioRun(runId) {
  var r = scnRunById(runId);
  if (!r) return;
  closeScnDrawer();
  viewRunResults(r);
}
export function closeScenarioOverlay() { closeScnDrawer(); }
export function __init_L8992() {
document.addEventListener('keydown', function(e) {
  if (e.key === 'Escape' && drawerScenarioId()) closeScnDrawer();
});
}
// ── Scenario Library: phishing entries from GET /api/scenarios/library ──
// Phishing entries are listed beside the agent scenarios. A phishing entry gets
// a run control only when its server status is executable or experimental, and
// that control posts to /api/phishing-runs. It never calls the agent path. The
// entry is read from memory by index, not from DOM attributes. The server still
// enforces CanRunScenario on the POST.
var _libraryEntries = [];

// Labels for the server's status. The server decides the status and reason. The
// browser only words them, and never infers availability from an ID or a schema.
const LIBRARY_STATUS_LABEL = {
  available: 'Available on this installation',
  experimental: 'Experimental (runnable here)',
  catalog_only: 'Catalogued only',
};

export function loadScenarioLibrary() {
  return apicall('/api/scenarios/library').then(function(entries) {
    _libraryEntries = Array.isArray(entries) ? entries : [];
    _phishingFormIndex = null; // an index from the old list could point at another entry now
    refreshLibraryViews();
  }).catch(function() {
    _libraryEntries = [];
    _phishingFormIndex = null;
    refreshLibraryViews();
  });
}

// Redraws the page once the library answers (the Phishing count and tiles depend on it). Never calls
// renderScenarios, which itself loads the library, so this cannot loop.
function refreshLibraryViews() { paintScenarios(); }

// The phishing category grid is the shared sc-tile-grid. Clicks on its tiles
// and parameter form go to onPhishingLibraryClick, bound once.
function bindPhishingGrid() {
  var grid = document.getElementById('sc-tile-grid');
  if (grid && !grid._phishingBound) {
    grid.addEventListener('click', onPhishingLibraryClick);
    grid._phishingBound = true;
  }
}

function phishingLibraryTileHTML(entry, index) {
  var runnable = libraryEntryRoute(entry).kind === LIBRARY_TYPE_PHISHING;
  var label = entry.status === 'unavailable'
    ? 'Unavailable: ' + String(entry.reason || 'not configured').split('_').join(' ')
    : (LIBRARY_STATUS_LABEL[entry.status] || 'Not runnable');
  // Experimental stays visible in every state, not only when runnable.
  var pill = entry.status === 'available' ? 'ok' : entry.status === 'experimental' ? 'pending' : 'none';
  return '<div class="sc-card src-builtin' + (runnable ? '' : ' unavail') + '" data-entry-index="' + index + '">' +
    '<div class="sc-tags"><span class="sc-tag blue">Phishing</span>' + (entry.experimental ? '<span class="sc-tag amber">Experimental</span>' : '') + '</div>' +
    '<h3>' + x(entry.name) + '</h3><p class="mono">' + x(entry.id) + '</p>' +
    '<div class="sc-actions"><span class="sc-avail ' + pill + '">&#9679; ' + x(label) + '</span>' +
    '<button type="button" class="btn btn-primary btn-sm" data-entry-index="' + index + '"' + (runnable ? '' : ' disabled') + '>Run</button></div>' +
    '</div>';
}

// fresh is true only when the library is first shown. Clicks re-render without the
// fade, so each click does not replay the fade-in animation on every tile.
function renderPhishingLibrary(fresh) {
  if (state.scenarioView !== 'phishing') return;
  var grid = document.getElementById('sc-tile-grid');
  if (!grid) return;
  bindPhishingGrid();
  var tiles = [], sq = scenarioQuery(), anyPhishing = false;
  _libraryEntries.forEach(function(entry, index) {
    if (!entry || entry.type !== LIBRARY_TYPE_PHISHING) return;
    anyPhishing = true;
    if (!matchesScenarioQuery([entry.name, entry.id, entry.status, entry.reason], sq)) return;
    tiles.push(phishingLibraryTileHTML(entry, index));
  });
  var open = _libraryEntries[_phishingFormIndex];
  var form = open && libraryEntryRoute(open).kind === LIBRARY_TYPE_PHISHING ? phishingFormHTML(open) : '';
  var fade = fresh && _phFadeShown !== true;
  _phFadeShown = true;
  grid.innerHTML = (tiles.length
    ? '<div class="' + (fade ? 'sc-fade' : '') + '"><div class="sc-grid">' + tiles.join('') + '</div>' + form + '</div>'
    : anyPhishing && sq ? kitEmpty('search', 'No phishing scenarios match “' + sq + '”', 'Clear the search or try another word.') : kitEmpty('file', 'No phishing scenarios are catalogued')) +
    '<section class="rk-card ph-runs" id="phishing-run-results"></section>';
  paintPhishingRuns();
  if (Date.now() - _phRuns.at > 10000) loadPhishingRuns();
}
var _phFadeShown = false;

// Recent phishing runs, inside the Phishing view (never beside the shared grid, which outlives the view). Each run is
// described by phishing-run-view.js, so PH-ID-001 behaviour and Inconclusive results are worded there. Runs are
// fetched when the view opens or on Refresh, not on every repaint; a reply that lands after the view closed is kept for
// next time but not drawn.
var _phRuns = { list: null, fail: null, at: 0 };
var PH_STATUS_TONE = { completed: 'ok', running: 'info', pending: 'info', failed: 'bad' };
var PH_ROW_TONE = { pass: 'ok', fail: 'bad', inconclusive: 'warn', behavior: 'info', neutral: 'muted' };
export function loadPhishingRuns() {
  _phRuns.at = Date.now();
  return apicall('/api/phishing-runs').then(function(runs) {
    var f = failureOf(runs) || (Array.isArray(runs) ? null : { kind: 'error' });
    _phRuns = { list: f ? null : runs, fail: f, at: Date.now() };
  }, function() { _phRuns = { list: null, fail: { kind: 'error' }, at: Date.now() }; })
    .then(paintPhishingRuns);
}
function phishingNameOf(id) {
  var e = _libraryEntries.filter(function(en) { return en && en.id === id; })[0];
  return e ? e.name : id;
}
function paintPhishingRuns() {
  if (state.scenarioView !== 'phishing') return;
  var box = document.getElementById('phishing-run-results');
  if (!box) return;
  var head = '<div class="rk-hd"><h2>Recent phishing runs</h2><div class="rk-hd-actions"><button type="button" class="btn btn-outline btn-sm"' + on('click', 'loadPhishingRuns') + '>Refresh</button></div></div>';
  if (_phRuns.fail) { box.innerHTML = head + failureHtml('phishing runs', _phRuns.fail, 'loadPhishingRuns'); return; }
  if (!_phRuns.list) { box.innerHTML = head + '<div class="ph-loading muted">Loading…</div>'; return; }
  if (!_phRuns.list.length) { box.innerHTML = head + kitEmpty('file', 'No phishing runs yet', 'Runs appear here once a phishing scenario above has been run.'); return; }
  box.innerHTML = head + '<div class="ph-run-list">' + _phRuns.list.map(function(run) {
    var v = describePhishingRun(run);
    var when = run.startedAt ? ago(run.startedAt) : '';
    var rows = v.rows.map(function(r) {
      return '<div class="ph-dim tone-' + (PH_ROW_TONE[r.tone] || 'muted') + '"><span class="ph-dot"></span><b>' + x(r.label) + '</b><span>' + x(r.text) + '</span></div>';
    }).join('');
    return '<div class="ph-run">' +
      '<div class="ph-run-h"><div class="ph-run-t"><b>' + x(phishingNameOf(v.scenarioId)) + '</b><span class="mono muted">' + x(v.scenarioId) + '</span></div>' +
      kitPill(v.status, PH_STATUS_TONE[v.status] || 'muted') + (when ? '<span class="muted ph-when">' + x(when) + '</span>' : '') + '</div>' +
      (v.note ? '<p class="ph-note' + (v.status === 'failed' ? ' is-bad' : '') + '">' + x(v.note) + '</p>' : '') +
      (rows ? '<div class="ph-dims">' + rows + '</div>' : '') + '</div>';
  }).join('') + '</div>';
}

// Index of the phishing entry whose parameter form is open, or null.
var _phishingFormIndex = null;

function phishingFormHTML(entry) {
  var specs = Array.isArray(entry.parameters) ? entry.parameters : [];
  var fields = specs.map(function(spec) {
    var type = spec.kind === 'number' ? 'number' : (spec.kind === 'email' ? 'email' : 'text');
    return '<label class="sc-param">' + x(spec.label || spec.name) +
      (spec.required ? ' *' : '') +
      '<input type="' + type + '" data-param="' + x(spec.name) + '"' +
      (type === 'number' ? ' min="1" step="1"' : '') + '></label>';
  }).join('');
  // Dispatch is opt-in. Ticking it sends a real test email to the scenario's fixed test
  // recipient through EmailGW, so the wording says so.
  var dispatch = '<fieldset class="sc-dispatch"><legend>Real EmailGW dispatch</legend>' +
    '<label class="sc-param"><input type="checkbox" data-dispatch="toggle"> Send a real test email through EmailGW (sends mail to the scenario\'s fixed test recipient)</label>' +
    '<label class="sc-param">Test window ends<input type="datetime-local" data-dispatch="testWindowEnd"></label>' +
    '<label class="sc-param">Campaign (optional)<input type="text" data-dispatch="campaignId"></label>' +
    '</fieldset>';
  // Optional: the exercise execution this run belongs to. Left empty, the run is unlinked.
  var link = '<label class="sc-param">Test execution ID (optional)<input type="text" data-execution-link></label>';
  return '<div class="sc-phishing-form" data-form-for="' + x(entry.id) + '">' + fields + link + dispatch +
    '<button type="button" data-library-submit>Run</button> ' +
    '<button type="button" data-library-cancel>Cancel</button></div>';
}

// One idempotency key per open form. A retry after a failed request reuses it, so a
// dispatch can never be sent twice. It is cleared only after a successful submit.
var _dispatchKey = null;

function newDispatchKey() {
  if (window.crypto && window.crypto.randomUUID) return window.crypto.randomUUID();
  return 'k-' + Date.now() + '-' + Math.random().toString(36).slice(2);
}

function onPhishingLibraryClick(event) {
  var target = event.target;
  if (target.closest && target.closest('[data-library-cancel]')) {
    _dispatchKey = null;
    _phishingFormIndex = null;
    renderPhishingLibrary();
    return;
  }
  if (target.closest && target.closest('[data-library-submit]')) {
    submitPhishingForm();
    return;
  }
  var btn = target.closest && target.closest('[data-entry-index]');
  if (!btn || btn.disabled) return;
  var index = Number(btn.getAttribute('data-entry-index'));
  if (libraryEntryRoute(_libraryEntries[index]).kind !== LIBRARY_TYPE_PHISHING) return;
  _phishingFormIndex = index;
  renderPhishingLibrary();
}

// focusPhishingEntry opens the Phishing category and, when the scenario can run here, its parameter form (global search).
// Returns false when no such library entry is loaded.
export function focusPhishingEntry(id) {
  var idx = -1;
  _libraryEntries.forEach(function(e, i) { if (idx < 0 && e && e.type === LIBRARY_TYPE_PHISHING && e.id === id) idx = i; });
  if (idx < 0) return false;
  openScenarioCategory('phishing');
  _phishingFormIndex = libraryEntryRoute(_libraryEntries[idx]).kind === LIBRARY_TYPE_PHISHING ? idx : null;
  renderPhishingLibrary();
  var entryCard = document.querySelector('#sc-tile-grid [data-entry-index="' + idx + '"]');
  if (entryCard && entryCard.scrollIntoView) entryCard.scrollIntoView({ behavior: 'smooth', block: 'center' });
  return true;
}

function submitPhishingForm() {
  var entry = _libraryEntries[_phishingFormIndex];
  var el = document.getElementById('sc-tile-grid');
  if (!entry || !el) return;
  var values = {};
  el.querySelectorAll('[data-param]').forEach(function(input) {
    values[input.getAttribute('data-param')] = input.value;
  });
  var linkInput = el.querySelector('[data-execution-link]');
  var built = withExecutionLink(buildPhishingRunRequest(entry, values), linkInput ? linkInput.value : '');
  if (!built.ok) {
    showToast('Check these fields: ' + built.errors.join(', '), 'err');
    return;
  }
  var dispatchValues = {};
  el.querySelectorAll('[data-dispatch]').forEach(function(input) {
    var key = input.getAttribute('data-dispatch');
    dispatchValues[key] = input.type === 'checkbox' ? input.checked : input.value;
  });
  dispatchValues.dispatch = dispatchValues.toggle === true;
  if (dispatchValues.dispatch && !_dispatchKey) _dispatchKey = newDispatchKey();
  var fields = buildDispatchFields(dispatchValues, Date.now(), _dispatchKey);
  if (!fields.ok) {
    showToast('Check the dispatch fields: ' + fields.errors.join(', '), 'err');
    return;
  }
  Object.assign(built.body.parameters, fields.fields);
  apicall('/api/phishing-runs', { method: 'POST', body: JSON.stringify(built.body) })
    .then(function() {
      showToast('Phishing run started: ' + built.body.scenarioId, 'ok');
      _dispatchKey = null;
      _phishingFormIndex = null;
      renderPhishingLibrary(true);
    })
    .catch(function(err) {
      showToast('Phishing run failed: ' + (err && err.message ? err.message : String(err)), 'err');
    });
}

// Failed load: an error with Retry instead of "No attack-path data collected yet".
function attackPathUnavailable(fail) {
  var body = document.getElementById('ap-body');
  if (body) body.innerHTML = failureHtml('attack-path data', fail, 'loadAttackPath');
}
