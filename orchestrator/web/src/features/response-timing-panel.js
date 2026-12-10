// Response timing panel (agentic BAS 4.2). Builds the DOM with createElement and textContent only: every value comes from
// the server, and none of it is written as HTML. The model (response-timing-model.js) decides the text and tones.
import { apicall } from '../core/api.js';
import { timingRows, summaryLine, slaFormValues, parseSlaForm } from './response-timing-model.js';
import { ROLE } from './shell.js';

var TONE_COLOR = { ok: '#2e7d32', bad: '#c62828', warn: '#b26a00', muted: '#6b6b6b' };

function node(tag, text, css) {
  var n = document.createElement(tag);
  if (text != null) n.textContent = text;
  if (css) n.style.cssText = css;
  return n;
}

function field(label, value) {
  var wrap = node('div', null, 'min-width:0');
  wrap.appendChild(node('div', label, 'font-size:0.62rem;text-transform:uppercase;letter-spacing:.06em;color:var(--muted)'));
  wrap.appendChild(node('div', value, 'font-size:0.8rem;word-break:break-word'));
  return wrap;
}

// renderResponseTimingPanel replaces the host's content with one card per stage.
export function renderResponseTimingPanel(host, report, opts) {
  if (!host) return;
  opts = opts || {};
  while (host.firstChild) host.removeChild(host.firstChild);
  var panel = node('div', null, 'background:var(--elevated);border:1px solid var(--border);border-radius:4px;padding:0.6rem 0.75rem;margin-bottom:0.75rem');
  panel.appendChild(node('div', 'Response timing (simulation)', 'font-size:0.6rem;font-weight:700;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);margin-bottom:0.3rem'));
  panel.appendChild(node('div', summaryLine(report), 'font-size:0.8rem;margin-bottom:0.5rem'));
  var grid = node('div', null, 'display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:0.6rem');
  timingRows(report).forEach(function(r) {
    var card = node('div', null, 'border:1px solid var(--border);border-radius:4px;padding:0.5rem 0.6rem');
    card.appendChild(node('div', r.label, 'font-weight:600;font-size:0.8rem'));
    card.appendChild(node('div', r.statusText, 'font-size:0.75rem;font-weight:600;color:' + (TONE_COLOR[r.tone] || TONE_COLOR.muted) + ';margin:0.15rem 0 0.4rem'));
    var fields = node('div', null, 'display:grid;grid-template-columns:1fr 1fr;gap:0.4rem');
    fields.appendChild(field('Occurred (UTC)', r.atText));
    fields.appendChild(field('Elapsed', r.elapsedText));
    fields.appendChild(field('SLA', r.slaText));
    fields.appendChild(field('Evidence', r.evidenceText));
    card.appendChild(fields);
    if (r.stepClockText) card.appendChild(node('div', r.stepClockText, 'font-size:0.72rem;color:var(--muted);margin-top:0.4rem'));
    if (r.reasonText) card.appendChild(node('div', r.reasonText, 'font-size:0.72rem;color:var(--muted);margin-top:0.3rem'));
    grid.appendChild(card);
  });
  panel.appendChild(grid);
  panel.appendChild(node('div', 'Simulation output about this run only. Stages without verified evidence are not measured, and are never counted as passes.', 'font-size:0.68rem;color:var(--muted);margin-top:0.5rem'));
  if (ROLE === 'admin') panel.appendChild(slaForm(report, opts));
  host.appendChild(panel);
}

// slaForm is the admin control for the three limits. It is shown only to admins; the server enforces that too.
function slaForm(report, opts) {
  var box = node('div', null, 'border-top:1px solid var(--border);margin-top:0.6rem;padding-top:0.5rem');
  box.appendChild(node('div', report && report.slaConfigured ? 'Limits: configured for this installation' : 'Limits: product defaults (not configured yet)', 'font-size:0.7rem;color:var(--muted);margin-bottom:0.3rem'));
  var values = slaFormValues(report && report.sla ? { detectionMs: report.sla.detectionMs, responseMs: report.sla.responseMs, containmentMs: report.sla.containmentMs } : null);
  var inputs = {};
  var row = node('div', null, 'display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:0.5rem');
  [['detection', 'Detection (minutes)'], ['response', 'Automated response (minutes)'], ['containment', 'Containment (minutes)']].forEach(function(f) {
    var label = node('label', f[1], 'font-size:0.7rem;display:flex;flex-direction:column;gap:0.2rem');
    var input = document.createElement('input');
    input.type = 'number'; input.min = '1'; input.max = '1440'; input.step = '1';
    input.value = values[f[0]];
    inputs[f[0]] = input;
    label.appendChild(input);
    row.appendChild(label);
  });
  box.appendChild(row);
  var status = node('div', '', 'font-size:0.72rem;margin-top:0.35rem');
  var btn = node('button', 'Save limits', 'margin-top:0.4rem');
  btn.type = 'button';
  btn.className = 'btn btn-primary btn-sm';
  btn.addEventListener('click', function() {
    var parsed = parseSlaForm({ detection: inputs.detection.value, response: inputs.response.value, containment: inputs.containment.value });
    if (parsed.error) { status.textContent = parsed.error; return; }
    status.textContent = 'Saving...';
    apicall('/api/fleet/response-timing-sla', { method: 'PUT', body: JSON.stringify(parsed.body) }).then(function(r) {
      if (r && r.error) { status.textContent = r.error; return; }
      status.textContent = 'Saved.';
      if (opts.onSaved) opts.onSaved();
    }).catch(function(e) { status.textContent = e.message || 'Could not save the limits.'; });
  });
  box.appendChild(btn);
  box.appendChild(status);
  return box;
}

// loadResponseTiming fetches the run's timing and renders it. A failed request shows a plain message.
export function loadResponseTiming(runId, host) {
  if (!host) return Promise.resolve();
  host.textContent = '';
  return apicall('/api/runs/' + encodeURIComponent(runId) + '/response-timing').then(function(rep) {
    renderResponseTimingPanel(host, rep, { onSaved: function() { loadResponseTiming(runId, host); } });
  }).catch(function() {
    host.textContent = 'Response timing is not available for this run.';
  });
}
