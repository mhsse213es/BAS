// Response timing panel (agentic BAS 4.2). Builds the DOM with createElement and textContent only: every value comes from
// the server, and none of it is written as HTML. The model (response-timing-model.js) decides the text and tones.
import { apicall } from '../core/api.js';
import { timingRows, summaryLine } from './response-timing-model.js';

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
export function renderResponseTimingPanel(host, report) {
  if (!host) return;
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
  host.appendChild(panel);
}

// loadResponseTiming fetches the run's timing and renders it. A failed request shows a plain message.
export function loadResponseTiming(runId, host) {
  if (!host) return Promise.resolve();
  host.textContent = '';
  return apicall('/api/runs/' + encodeURIComponent(runId) + '/response-timing').then(function(rep) {
    renderResponseTimingPanel(host, rep);
  }).catch(function() {
    host.textContent = 'Response timing is not available for this run.';
  });
}
