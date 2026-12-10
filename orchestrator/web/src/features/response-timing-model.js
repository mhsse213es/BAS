// Response timing (agentic BAS 4.2), console model. Pure functions: no DOM, no network.
// Every stage is shown with its own status. NOT_MEASURED means no verified evidence was recorded; it is never shown
// as zero, and it is never shown as a pass.

var STAGE_LABELS = { detection: 'Detection (MTTD)', response: 'Automated response', containment: 'Containment' };
var STATUS_TONE = { MET: 'ok', BREACHED: 'bad', NOT_MEASURED: 'muted', NOT_CONFIGURED: 'warn' };
var STATUS_TEXT = {
  MET: 'Met the SLA',
  BREACHED: 'Breached the SLA',
  NOT_MEASURED: 'Not measured: no verified evidence',
  NOT_CONFIGURED: 'Measured, but no SLA is configured'
};

function fmtDuration(ms) {
  if (ms == null) return '—';
  if (ms < 1000) return ms + ' ms';
  var s = ms / 1000;
  if (s < 60) return s.toFixed(1) + ' s';
  var m = Math.floor(s / 60), rest = Math.round(s - m * 60);
  return m + ' min ' + rest + ' s';
}

// stageRow turns one stage of the endpoint's response into display text. The detection stage also carries the
// step-clock figure, or the reason it could not be stated.
export function stageRow(stage) {
  stage = stage || {};
  var status = stage.status || 'NOT_MEASURED';
  var row = {
    key: stage.stage || '',
    label: STAGE_LABELS[stage.stage] || stage.stage || 'Stage',
    status: status,
    tone: STATUS_TONE[status] || 'muted',
    statusText: STATUS_TEXT[status] || status,
    atText: stage.at ? stage.at.replace('T', ' ').replace('Z', ' UTC') : '—',
    elapsedText: fmtDuration(stage.elapsedMs),
    slaText: stage.slaMs != null ? fmtDuration(stage.slaMs) : '—',
    evidenceText: stage.evidenceRef ? (stage.source || '') + ' · ' + stage.evidenceRef : '—',
    reasonText: stage.reason || ''
  };
  if (stage.stage === 'detection') {
    row.stepClockText = stage.detectionFromStepMs != null
      ? fmtDuration(stage.detectionFromStepMs) + ' from the matching step (same clock as mttdMs)'
      : 'Not stated: ' + (stage.stepClockReason || 'no matching step');
  }
  return row;
}

// timingRows builds one row per stage, in the order the endpoint returns them, with the run's start time.
export function timingRows(report) {
  report = report || {};
  var stages = report.stages || [];
  return stages.map(stageRow);
}

// summaryLine is one plain sentence for the panel header. It never claims more than the stages show.
export function summaryLine(report) {
  var rows = timingRows(report);
  if (!rows.length) return 'No response timing is available for this run.';
  var measured = rows.filter(function(r) { return r.status !== 'NOT_MEASURED'; }).length;
  if (measured === 0) return 'No verified evidence was recorded for this run, so no stage has a time.';
  var breached = rows.filter(function(r) { return r.status === 'BREACHED'; }).length;
  if (breached) return breached + ' of ' + measured + ' measured stage(s) breached the SLA. Stages without verified evidence are shown as not measured.';
  return measured + ' of ' + rows.length + ' stage(s) measured, all within SLA. Stages without verified evidence are shown as not measured.';
}

// SLA form. The form works in minutes; the API works in milliseconds. Limits match the server: above zero, at most a day.
var MAX_SLA_MINUTES = 24 * 60;

export function slaFormValues(sla) {
  sla = sla || {};
  function minutes(ms) { return ms == null ? '' : String(Math.round(ms / 60000)); }
  return { detection: minutes(sla.detectionMs), response: minutes(sla.responseMs), containment: minutes(sla.containmentMs) };
}

// parseSlaForm returns {body} with the API's milliseconds, or {error} naming the first bad field.
export function parseSlaForm(f) {
  f = f || {};
  var names = [['detection', 'Detection', 'detectionMs'], ['response', 'Automated response', 'responseMs'], ['containment', 'Containment', 'containmentMs']];
  var body = {};
  for (var i = 0; i < names.length; i++) {
    var raw = String(f[names[i][0]] == null ? '' : f[names[i][0]]).trim();
    var n = Number(raw);
    if (raw === '' || !isFinite(n) || n <= 0 || n > MAX_SLA_MINUTES || Math.floor(n) !== n) {
      return { error: names[i][1] + ' limit must be a whole number of minutes from 1 to ' + MAX_SLA_MINUTES + '.' };
    }
    body[names[i][2]] = n * 60000;
  }
  return { body: body };
}
