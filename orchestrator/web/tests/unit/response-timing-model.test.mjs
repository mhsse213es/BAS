import { test } from 'node:test';
import assert from 'node:assert/strict';
import { stageRow, timingRows, summaryLine } from '../../src/features/response-timing-model.js';

test('a met stage shows its elapsed time against the SLA', () => {
  const r = stageRow({ stage: 'detection', status: 'MET', at: '2026-12-09T10:03:00Z', elapsedMs: 180000, slaMs: 300000, source: 'detection:splunk', evidenceRef: 'alert:a1', detectionFromStepMs: 120000 });
  assert.equal(r.tone, 'ok');
  assert.equal(r.elapsedText, '3 min 0 s');
  assert.equal(r.slaText, '5 min 0 s');
  assert.equal(r.atText, '2026-12-09 10:03:00 UTC');
  assert.match(r.stepClockText, /2 min 0 s from the matching step/);
});

test('a breached stage is marked bad', () => {
  const r = stageRow({ stage: 'containment', status: 'BREACHED', elapsedMs: 1200000, slaMs: 900000 });
  assert.equal(r.tone, 'bad');
  assert.equal(r.statusText, 'Breached the SLA');
});

test('NOT_MEASURED never shows a time or a pass', () => {
  const r = stageRow({ stage: 'response', status: 'NOT_MEASURED', reason: 'no verified response event' });
  assert.equal(r.elapsedText, '—');
  assert.equal(r.atText, '—');
  assert.equal(r.tone, 'muted');
  assert.match(r.statusText, /Not measured/);
  assert.equal(r.reasonText, 'no verified response event');
});

test('NOT_CONFIGURED is shown as measured without an SLA', () => {
  const r = stageRow({ stage: 'detection', status: 'NOT_CONFIGURED', elapsedMs: 4000 });
  assert.equal(r.tone, 'warn');
  assert.equal(r.slaText, '—');
  assert.equal(r.elapsedText, '4.0 s');
});

test('a detection with no identifiable step says why', () => {
  const r = stageRow({ stage: 'detection', status: 'MET', detectionFromStepMs: null, stepClockReason: 'more than one step for technique T1059' });
  assert.match(r.stepClockText, /^Not stated: more than one step/);
});

test('non-detection stages carry no step-clock text', () => {
  assert.equal(stageRow({ stage: 'response', status: 'MET' }).stepClockText, undefined);
});

test('rows keep the endpoint order', () => {
  const rows = timingRows({ stages: [{ stage: 'detection' }, { stage: 'response' }, { stage: 'containment' }] });
  assert.deepEqual(rows.map(r => r.key), ['detection', 'response', 'containment']);
});

test('summary says when nothing was measured', () => {
  const s = summaryLine({ stages: [{ stage: 'detection', status: 'NOT_MEASURED' }, { stage: 'response', status: 'NOT_MEASURED' }] });
  assert.match(s, /no stage has a time/);
});

test('summary counts breaches among measured stages only', () => {
  const s = summaryLine({ stages: [{ stage: 'detection', status: 'BREACHED' }, { stage: 'response', status: 'MET' }, { stage: 'containment', status: 'NOT_MEASURED' }] });
  assert.match(s, /1 of 2 measured stage\(s\) breached/);
});

test('empty report is stated plainly', () => {
  assert.match(summaryLine({}), /No response timing is available/);
});

import { slaFormValues, parseSlaForm } from '../../src/features/response-timing-model.js';

test('stored SLAs show in minutes', () => {
  assert.deepEqual(slaFormValues({ detectionMs: 300000, responseMs: 600000, containmentMs: 900000 }), { detection: '5', response: '10', containment: '15' });
  assert.deepEqual(slaFormValues(null), { detection: '', response: '', containment: '' });
});

test('a valid form becomes the API body in milliseconds', () => {
  const r = parseSlaForm({ detection: '5', response: '10', containment: '15' });
  assert.deepEqual(r.body, { detectionMs: 300000, responseMs: 600000, containmentMs: 900000 });
});

test('each bad limit is refused with its name', () => {
  for (const [bad, field] of [['', 'Detection'], ['0', 'Detection'], ['-3', 'Detection'], ['2.5', 'Detection'], ['abc', 'Detection'], ['1441', 'Detection']]) {
    const r = parseSlaForm({ detection: bad, response: '10', containment: '15' });
    assert.equal(r.body, undefined, bad);
    assert.match(r.error, new RegExp(field));
  }
  assert.match(parseSlaForm({ detection: '5', response: '', containment: '15' }).error, /Automated response/);
  assert.match(parseSlaForm({ detection: '5', response: '10', containment: '0' }).error, /Containment/);
});
