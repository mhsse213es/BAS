import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildVelocityProbeRequest, statusRows, summarizeProbe } from '../../src/features/aleef-velocity-model.js';

const good = {
  engagementId: 'eng-1', baseUrl: 'http://192.168.1.33:8089', path: '/v2/payments', account: 'acc_1',
  beneficiary: 'ben_5', probeAmount: '1', burstAmount: '1', burstCount: '20', rate: '5', tokenRef: 'LAB_ALICE'
};

test('a complete form builds the request body the API expects', () => {
  const r = buildVelocityProbeRequest(good);
  assert.ok(r.body, r.error);
  assert.deepEqual(r.body, {
    engagement_id: 'eng-1', base_url: 'http://192.168.1.33:8089', path: '/v2/payments', account: 'acc_1',
    beneficiary: 'ben_5', probe_amount: 1, burst_amount: 1, burst_count: 20, rate: 5, token_ref: 'LAB_ALICE'
  });
});

test('path defaults to the payment route when left blank', () => {
  const r = buildVelocityProbeRequest({ ...good, path: '' });
  assert.equal(r.body.path, '/v2/payments');
});

test('each invalid field is refused with a reason, not sent', () => {
  const cases = [
    [{ engagementId: '' }, 'Engagement id'],
    [{ engagementId: '../x' }, 'Engagement id'],
    [{ baseUrl: 'https://user:pw@host' }, 'Base URL'],
    [{ baseUrl: 'ftp://host' }, 'Base URL'],
    [{ path: 'v2/payments' }, 'Payment path'],
    [{ account: '' }, 'account'],
    [{ beneficiary: '' }, 'beneficiary'],
    [{ tokenRef: '' }, 'Token reference'],
    [{ probeAmount: '0' }, 'Probe amount'],
    [{ probeAmount: '1001' }, 'Probe amount'],
    [{ burstAmount: '1001' }, 'Burst amount'],
    [{ burstCount: '0' }, 'Burst count'],
    [{ burstCount: '201' }, 'Burst count'],
    [{ rate: '0' }, 'Rate'],
    [{ rate: 'fast' }, 'Rate'],
  ];
  for (const [over, expect] of cases) {
    const r = buildVelocityProbeRequest({ ...good, ...over });
    assert.equal(r.body, undefined, 'should be refused: ' + JSON.stringify(over));
    assert.match(r.error, new RegExp(expect, 'i'));
  }
});

test('status rows are sorted by code with proportional widths', () => {
  const rows = statusRows({ 429: 1, 200: 3 });
  assert.deepEqual(rows.map(r => r.status), [200, 429]);
  assert.equal(rows[0].count, 3);
  assert.equal(rows[0].width, 75);
  assert.equal(rows[1].width, 25);
});

test('no status counts give no rows', () => {
  assert.deepEqual(statusRows({}), []);
});

test('a run that never tripped says so, and does not claim the bank is safe', () => {
  const s = summarizeProbe({ probeStatus: 200, attempts: 20, statusCounts: { 200: 20 }, tripped: false });
  assert.match(s.headline, /No trip/);
  assert.match(s.headline, /all 20 burst payments/);
  assert.equal(s.simulated, true);
  assert.ok(!s.lines.some(l => /time from/i.test(l)));
});

test('a trip reports its attempt, status and time to trip', () => {
  const s = summarizeProbe({ probeStatus: 200, attempts: 3, tripped: true, tripStatus: 429, tripAttempt: 3, timeToTripMs: 812 });
  assert.match(s.headline, /tripped at attempt 3/);
  assert.ok(s.lines.some(l => l === 'Time from the first burst request to the trip: 812 ms'));
});

test('a probe trip says no burst was sent', () => {
  const s = summarizeProbe({ probeStatus: 403, probeTripped: true, tripped: true, tripStatus: 403, attempts: 0 });
  assert.match(s.headline, /tripped on the probe payment/);
  assert.match(s.headline, /No burst was sent/);
});

test('a stopped probe reports the reason and does not claim a result', () => {
  const s = summarizeProbe({ attempts: 2, stoppedReason: 'burst stopped at attempt 3: guard refused' });
  assert.match(s.headline, /stopped before the burst finished/);
  assert.ok(s.lines.some(l => l.includes('guard refused')));
});
