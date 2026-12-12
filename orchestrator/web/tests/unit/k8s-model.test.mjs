import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  stateGroup, k8sRunCounts, heroStats, clusterCards, filterRuns, planSteps, paramRows,
  allClusterOptions, K8S_CHECKS, checksOfKind, checkById, endpointFor, checkRequestBody, checkEvidenceRows,
} from '../../src/features/k8s-model.js';

const R = (id, cluster, namespace, state, extra) => Object.assign({ id, cluster, namespace, state, action: 'sa-token-probe', requester: 'alice' }, extra);
const runs = [R('1', 'a', 'x', 'PLANNED'), R('2', 'a', 'y', 'CLEANED'), R('3', 'b', 'x', 'FAILED'), R('4', 'a', 'x', 'APPROVED')];

test('states map to outcome groups', () => {
  assert.equal(stateGroup('DRY_RUN_PLANNED'), 'pending');
  assert.equal(stateGroup('APPROVED'), 'ready');
  assert.equal(stateGroup('CLEANED'), 'clean');
  assert.equal(stateGroup('CLEANUP_FAILED'), 'problem');
  assert.equal(stateGroup('DISCARDED_NOT_REVOKED'), 'problem');
});

test('counts and hero numbers come from the rows', () => {
  assert.deepEqual(k8sRunCounts(runs), { total: 4, pending: 1, ready: 1, clean: 1, problem: 1 });
  assert.deepEqual(heroStats(runs), { clusters: 2, runs: 4, pending: 2, problem: 1 });
  assert.deepEqual(heroStats([]), { clusters: 0, runs: 0, pending: 0, problem: 0 });
});

test('cluster cards are busiest first with a tone and clean share', () => {
  const c = clusterCards(runs);
  assert.deepEqual(c.map((e) => e.id), ['a', 'b']);
  assert.equal(c[0].runs, 3);
  assert.equal(c[0].nsCount, 2);
  assert.equal(c[0].cleanPct, 33);
  assert.equal(c[0].tone, 'warn');
  assert.equal(c[1].tone, 'bad');
  assert.equal(clusterCards([R('9', 'z', 'n', 'CLEANED')])[0].label, 'All clean');
});

test('filter by cluster, state group and search text', () => {
  assert.equal(filterRuns(runs, { cluster: 'a' }).length, 3);
  assert.equal(filterRuns(runs, { group: 'problem' }).length, 1);
  assert.equal(filterRuns(runs, { q: 'FAILED' }).length, 0);
  assert.equal(filterRuns(runs, { q: 'probe token' }, () => 'Mint and discard a probe token').length, 4);
  assert.equal(filterRuns(runs, { q: 'ALICE', cluster: 'b' }).length, 1);
});

test('plan lines and parameters', () => {
  assert.deepEqual(planSteps('a\n\n b \n'), ['a', 'b']);
  assert.deepEqual(planSteps(undefined), []);
  assert.deepEqual(paramRows({ value: 'on', name: 'p' }), [['name', 'p'], ['value', 'on']]);
  assert.deepEqual(paramRows(null), []);
});

test('allClusterOptions keeps every class, unlike labClusterOptions', () => {
  const list = [{ id: 'a', displayName: 'A', class: 'lab' }, { id: 'b', class: 'production' }, { id: '' }, null];
  assert.deepEqual(allClusterOptions(list), [{ id: 'a', label: 'A' }, { id: 'b', label: 'b' }]);
  assert.deepEqual(allClusterOptions(null), []);
});

test('K8S_CHECKS has 13 unique ids across the three kinds, S5 through S17', () => {
  assert.equal(K8S_CHECKS.length, 13);
  assert.equal(new Set(K8S_CHECKS.map((c) => c.id)).size, 13);
  assert.deepEqual(checksOfKind('safe').length + checksOfKind('admission').length + checksOfKind('network').length, 13);
  assert.equal(checksOfKind('network').every((c) => c.profile === 'lab'), true);
  assert.equal(checksOfKind('safe').concat(checksOfKind('admission')).every((c) => c.profile === 'safe'), true);
});

test('checkById finds a known id and misses an unknown one', () => {
  assert.equal(checkById('kubelet-port-reachability').kind, 'network');
  assert.equal(checkById('no-such-check'), null);
});

test('endpointFor maps each kind to its own run endpoint', () => {
  assert.equal(endpointFor('safe'), '/api/k8s-scenarios/safe-checks/run');
  assert.equal(endpointFor('admission'), '/api/k8s-scenarios/admission-checks/run');
  assert.equal(endpointFor('network'), '/api/k8s-scenarios/network-checks/run');
  assert.equal(endpointFor('bogus'), '');
});

test('checkRequestBody sends only the fields a check kind actually uses', () => {
  const safe = checkById('impersonate-serviceaccounts');
  assert.deepEqual(checkRequestBody(safe, 'c1', ' alice ', 'ignored-ns'), { clusterId: 'c1', checkId: safe.id, subject: 'alice' });
  const safeNs = checkById('escalate-verb-rbac');
  assert.deepEqual(checkRequestBody(safeNs, 'c1', ' alice ', ' lab-escalation-test '),
    { clusterId: 'c1', checkId: safeNs.id, subject: 'alice', namespace: 'lab-escalation-test' });
  const admission = checkById('privileged-pod-restricted-namespace');
  assert.deepEqual(checkRequestBody(admission, 'c1', 'ignored-subject', ' ns1 '), { clusterId: 'c1', checkId: admission.id, namespace: 'ns1' });
  const s9 = checkById('cross-namespace-service-reachability');
  assert.deepEqual(checkRequestBody(s9, 'c1', '', 'np-app', ' np-db ', ' db '),
    { clusterId: 'c1', checkId: s9.id, namespace: 'np-app', targetNamespace: 'np-db', service: 'db' });
  const s10 = checkById('api-server-reachability-from-workload');
  assert.deepEqual(checkRequestBody(s10, 'c1', '', 'np-app'), { clusterId: 'c1', checkId: s10.id, namespace: 'np-app' });
});

test('checkEvidenceRows reads whichever evidence shape the result carries', () => {
  assert.deepEqual(
    checkEvidenceRows({ evidence: [{ spec: { Verb: 'impersonate', Resource: 'users' }, allowed: false, reason: 'no match' }] }),
    [['impersonate users', 'denied — no match']]);
  assert.deepEqual(
    checkEvidenceRows({ probes: [{ probe: 'port-10250', target: '$NODE_IP:10250', observed: 'CLOSED', expected: 'CLOSED', matched: true }] }),
    [['port-10250 ($NODE_IP:10250)', 'CLOSED — expected CLOSED']]);
  assert.deepEqual(
    checkEvidenceRows({ evidence: { allowed: true, reason: '', message: 'created', webhookSideNotes: ['Some'] } }),
    [['API response', 'allowed'], ['Message', 'created'], ['Webhook side effects', 'Some']]);
  assert.deepEqual(checkEvidenceRows({}), []);
  assert.deepEqual(checkEvidenceRows(null), []);
});
