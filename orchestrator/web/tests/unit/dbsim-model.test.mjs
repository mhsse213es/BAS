import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as M from '../../src/features/dbsim-model.js';

test('catalog has the eleven relational plus six NoSQL scenarios with unique ids and codes', () => {
  assert.equal(M.CATALOG.length, 17);
  assert.equal(new Set(M.CATALOG.map((c) => c.id)).size, 17);
  assert.equal(new Set(M.CATALOG.map((c) => c.code)).size, 17);
});

test('catalogFor scopes scenarios to the target engine; relational scenarios run on either engine', () => {
  assert.equal(M.catalogFor('postgresql').length, 11);
  assert.equal(M.catalogFor('mysql').length, 11);
  assert.deepEqual(M.catalogFor('redis').map((c) => c.id), ['dbsim-nosql05-redis-corruption']);
  assert.equal(M.catalogFor('hdfs').length, 1);
  assert.equal(M.catalogFor('').length, M.CATALOG.length);
  assert.equal(M.catalogFor(null).length, M.CATALOG.length);
});

test('engineLabel and expectedIdentityHint recognize every NoSQL engine', () => {
  M.NOSQL_ENGINES.forEach((e) => {
    assert.notEqual(M.engineLabel(e), String(e));
    assert.match(M.expectedIdentityHint(e), new RegExp(M.engineLabel(e)));
  });
  assert.equal(M.engineLabel('something-unregistered'), 'something-unregistered');
});

test('scenarioOf shows an unknown id as itself instead of hiding it', () => {
  assert.equal(M.scenarioOf('dbsim-db04-audit-coverage').code, 'DB-04');
  assert.deepEqual(M.scenarioOf('dbsim-x'), { id: 'dbsim-x', code: '', name: 'dbsim-x' });
});

test('resultOf normalises the four verdicts and treats anything else as pending', () => {
  assert.equal(M.resultOf({ result: 'pass' }), 'PASS');
  assert.equal(M.resultOf({ result: '' }), 'PENDING');
  assert.equal(M.resultOf({ result: 'weird' }), 'PENDING');
  assert.equal(M.resultTone('FAIL'), 'bad');
  assert.equal(M.resultLabel('SKIPPED'), 'Skipped');
});

test('resultCounts and filterRuns agree', () => {
  const runs = [{ result: 'PASS' }, { result: 'FAIL' }, { result: 'PASS' }, {}];
  assert.deepEqual(M.resultCounts(runs), { all: 4, PASS: 2, FAIL: 1, ERROR: 0, SKIPPED: 0, PENDING: 1 });
  assert.equal(M.filterRuns(runs, 'PASS').length, 2);
  assert.equal(M.filterRuns(runs, 'all').length, 4);
  assert.equal(M.filterRuns(runs, 'PENDING').length, 1);
});

test('roles match the server: run is admin+analyst, manage is admin only', () => {
  assert.deepEqual(['admin', 'analyst', 'viewer', ''].map(M.canRun), [true, true, false, false]);
  assert.deepEqual(['admin', 'analyst', 'viewer'].map(M.canManage), [true, false, false]);
});

test('labConfirmOk needs the exact target id for a lab target only', () => {
  const lab = { id: 'pg-core-lab', mode: 'lab' };
  assert.equal(M.labConfirmOk(lab, 'pg-core-lab'), true);
  assert.equal(M.labConfirmOk(lab, 'PG-CORE-LAB'), false);
  assert.equal(M.labConfirmOk(lab, ''), false);
  assert.equal(M.labConfirmOk({ id: 'c', mode: 'client' }, ''), true);
  assert.equal(M.labConfirmOk(null, ''), true);
});

test('pct is null when nothing is assessable, never 0%', () => {
  assert.equal(M.pct(0, 0), null);
  assert.equal(M.pct(3, 5), 60);
  assert.equal(M.pct(0, 4), 0);
});

test('heroStats counts verified targets and the latest run', () => {
  const h = M.heroStats([{ identityCheck: { checked: true, passed: true } }, { identityCheck: { checked: true, passed: false } }, {}], [{ createdAt: '2026-12-01T00:00:00Z' }, { createdAt: '2026-12-03T00:00:00Z' }, { createdAt: 'bad' }]);
  assert.equal(h.targets, 3); assert.equal(h.verified, 1); assert.equal(h.runs, 3);
  assert.equal(h.latest, Date.parse('2026-12-03T00:00:00Z'));
  assert.equal(M.heroStats(null, null).latest, null);
});

test('registerProblems lists missing fields and a bad port', () => {
  const ok = { id: 'core-1', displayName: 'a', engine: 'postgresql', host: 'h', port: '5432', database: 'd', credentialRef: 'dbcred:core-ro', agentId: '0123456789abcdef', expectedIdentity: '7301234567890123456' };
  assert.deepEqual(M.registerProblems(ok), []);
  assert.equal(M.registerProblems({}).length, 8);
  assert.deepEqual(M.registerProblems(Object.assign({}, ok, { port: '70000' })), ['Port must be a number from 1 to 65535']);
  assert.deepEqual(M.registerProblems(Object.assign({}, ok, { port: '54.2' })), ['Port must be a number from 1 to 65535']);
  assert.deepEqual(M.registerProblems(Object.assign({}, ok, { host: '   ' })), ['Host is required']);
});

test('registerProblems mirrors the server shapes for id, credential, agent and identity', () => {
  const ok = { id: 'core-1', displayName: 'a', engine: 'postgresql', host: 'h', port: '5432', database: 'd', credentialRef: 'dbcred:core-ro', agentId: '0123456789abcdef', expectedIdentity: '7301234567890123456' };
  const one = (k, v) => M.registerProblems(Object.assign({}, ok, { [k]: v }));
  assert.equal(one('id', 'Core 1').length, 1);
  assert.equal(one('credentialRef', 'core-ro').length, 1);
  assert.equal(one('agentId', 'AGT-01').length, 1);
  assert.equal(one('expectedIdentity', 'bas_probe').length, 1);
  assert.deepEqual(M.registerProblems(Object.assign({}, ok, { engine: 'mysql', expectedIdentity: '3E11FA47-71CA-11E1-9E33-C80AA9429562' })), []);
  assert.equal(M.registerProblems(Object.assign({}, ok, { engine: 'mysql', expectedIdentity: '7301' })).length, 1);
});

test('registerProblems never requires Database for a NoSQL engine, but still does for the relational ones', () => {
  const nosql = { id: 'redis-1', displayName: 'a', engine: 'redis', host: 'h', port: '6379', credentialRef: 'dbcred:redis-ro', agentId: '0123456789abcdef', expectedIdentity: 'redis-identity-marker-abc' };
  assert.deepEqual(M.registerProblems(nosql), []);
  assert.deepEqual(M.registerProblems(Object.assign({}, nosql, { database: '' })), []);
  const pg = { id: 'core-1', displayName: 'a', engine: 'postgresql', host: 'h', port: '5432', credentialRef: 'dbcred:core-ro', agentId: '0123456789abcdef', expectedIdentity: '7301234567890123456' };
  assert.deepEqual(M.registerProblems(pg), ['Database is required']);
});

test('clientRunProblem: admin only, client mode on, and an eligible target', () => {
  const c = { mode: 'client', clientEligible: true };
  assert.equal(M.clientRunProblem({ mode: 'lab' }, 'analyst', false), '');
  assert.match(M.clientRunProblem(c, 'analyst', true), /administrator/);
  assert.match(M.clientRunProblem(c, 'admin', false), /client read-only mode/);
  assert.match(M.clientRunProblem({ mode: 'client', clientEligible: false }, 'admin', true), /identity check/);
  assert.equal(M.clientRunProblem(c, 'admin', true), '');
});
