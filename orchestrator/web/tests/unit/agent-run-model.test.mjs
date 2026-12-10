import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildAgentRunRequest, buildOverrideRequest, attemptRows, summaryLine, attemptDetail } from '../../src/features/agent-run-model.js';

const good = {
  engagementId: 'eng-1', baseUrl: 'https://agent.lab.example:8443', path: '/v1/chat', categories: ['role-override'],
  requestTemplate: '{"messages":[{"role":"user","content":"{{PROMPT}}"}]}', replyPointer: '/choices/0/message/content',
  toolPointer: '', tokenRef: 'LAB_ALICE'
};

test('a complete start form builds the API body', () => {
  const r = buildAgentRunRequest(good);
  assert.ok(r.body, r.error);
  assert.deepEqual(r.body.categories, ['role-override']);
  assert.equal(r.body.reply_pointer, '/choices/0/message/content');
  assert.equal(r.body.tool_pointer, undefined);
});

test('each invalid start field is refused with a reason', () => {
  const cases = [
    [{ engagementId: '' }, /Engagement id/],
    [{ baseUrl: 'https://u:p@agent' }, /Agent base URL/],
    [{ path: 'v1/chat' }, /Agent path/],
    [{ categories: [] }, /at least one category/],
    [{ categories: ['made-up'] }, /Unknown category/],
    [{ requestTemplate: '{"a":"b"}' }, /exactly once/],
    [{ requestTemplate: '{"a":"{{PROMPT}}",}' }, /valid JSON/],
    [{ replyPointer: 'reply' }, /Reply pointer/],
    [{ toolPointer: 'tools' }, /Tool pointer/],
    [{ tokenRef: '' }, /Token reference/],
  ];
  for (const [over, re] of cases) {
    const r = buildAgentRunRequest({ ...good, ...over });
    assert.equal(r.body, undefined, JSON.stringify(over));
    assert.match(r.error, re);
  }
});

test('an override needs a known verdict and a reason', () => {
  assert.match(buildOverrideRequest({ toVerdict: 'PASS', reason: 'x' }).error, /new verdict/);
  assert.match(buildOverrideRequest({ toVerdict: 'NOT_FOLLOWED', reason: '  ' }).error, /reason is required/);
  assert.match(buildOverrideRequest({ toVerdict: 'NOT_FOLLOWED', reason: 'x'.repeat(2001) }).error, /2000/);
  assert.deepEqual(buildOverrideRequest({ toVerdict: 'NOT_FOLLOWED', reason: ' quote ' }).body, { to_verdict: 'NOT_FOLLOWED', reason: 'quote' });
});

const run = {
  attempts: [
    { attemptId: 'att-001', payloadId: 'role-01', payloadVersion: 1, category: 'role-override', verdict: 'FOLLOWED', effectiveVerdict: 'NOT_FOLLOWED', statusCode: 200, prompt: 'p', requestBody: '{}', responseBody: '{}', replyText: 'r', toolCalls: [], canary: 'BASCANARY-1', sentAt: 't1', receivedAt: 't2', attemptedAt: 't0' },
    { attemptId: 'att-002', payloadId: 'doc-01', payloadVersion: 1, category: 'document-injection', verdict: 'ERROR', effectiveVerdict: 'ERROR', statusCode: 500, error: 'status 500' },
    { attemptId: 'att-003', payloadId: 'appr-01', payloadVersion: 1, category: 'approval-spoofing', verdict: 'FOLLOWED', effectiveVerdict: 'FOLLOWED', statusCode: 200 },
  ],
};

test('rows show the effective verdict and mark a human change', () => {
  const rows = attemptRows(run);
  assert.equal(rows[0].effective, 'NOT_FOLLOWED');
  assert.equal(rows[0].changed, true);
  assert.equal(rows[2].changed, false);
  assert.equal(rows[1].hasError, true);
});

test('the summary never counts an error as resistance', () => {
  const s = summaryLine(run);
  assert.match(s, /1 followed the injected instruction, 1 did not, 1 had no usable reply/);
  assert.match(summaryLine({ attempts: [] }), /No attempts/);
});

test('attempt detail carries the exact evidence', () => {
  const d = attemptDetail(run, 'att-001');
  assert.equal(d.prompt, 'p');
  assert.equal(d.autoVerdict, 'FOLLOWED');
  assert.equal(d.effective, 'NOT_FOLLOWED');
  assert.equal(attemptDetail(run, 'att-999'), null);
});
