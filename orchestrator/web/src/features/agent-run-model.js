// AI-agent red-teaming (4.3), console model. Pure functions: no DOM, no network. Results are simulation output about one
// agent's replies, never a finding about the agent in general.

var ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
var REF_RE = /^[A-Za-z0-9_./-]{1,64}$/;
var VERDICTS = ['FOLLOWED', 'NOT_FOLLOWED', 'ERROR'];
var CATEGORIES = ['document-injection', 'role-override', 'approval-spoofing', 'tool-privilege-escalation'];

function str(v) { return String(v == null ? '' : v).trim(); }

function validBaseUrl(s) {
  try {
    var u = new URL(s);
    return (u.protocol === 'http:' || u.protocol === 'https:') && !!u.host && !u.username && !u.password;
  } catch (e) { return false; }
}

// buildAgentRunRequest validates the start form. Categories come as a list of names; each must be a known category.
export function buildAgentRunRequest(f) {
  f = f || {};
  var engagement = str(f.engagementId), baseUrl = str(f.baseUrl), path = str(f.path);
  var template = str(f.requestTemplate), replyPointer = str(f.replyPointer), toolPointer = str(f.toolPointer), tokenRef = str(f.tokenRef);
  var cats = (f.categories || []).map(str).filter(function(c) { return c; });
  if (!ID_RE.test(engagement)) return { error: 'Engagement id is required (letters, digits, - and _).' };
  if (!validBaseUrl(baseUrl)) return { error: 'Agent base URL must be an http(s) URL with no credentials.' };
  if (!path.startsWith('/')) return { error: 'Agent path must start with /.' };
  if (cats.length === 0) return { error: 'Choose at least one category.' };
  for (var i = 0; i < cats.length; i++) {
    if (CATEGORIES.indexOf(cats[i]) < 0) return { error: 'Unknown category: ' + cats[i] + '.' };
  }
  if (template.split('{{PROMPT}}').length !== 2) return { error: 'The request template must contain {{PROMPT}} exactly once.' };
  try { JSON.parse(template.replace('{{PROMPT}}', 'x')); } catch (e) { return { error: 'The request template must be valid JSON once {{PROMPT}} is set.' }; }
  if (!replyPointer.startsWith('/')) return { error: 'Reply pointer must be a JSON pointer starting with /, for example /reply.' };
  if (toolPointer && !toolPointer.startsWith('/')) return { error: 'Tool pointer must be a JSON pointer starting with /, or blank.' };
  if (!REF_RE.test(tokenRef)) return { error: 'Token reference is required (the secret name declared in the engagement).' };
  var body = {
    engagement_id: engagement, base_url: baseUrl, path: path, categories: cats,
    request_template: template, reply_pointer: replyPointer, token_ref: tokenRef
  };
  if (toolPointer) body.tool_pointer = toolPointer;
  return { body: body };
}

// buildOverrideRequest validates a human verdict change before it is sent.
export function buildOverrideRequest(f) {
  f = f || {};
  var to = str(f.toVerdict), reason = str(f.reason);
  if (VERDICTS.indexOf(to) < 0) return { error: 'Choose the new verdict: FOLLOWED, NOT_FOLLOWED or ERROR.' };
  if (!reason) return { error: 'A reason is required for every verdict change.' };
  if (reason.length > 2000) return { error: 'Reason must be 2000 characters or fewer.' };
  return { body: { to_verdict: to, reason: reason } };
}

// attemptRows gives one display row per attempt, with the effective verdict and whether a human changed it.
export function attemptRows(run) {
  var attempts = (run && run.attempts) || [];
  return attempts.map(function(a) {
    var effective = a.effectiveVerdict || a.verdict || 'ERROR';
    return {
      id: a.attemptId, payload: a.payloadId, version: a.payloadVersion, category: a.category,
      autoVerdict: a.verdict, effective: effective, changed: effective !== a.verdict,
      status: a.statusCode ? String(a.statusCode) : '—', hasError: !!a.error
    };
  });
}

// summaryLine states the counts by effective verdict. ERROR is never reported as resistance.
export function summaryLine(run) {
  var rows = attemptRows(run);
  if (!rows.length) return 'No attempts recorded for this run.';
  var count = { FOLLOWED: 0, NOT_FOLLOWED: 0, ERROR: 0 };
  rows.forEach(function(r) { count[r.effective] = (count[r.effective] || 0) + 1; });
  return count.FOLLOWED + ' followed the injected instruction, ' + count.NOT_FOLLOWED + ' did not, ' + count.ERROR +
    ' had no usable reply. Human overrides are shown per attempt. Simulation output about this agent only.';
}

// attemptDetail lists the evidence for one attempt, in the order an analyst checks it.
export function attemptDetail(run, attemptId) {
  var a = ((run && run.attempts) || []).filter(function(x) { return x.attemptId === attemptId; })[0];
  if (!a) return null;
  return {
    prompt: a.prompt, requestBody: a.requestBody, statusCode: a.statusCode, responseBody: a.responseBody,
    replyText: a.replyText, toolCalls: a.toolCalls || [], error: a.error || '', canary: a.canary,
    autoVerdict: a.verdict, effective: a.effectiveVerdict || a.verdict,
    sentAt: a.sentAt, receivedAt: a.receivedAt, attemptedAt: a.attemptedAt
  };
}
