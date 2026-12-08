// Phishing data for the Scenarios page, layered on the rich fixtures via page.route (call after boot).
const ago = (m) => new Date(Date.now() - m * 60000).toISOString();
export const LIBRARY = [
  { type: 'phishing', id: 'PH-ID-001', name: 'Credential phishing: user behaviour', status: 'available', parameters: [{ name: 'recipient', label: 'Test recipient', kind: 'email', required: true }] },
  { type: 'phishing', id: 'PH-EM-002', name: 'Malicious attachment delivery', status: 'available', parameters: [] },
  { type: 'phishing', id: 'PH-ID-004', name: 'OAuth consent phishing', status: 'experimental', experimental: true, parameters: [] },
  { type: 'phishing', id: 'PH-EM-007', name: 'QR-code phishing', status: 'unavailable', reason: 'emailgw_not_configured', parameters: [] },
  { type: 'phishing', id: 'PH-EM-009', name: 'Thread hijack reply', status: 'catalog_only', parameters: [] },
];
export const RUNS = [
  { id: 'pr-1', scenarioId: 'PH-EM-002', status: 'completed', startedAt: ago(30), completedAt: ago(28), result: JSON.stringify({ Delivery: { Verdict: 'fail', Reason: 'Message reached the inbox' }, Enforcement: { Verdict: 'pass', Reason: 'Attachment stripped on open' }, Detection: { Verdict: 'inconclusive', Reason: 'No SIEM telemetry' } }) },
  { id: 'pr-2', scenarioId: 'PH-ID-001', status: 'completed', startedAt: ago(120), completedAt: ago(100), result: JSON.stringify({ UserInteraction: { Verdict: 'not_applicable', Reason: 'User clicked the link' }, Collection: { windowEnd: new Date(Date.now() + 3600e3).toISOString() } }) },
  { id: 'pr-3', scenarioId: 'PH-ID-004', status: 'running', startedAt: ago(5) },
  { id: 'pr-4', scenarioId: 'PH-EM-002', status: 'failed', error: 'EmailGW rejected the message: relay denied', startedAt: ago(600) },
];
export async function addPhishing(page, opts = {}) {
  await page.route('**/api/scenarios/library', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(opts.library || LIBRARY) }));
  await page.route('**/api/phishing-runs*', (r) => {
    if (opts.runsFail) return r.fulfill({ status: 500, contentType: 'application/json', body: JSON.stringify({ error: 'db down' }) });
    if (opts.runsDelay) return new Promise((res) => setTimeout(res, opts.runsDelay)).then(() => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(opts.runs || RUNS) }));
    return r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(opts.runs || RUNS) });
  });
}
export async function openCategory(page, key) {
  await page.evaluate((k) => { const el = document.querySelector('[data-on-click="openScenarioCategory"][data-args*=\'"' + k + '"\']'); el && el.click(); }, key);
  await page.waitForTimeout(900);
}
