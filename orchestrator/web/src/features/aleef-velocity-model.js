// Velocity probe (agentic BAS 4.1), console model. Pure functions: no DOM, no network. The Aleef page turns form
// values into a request with buildVelocityProbeRequest, and renders a report with summarizeProbe and statusRows.
// Results are simulation output and are always labelled as such.

var ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
var REF_RE = /^[A-Za-z0-9_./-]{1,64}$/;
var MAX_BURST = 200;
var MAX_AMOUNT = 1000;

// validBaseUrl accepts only http(s) URLs with a host and no username or password (the server refuses those too).
function validBaseUrl(s) {
  try {
    var u = new URL(s);
    return (u.protocol === 'http:' || u.protocol === 'https:') && !!u.host && !u.username && !u.password;
  } catch (e) {
    return false;
  }
}

function num(v) { return typeof v === 'string' ? v.trim() : String(v == null ? '' : v).trim(); }

// buildVelocityProbeRequest validates the form before anything is sent. It returns {body} or {error}.
// It mirrors the server's checks so the operator gets the reason without a round trip; the server still decides.
export function buildVelocityProbeRequest(f) {
  f = f || {};
  var engagement = num(f.engagementId), baseUrl = num(f.baseUrl), path = num(f.path) || '/v2/payments';
  var account = num(f.account), beneficiary = num(f.beneficiary), tokenRef = num(f.tokenRef);
  var probeAmount = parseInt(num(f.probeAmount) || '1', 10);
  var burstAmount = parseInt(num(f.burstAmount) || '1', 10);
  var burstCount = parseInt(num(f.burstCount), 10);
  var rate = parseFloat(num(f.rate));

  if (!ID_RE.test(engagement)) return { error: 'Engagement id is required (letters, digits, - and _).' };
  if (!validBaseUrl(baseUrl)) return { error: 'Base URL must be an http(s) URL with no credentials.' };
  if (!path.startsWith('/')) return { error: 'Payment path must start with /.' };
  if (!ID_RE.test(account)) return { error: 'Synthetic account id is required.' };
  if (!ID_RE.test(beneficiary)) return { error: 'Synthetic beneficiary id is required.' };
  if (!REF_RE.test(tokenRef)) return { error: 'Token reference is required (the secret name declared in the engagement).' };
  if (!(probeAmount >= 1 && probeAmount <= MAX_AMOUNT)) return { error: 'Probe amount must be 1 to ' + MAX_AMOUNT + '.' };
  if (!(burstAmount >= 1 && burstAmount <= MAX_AMOUNT)) return { error: 'Burst amount must be 1 to ' + MAX_AMOUNT + '.' };
  if (!(burstCount >= 1 && burstCount <= MAX_BURST)) return { error: 'Burst count must be 1 to ' + MAX_BURST + '.' };
  if (!(rate > 0)) return { error: 'Rate must be a positive number of requests per second.' };

  return {
    body: {
      engagement_id: engagement, base_url: baseUrl, path: path, account: account, beneficiary: beneficiary,
      probe_amount: probeAmount, burst_amount: burstAmount, burst_count: burstCount, rate: rate, token_ref: tokenRef
    }
  };
}

// statusRows turns the burst's status counts into sorted rows with a bar width (0-100) for display.
export function statusRows(counts) {
  var keys = Object.keys(counts || {}).map(function(k) { return parseInt(k, 10); }).filter(function(k) { return !isNaN(k); });
  keys.sort(function(a, b) { return a - b; });
  var total = keys.reduce(function(s, k) { return s + Number(counts[k] || counts[String(k)] || 0); }, 0);
  return keys.map(function(k) {
    var n = Number(counts[k] || counts[String(k)] || 0);
    return { status: k, count: n, width: total ? Math.round((n / total) * 100) : 0 };
  });
}

// summarizeProbe turns the server report into plain lines. The headline states the result without overclaiming:
// a run that never tripped says the control did not trip, not that the bank is safe.
export function summarizeProbe(rep) {
  rep = rep || {};
  var lines = [];
  var headline;
  if (rep.stoppedReason) {
    headline = 'Probe stopped before the burst finished.';
  } else if (rep.probeTripped) {
    headline = 'The control tripped on the probe payment (status ' + rep.tripStatus + '). No burst was sent.';
  } else if (rep.tripped) {
    headline = 'The control tripped at attempt ' + rep.tripAttempt + ' (status ' + rep.tripStatus + ').';
  } else {
    headline = 'No trip: the target accepted all ' + (rep.attempts || 0) + ' burst payments.';
  }
  lines.push('Probe status: ' + (rep.probeStatus != null ? rep.probeStatus : 'not sent'));
  lines.push('Burst attempts sent: ' + (rep.attempts || 0));
  if (rep.tripped) {
    lines.push('Time from the first burst request to the trip: ' + (rep.timeToTripMs != null ? rep.timeToTripMs + ' ms' : 'not measured'));
  }
  if (rep.stoppedReason) lines.push('Reason: ' + rep.stoppedReason);
  return { headline: headline, lines: lines, simulated: true };
}
