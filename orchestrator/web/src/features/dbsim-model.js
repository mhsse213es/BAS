// Pure helpers for the Database Security (dbsim) page. No DOM, no network.

// CATALOG mirrors the shipped scenarios in internal/dbsim/expectations.go plus the six NoSQL corruption-simulation
// scenarios (scenarios/dbsim-nosql0*-*-corruption.yaml, docs/dbsim-nosql-madcat-plan.md). There is no server-side
// scenario list for this product, so it is kept here. code is the short id the reports use; name the readable
// control; engines are the target engines a scenario applies to (DB-01..DB-11 run on either relational engine; each
// NoSQL scenario is specific to its one engine, since the probes and fixtures underneath it are engine-specific).
export var CATALOG = [
  { id: 'dbsim-db01-auth-policy', code: 'DB-01', name: 'Authentication policy', engines: ['postgresql', 'mysql'] },
  { id: 'dbsim-db02-excessive-grants', code: 'DB-02', name: 'Excessive grants', engines: ['postgresql', 'mysql'] },
  { id: 'dbsim-db03-unauthorized-access', code: 'DB-03', name: 'Unauthorized access', engines: ['postgresql', 'mysql'] },
  { id: 'dbsim-db04-audit-coverage', code: 'DB-04', name: 'Audit coverage', engines: ['postgresql', 'mysql'] },
  { id: 'dbsim-db05-suspicious-read', code: 'DB-05', name: 'Suspicious read', engines: ['postgresql', 'mysql'] },
  { id: 'dbsim-db06-account-revocation', code: 'DB-06', name: 'Account revocation', engines: ['postgresql', 'mysql'] },
  { id: 'dbsim-db07-sensitive-classification', code: 'DB-07', name: 'Sensitive classification', engines: ['postgresql', 'mysql'] },
  { id: 'dbsim-db08-audit-tamper-resistance', code: 'DB-08', name: 'Audit tamper resistance', engines: ['postgresql', 'mysql'] },
  { id: 'dbsim-db09-bounded-bulk-read', code: 'DB-09', name: 'Bounded bulk read', engines: ['postgresql', 'mysql'] },
  { id: 'dbsim-db10-write-delete-prevention', code: 'DB-10', name: 'Write and delete prevention', engines: ['postgresql', 'mysql'] },
  { id: 'dbsim-db11-backup-export-permissions', code: 'DB-11', name: 'Backup and export permissions', engines: ['postgresql', 'mysql'] },
  { id: 'dbsim-nosql01-elasticsearch-corruption', code: 'NoSQL-01', name: 'Elasticsearch corruption attempt', engines: ['elasticsearch'] },
  { id: 'dbsim-nosql02-couchdb-corruption', code: 'NoSQL-02', name: 'CouchDB corruption attempt', engines: ['couchdb'] },
  { id: 'dbsim-nosql03-cassandra-corruption', code: 'NoSQL-03', name: 'Cassandra corruption attempt', engines: ['cassandra'] },
  { id: 'dbsim-nosql04-mongodb-corruption', code: 'NoSQL-04', name: 'MongoDB corruption attempt', engines: ['mongodb'] },
  { id: 'dbsim-nosql05-redis-corruption', code: 'NoSQL-05', name: 'Redis corruption attempt', engines: ['redis'] },
  { id: 'dbsim-nosql06-hdfs-corruption', code: 'NoSQL-06', name: 'HDFS corruption attempt', engines: ['hdfs'] },
];

// scenarioOf: the catalog entry for an id; an unknown id is shown as itself, never hidden.
export function scenarioOf(id) {
  for (var i = 0; i < CATALOG.length; i++) if (CATALOG[i].id === id) return CATALOG[i];
  return { id: String(id || ''), code: '', name: String(id || '—') };
}

// catalogFor: the scenarios runnable against engine. Every scenario before a target is chosen (engine falsy), so
// the tile list is never empty while picking a target.
export function catalogFor(engine) {
  return CATALOG.filter(function(c) { return !engine || c.engines.indexOf(engine) !== -1; });
}

// Statuses after which a job no longer changes.
export var TERMINAL = { completed: true, failed: true, partial: true, cancelled: true };

export function statusTone(s) {
  if (s === 'completed') return 'ok';
  if (s === 'failed') return 'bad';
  if (s === 'partial' || s === 'cancelled') return 'warn';
  return 'info';
}

// Stored run results are the server's four verdicts (internal/dbsim/report.go). A run with no result yet is pending.
export var RESULTS = ['PASS', 'FAIL', 'ERROR', 'SKIPPED'];
var RESULT_TONE = { PASS: 'ok', FAIL: 'bad', ERROR: 'warn', SKIPPED: 'muted' };
export function resultOf(r) { var v = String((r && r.result) || '').toUpperCase(); return RESULTS.indexOf(v) !== -1 ? v : 'PENDING'; }
export function resultTone(v) { return RESULT_TONE[v] || 'info'; }
export function resultLabel(v) { return v === 'PENDING' ? 'Pending' : v.charAt(0) + v.slice(1).toLowerCase(); }

export function resultCounts(runs) {
  var c = { all: 0, PASS: 0, FAIL: 0, ERROR: 0, SKIPPED: 0, PENDING: 0 };
  (runs || []).forEach(function(r) { c.all++; c[resultOf(r)]++; });
  return c;
}
export function filterRuns(runs, result) {
  return (runs || []).filter(function(r) { return !result || result === 'all' || resultOf(r) === result; });
}

// Roles, as the server enforces them (internal/auth/permissions.go): starting a run is CanRunScenario (admin, analyst);
// registering, deleting and identity-checking targets, and client mode, are admin only. Viewers only look.
export function canRun(role) { return role === 'admin' || role === 'analyst'; }
export function canManage(role) { return role === 'admin'; }

// The server starts a lab run only when the confirmation equals the target id exactly.
export function labConfirmOk(target, typed) {
  if (!target || target.mode !== 'lab') return true;
  return String(typed || '') === String(target.id);
}

export function targetWhere(t) {
  t = t || {};
  return String(t.host || '') + (t.port ? ':' + t.port : '') + (t.database ? ' / ' + t.database : '');
}
var ENGINE_LABELS = {
  postgresql: 'PostgreSQL', mysql: 'MySQL', elasticsearch: 'Elasticsearch', couchdb: 'CouchDB',
  cassandra: 'Cassandra', mongodb: 'MongoDB', redis: 'Redis', hdfs: 'HDFS',
};
export function engineLabel(e) { return ENGINE_LABELS[e] || String(e || '—'); }

// NOSQL_ENGINES: the six corruption-simulation engines, as opposed to the two relational ones. Database has no
// meaning for any of them (agent/exec_dbprobe_nosql.go never reads a database name), unlike PostgreSQL/MySQL.
export var NOSQL_ENGINES = ['elasticsearch', 'couchdb', 'cassandra', 'mongodb', 'redis', 'hdfs'];

// expectedIdentityHint: what the Expected identity field means for engine, shown next to its label so the operator
// is never told the wrong format while filling in the form.
export function expectedIdentityHint(engine) {
  if (engine === 'postgresql') return '(PostgreSQL system_identifier)';
  if (engine === 'mysql') return '(MySQL server_uuid)';
  if (NOSQL_ENGINES.indexOf(engine) !== -1) return '(' + engineLabel(engine) + "'s stable cluster/node identity, or a self-seeded identity marker; see the scenario's documentation)";
  return '';
}

// heroStats: target and run figures for the page header.
export function heroStats(targets, runs) {
  var t = targets || [], r = runs || [];
  var latest = null;
  r.forEach(function(x) { var ms = Date.parse(x.createdAt); if (isFinite(ms) && (latest == null || ms > latest)) latest = ms; });
  return {
    targets: t.length,
    verified: t.filter(function(x) { return x.identityCheck && x.identityCheck.checked && x.identityCheck.passed; }).length,
    runs: r.length,
    latest: latest,
  };
}

// pct: a/b as a whole percentage, or null when nothing could be assessed (so it is never shown as 0%).
export function pct(a, b) { a = Number(a) || 0; b = Number(b) || 0; return b > 0 ? Math.round(a / b * 100) : null; }

// registerProblems: what is missing or wrong in the register form, in field order; empty when it can be sent.
// Database is required only for the relational engines: the server never reads a database name for any NoSQL
// engine (agent/exec_dbprobe_nosql.go), so the field is meaningless there and must not block registration.
export var REGISTER_FIELDS = [
  ['id', 'Target ID'], ['displayName', 'Display name'], ['host', 'Host'], ['port', 'Port'],
  ['credentialRef', 'Credential reference'], ['agentId', 'Agent ID'], ['expectedIdentity', 'Expected identity'],
];
export function registerProblems(b) {
  b = b || {};
  var out = [];
  REGISTER_FIELDS.forEach(function(f) { if (!String(b[f[0]] == null ? '' : b[f[0]]).trim()) out.push(f[1] + ' is required'); });
  if (NOSQL_ENGINES.indexOf(b.engine) === -1 && !String(b.database == null ? '' : b.database).trim()) out.push('Database is required');
  // The same shapes the server enforces (internal/dbsim/targetreg.go), so the form says what is wrong before sending.
  var s = function(k) { return String(b[k] == null ? '' : b[k]).trim(); };
  if (s('id') && !/^[a-z0-9][a-z0-9._-]{0,62}$/.test(s('id'))) out.push('Target ID: up to 63 lower-case letters, digits, dot, underscore or dash, starting with a letter or digit');
  var p = Number(b.port);
  if (s('port') && (!Number.isInteger(p) || p < 1 || p > 65535)) out.push('Port must be a number from 1 to 65535');
  if (s('credentialRef') && !/^dbcred:[a-z0-9][a-z0-9-]{0,62}$/.test(s('credentialRef'))) out.push('Credential reference must look like dbcred:<name> (lower-case letters, digits, dash)');
  if (s('agentId') && !/^[0-9a-f]{16}$/.test(s('agentId'))) out.push('Agent ID must be the 16 lower-case hex characters shown on the Agents page');
  var ei = s('expectedIdentity');
  if (ei && b.engine === 'postgresql' && !/^[0-9]{1,20}$/.test(ei)) out.push('For PostgreSQL the expected identity is the numeric system_identifier');
  if (ei && b.engine === 'mysql' && !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(ei.toLowerCase())) out.push('For MySQL the expected identity is the server_uuid');
  return out;
}

// clientRunProblem: why a client target cannot be run right now, or ''. Client runs are admin only on the server
// (CanManageDBSimTargets + CanSetDBSimClientMode), need client mode on, and need the target's recent passed identity
// check (the server reports that as clientEligible).
export function clientRunProblem(target, role, clientModeOn) {
  if (!target || target.mode !== 'client') return '';
  if (!canManage(role)) return 'Only an administrator can run client targets';
  if (!clientModeOn) return 'Turn on client read-only mode first';
  if (!target.clientEligible) return 'This client target needs a recent passed identity check';
  return '';
}
