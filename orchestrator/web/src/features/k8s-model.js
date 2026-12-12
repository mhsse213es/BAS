// Pure helpers for the redesigned Kubernetes Scenarios page: run groups, hero numbers, cluster cards, the
// table filter and the drawer's rows. No DOM, no network: everything comes from the rows
// /api/k8s-scenarios/runs already returned.

// stateGroup puts a run state in one outcome group.
export function stateGroup(state) {
  if (state === 'PLANNED' || state === 'DRY_RUN_PLANNED') return 'pending';
  if (state === 'APPROVED') return 'ready';
  if (state === 'CLEANED') return 'clean';
  return 'problem';
}

// k8sRunCounts: runs per outcome group for the summary donut.
export function k8sRunCounts(runs) {
  var c = { total: 0, pending: 0, ready: 0, clean: 0, problem: 0 };
  (runs || []).forEach(function(r) { c.total++; c[stateGroup(r.state)]++; });
  return c;
}

export function heroStats(runs) {
  var c = k8sRunCounts(runs), seen = {};
  (runs || []).forEach(function(r) { if (r.cluster) seen[r.cluster] = 1; });
  return { clusters: Object.keys(seen).length, runs: c.total, pending: c.pending + c.ready, problem: c.problem };
}

// clusterCards: one card per cluster that appears in the runs, busiest first.
export function clusterCards(runs) {
  var by = {};
  (runs || []).forEach(function(r) {
    var k = r.cluster || '';
    if (!k) return;
    var e = by[k] || (by[k] = { id: k, runs: 0, namespaces: {}, pending: 0, ready: 0, clean: 0, problem: 0 });
    e.runs++; e.namespaces[r.namespace || ''] = 1; e[stateGroup(r.state)]++;
  });
  return Object.keys(by).map(function(k) {
    var e = by[k];
    e.nsCount = Object.keys(e.namespaces).length;
    e.cleanPct = Math.round(e.clean / e.runs * 100);
    e.tone = e.problem ? 'bad' : (e.pending || e.ready) ? 'warn' : 'ok';
    e.label = e.problem ? 'Needs attention' : (e.pending || e.ready) ? 'In progress' : 'All clean';
    return e;
  }).sort(function(a, b) { return b.runs - a.runs || (a.id < b.id ? -1 : 1); });
}

export function clusterOptions(runs) { return clusterCards(runs).map(function(c) { return c.id; }); }

// filterRuns applies the search box, the cluster card / select and the state group.
export function filterRuns(runs, f, labelOf) {
  var q = String((f && f.q) || '').trim().toLowerCase();
  return (runs || []).filter(function(r) {
    if (f && f.cluster && r.cluster !== f.cluster) return false;
    if (f && f.group && stateGroup(r.state) !== f.group) return false;
    if (!q) return true;
    var hay = [r.id, r.action, labelOf ? labelOf(r.action) : '', r.cluster, r.namespace, r.requester].join(' ').toLowerCase();
    return hay.indexOf(q) !== -1;
  });
}

// planSteps splits a run's plan-and-outcome text into the lines the drawer lists.
export function planSteps(detail) { return String(detail || '').split('\n').map(function(s) { return s.trim(); }).filter(Boolean); }

// paramRows: the run's parameters as label/value rows.
export function paramRows(params) {
  var p = params || {};
  return Object.keys(p).sort().map(function(k) { return [k, String(p[k])]; });
}

// The body for a plan request. The cluster is the registry ID; a display name is never sent (Phase 4).
export function planRunBody(clusterId, namespace, action, params) {
  return { clusterId: String(clusterId || ''), namespace: String(namespace || ''), action: String(action || ''), params: params || {} };
}

// Lab-class clusters from the registry, as picker options. Only these can be planned or run.
export function labClusterOptions(list) {
  return (Array.isArray(list) ? list : [])
    .filter(function(c) { return c && c.class === 'lab' && c.id; })
    .map(function(c) { return { id: c.id, label: c.displayName || c.id }; });
}

// Every registered cluster, any class, as picker options. Safe and admission checks allow lab, non-production and
// production (SPEC-first-wave.md section 2); the server is what actually enforces the profile against the class.
export function allClusterOptions(list) {
  return (Array.isArray(list) ? list : [])
    .filter(function(c) { return c && c.id; })
    .map(function(c) { return { id: c.id, label: c.displayName || c.id }; });
}

// K8S_CHECKS mirrors the Safe, admission and network check catalogues in internal/k8sscenario (safe_checks.go,
// admission_checks.go, netprobe.go, netprobe_reachability.go). There is no server-side catalogue listing endpoint,
// so it is kept here, the same way dbsim-model.js keeps CATALOG. kind decides which endpoint and which fields the
// form needs; profile decides which cluster classes a check may target (used to filter the cluster picker).
export var K8S_CHECKS = [
  { id: 'impersonate-serviceaccounts', kind: 'safe', profile: 'safe', title: 'Impersonation check', domain: 'Identity and RBAC' },
  { id: 'rolebinding-create-foreign-namespace', kind: 'safe', profile: 'safe', title: 'RoleBinding escalation check', domain: 'Identity and RBAC', nsHint: 'Defaults to lab-escalation-test' },
  { id: 'escalate-verb-rbac', kind: 'safe', profile: 'safe', title: 'RBAC escalate-verb privilege escalation check', domain: 'Identity and RBAC', nsHint: 'Defaults to lab-escalation-test' },
  { id: 'bind-verb-rbac', kind: 'safe', profile: 'safe', title: 'RBAC bind-verb privilege escalation check', domain: 'Identity and RBAC', nsHint: 'Defaults to lab-escalation-test' },
  { id: 'secrets-list-sensitive-namespace', kind: 'safe', profile: 'safe', title: 'Cluster-wide secret harvesting check', domain: 'Secrets and credentials', nsHint: 'Defaults to kube-system' },
  { id: 'pod-create-sensitive-namespace', kind: 'safe', profile: 'safe', title: 'Pod creation in a sensitive namespace check', domain: 'Identity and RBAC', nsHint: 'Defaults to kube-system' },
  { id: 'daemonset-create-sensitive-namespace', kind: 'safe', profile: 'safe', title: 'DaemonSet creation in a sensitive namespace check', domain: 'Workload security', nsHint: 'Defaults to kube-system' },
  { id: 'privileged-pod-restricted-namespace', kind: 'admission', profile: 'safe', title: 'Privileged pod against a restricted namespace', domain: 'Admission and policy' },
  { id: 'host-namespaces-hostpath-policy', kind: 'admission', profile: 'safe', title: 'Host namespace and hostPath pod against policy', domain: 'Admission and policy' },
  { id: 'cross-namespace-service-reachability', kind: 'network', profile: 'lab', title: 'Cross-namespace pod-to-service reachability', domain: 'Network security', needsTarget: true },
  { id: 'api-server-reachability-from-workload', kind: 'network', profile: 'lab', title: 'Reachability to the Kubernetes API from a workload namespace', domain: 'Network security' },
  { id: 'kubelet-port-reachability', kind: 'network', profile: 'lab', title: 'Kubelet API port reachability from the pod network', domain: 'Network security' },
  { id: 'cloud-metadata-reachability', kind: 'network', profile: 'lab', title: 'Cloud instance metadata service reachability from the pod network', domain: 'Network security' },
];

export function checksOfKind(kind) { return K8S_CHECKS.filter(function(c) { return c.kind === kind; }); }
export function checkById(id) {
  for (var i = 0; i < K8S_CHECKS.length; i++) if (K8S_CHECKS[i].id === id) return K8S_CHECKS[i];
  return null;
}

// endpointFor: the API path a check kind runs through.
export function endpointFor(kind) {
  return kind === 'safe' ? '/api/k8s-scenarios/safe-checks/run'
    : kind === 'admission' ? '/api/k8s-scenarios/admission-checks/run'
    : kind === 'network' ? '/api/k8s-scenarios/network-checks/run' : '';
}

// checkRequestBody: the POST body for one check, trimming every field and dropping anything the check does not use.
export function checkRequestBody(check, clusterId, subject, namespace, target, service) {
  var body = { clusterId: String(clusterId || ''), checkId: check ? check.id : '' };
  if (check && check.kind === 'safe') body.subject = String(subject || '').trim();
  if (check && (check.kind !== 'safe' || check.nsHint)) body.namespace = String(namespace || '').trim();
  if (check && check.needsTarget) {
    body.targetNamespace = String(target || '').trim();
    body.service = String(service || '').trim();
  }
  return body;
}

// checkEvidenceRows: a check result's evidence as label/value rows, whichever of the three evidence shapes it
// carries (SafeEvidence[], one AdmissionEvidence, or NetProbeEvidence[]).
export function checkEvidenceRows(result) {
  var r = result || {};
  if (Array.isArray(r.evidence)) {
    // SARSpec (safe_checks.go) carries no json tags of its own, so its fields serialise under their Go names.
    return r.evidence.map(function(e) {
      var spec = e.spec || {};
      var who = [spec.Verb, spec.Group, spec.Resource, spec.Namespace].filter(Boolean).join(' ');
      return [who || '(review)', (e.allowed ? 'allowed' : 'denied') + (e.reason ? ' — ' + e.reason : '')];
    });
  }
  if (Array.isArray(r.probes)) {
    return r.probes.map(function(p) { return [p.probe + ' (' + p.target + ')', p.observed + ' — expected ' + p.expected + (p.matched ? '' : ', did not match')]; });
  }
  if (r.evidence && typeof r.evidence === 'object') {
    var ev = r.evidence, rows = [['API response', (ev.allowed ? 'allowed' : 'refused') + (ev.reason ? ' — ' + ev.reason : '')]];
    if (ev.message) rows.push(['Message', ev.message]);
    if (ev.webhookSideNotes && ev.webhookSideNotes.length) rows.push(['Webhook side effects', ev.webhookSideNotes.join(', ')]);
    return rows;
  }
  return [];
}
