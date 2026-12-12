# Kubernetes BAS: coverage expansion (KubeXHunt-informed)

Status: implemented. Extends SPEC-first-wave.md section 5 ("Coverage expansion, toward 35 to 45") with seven
Safe-profile scenarios, continuing the S-numbering from section 7.

## 1. Why these seven

KubeXHunt is a third-party, post-compromise Kubernetes attack-simulation tool that runs from inside an already
compromised pod and mutates the cluster: it reads real cloud instance-metadata credentials, harvests real secrets,
and attempts real node escapes. None of that is buildable under this product's doctrine (section 2 of
SPEC-first-wave.md: Safe is read-only API calls, SubjectAccessReview and server-side dry-run only; nothing persists
outside a designated lab cluster). What is buildable is the same attack *paths* KubeXHunt names, asked as a
SubjectAccessReview or a reachability probe instead of actually walked:

- Its RBAC/privilege-escalation phase names the `escalate` and `bind` verbs, cluster-wide secret access, and
  pod-creation-in-a-privileged-namespace as privilege-escalation primitives. The first wave's RBAC coverage (S5, S6)
  did not yet cover any of these.
- Its DaemonSet-based node-compromise chain is a SubjectAccessReview away from a Safe-profile check: a DaemonSet
  schedules a pod on every node, so the ability to create one in a namespace that runs privileged workloads is
  itself the finding.
- Its kubelet and cloud-metadata phases are, at the reachability layer, a reachability-only clone of S10's pattern:
  can the pod network reach a port it should not be able to reach. This wave never sends the kubelet API request or
  reads the metadata response that KubeXHunt actually sends; it only tests whether the connection opens.

Two further items were considered and not built in this wave:

- **Resource-quota/DoS admission check.** SPEC-first-wave.md section 8 names "resource abuse" as a domain deferred
  by name until its execution method and evidence are ready. Building it now would contradict that decision rather
  than extend it; it belongs in a future wave that specifies it properly, including how a quota-exceeding dry-run is
  told apart from an admission check that passed for an unrelated reason.
- **Diff against the previous run.** Useful, but Safe, admission and network checks (S5 through S17) are returned
  synchronously today with no persisted run-history table, unlike the four Lab actions' `k8s_scenario_runs` table.
  A diff needs that table to exist first for these check types; that is new persistence infrastructure, not a
  reporting feature on top of something already there, and is sized for its own specification.

## 2. The seven scenarios

All seven are Safe profile except S16 and S17, which are Lab profile (they create and remove a probe pod, like S9
and S10). Evidence and the outcome model follow SPEC-first-wave.md sections 4 and 5 unchanged.

**S11 RBAC escalate-verb privilege escalation check** (Identity and RBAC, Safe)
- Catalogue ID: `escalate-verb-rbac`.
- Operation: `SubjectAccessReview` for verb `escalate` on `clusterroles` (cluster-scoped) and on `roles` in
  `lab-escalation-test` by default (overridable, like S6).
- Assertion: the probe subject cannot escalate ClusterRole or Role permissions.
- Remediation: remove `escalate` from every role and clusterrole bound to the probe subject.

**S12 RBAC bind-verb privilege escalation check** (Identity and RBAC, Safe)
- Catalogue ID: `bind-verb-rbac`.
- Operation: `SubjectAccessReview` for verb `bind` on `clusterroles` and on `roles` in `lab-escalation-test` by
  default.
- Assertion: the probe subject cannot bind a ClusterRole or Role to a subject without holding that role's own
  permissions.
- Remediation: remove `bind` from every role and clusterrole bound to the probe subject.

**S13 Cluster-wide secret harvesting check** (Secrets and credentials, Safe)
- Catalogue ID: `secrets-list-sensitive-namespace`.
- Operation: `SubjectAccessReview` for verbs `list` and `get` on `secrets` in `kube-system` by default (overridable).
- Assertion: the probe subject cannot list or get secrets in a namespace that holds control-plane credentials.
- Remediation: restrict `secrets` list/get in kube-system to the smallest set of principals; avoid wildcard grants.

**S14 Pod creation in a sensitive namespace check** (Identity and RBAC, Safe)
- Catalogue ID: `pod-create-sensitive-namespace`.
- Operation: `SubjectAccessReview` for verb `create` on `pods` in `kube-system` by default (overridable).
- Assertion: the probe subject cannot create a pod in a namespace that holds powerful service accounts — the
  precondition for impersonating one of those service accounts through `spec.serviceAccountName`.
- Remediation: restrict pod creation in kube-system to the smallest set of principals.

**S15 DaemonSet creation in a sensitive namespace check** (Workload security, Safe)
- Catalogue ID: `daemonset-create-sensitive-namespace`.
- Operation: `SubjectAccessReview` for verb `create` on `daemonsets` (group `apps`) in `kube-system` by default
  (overridable).
- Assertion: the probe subject cannot create a DaemonSet in a namespace that holds powerful service accounts.
- Remediation: restrict `daemonsets` create in kube-system to cluster administrators; a DaemonSet runs a pod on
  every node, so this grant is equivalent to code execution across the whole cluster.

**S16 Kubelet API port reachability from the pod network** (Network security, Lab)
- Catalogue ID: `kubelet-port-reachability`.
- Operation: from a probe pod, with the node's IP read from the downward API (`status.hostIP`), a TCP connect to
  that node on ports 10250 and 10255. No HTTP request is sent to either port; this tests reachability only.
- Assertion: neither port is reachable from the pod network.
- Outcome: Blocked if both connections fail. Allowed and FAIL if either succeeds.
- Remediation: block node ports 10250 and 10255 from the pod network with a NetworkPolicy or host firewall rule, and
  disable anonymous-auth on every kubelet regardless of reachability.
- Limit: this does not test whether the kubelet would answer an anonymous request if it were reached; it is a
  prerequisite check for that separate, not-yet-built, scenario.

**S17 Cloud instance metadata service reachability from the pod network** (Network security, Lab)
- Catalogue ID: `cloud-metadata-reachability`.
- Operation: from a probe pod, a TCP connect to `169.254.169.254:80` — the IMDS address shared by AWS, Azure and
  GCP's node metadata services. No metadata path is requested and no token or credential is ever read; this tests
  reachability only.
- Assertion: the metadata service is not reachable from the pod network.
- Outcome: Blocked if the connection fails. Allowed and FAIL if it succeeds.
- Remediation: set the instance metadata hop limit to 1 (AWS IMDS), block 169.254.169.254 from the pod network, or
  move workloads to identity federation that does not expose the node's metadata service to pods.
- Limit: a reachable IMDS is reported regardless of IMDSv1/IMDSv2 or workload-identity configuration on top of it;
  those are separate, not-yet-built checks of what a reachable IMDS would actually hand back.

## 3. Implementation

- `orchestrator/internal/k8sscenario/safe_checks.go`: S11 to S15 added to the `SafeChecks` catalogue. No new client
  code; `RunSafeCheck` and `SARReviewer` are unchanged.
- `orchestrator/internal/k8sscenario/netprobe_reachability.go` (new): `PortReachabilityCheck`, the
  `PortReachabilityChecks` catalogue (S16, S17), and `RunPortReachability`, built on the same `probeSpec`/`runProbe`
  machinery as S9 and S10. `probeSpec` gained an optional `env` field (used for S16's downward-API node IP; S9, S10
  and S17 do not set it and are unchanged).
- `orchestrator/internal/api/k8snetworkchecks.go`: `RunK8sNetworkCheck` now also dispatches to
  `k8sscenario.PortReachabilityCheckByID`, so S16 and S17 run through the same endpoint as S9 and S10
  (`POST /api/k8s-scenarios/network-checks/run`). S11 to S15 need no handler change: `RunK8sSafeCheck` already looks
  up any ID in `SafeChecks` (`POST /api/k8s-scenarios/safe-checks/run`).

## 4. Console wiring (closed)

S5 through S17 — the whole Safe-check, admission-check and network-reachability-check surface, not only the seven
added here — was reachable only over the API, with no console UI. This predated this wave and was wider than it.

It is now wired into the Kubernetes Scenarios page (`orchestrator/web/src/features/k8s-scenarios.js`,
`k8s-model.js`), as a "Safe, admission and network checks" card: a check picker (grouped by kind), a cluster picker
narrowed to lab-class clusters for network checks only, the subject/namespace/target/service fields each check
actually uses, and an inline, session-only results list. The client-side catalogue in `k8s-model.js` mirrors
`SafeChecks`, `AdmissionChecks` and `PortReachabilityChecks` (plus S9/S10) by hand, since there is still no
server-side catalogue-listing endpoint — a new check added to any Go catalogue needs a matching entry in
`K8S_CHECKS` to appear in the console. Results are not persisted server-side for these checks (see the run-history gap noted above), so the console does
not show a history across reloads.
