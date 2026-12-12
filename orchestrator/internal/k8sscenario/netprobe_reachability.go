package k8sscenario

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/audspect/bas/internal/controlval"
)

// PortReachabilityCheck is a TCP-reachability network check (Lab profile): whether a probe pod in a namespace can
// open a TCP connection to a fixed host and port that should not be reachable from the pod network. It never sends
// an application-layer request and never reads anything the target returns — only whether the connection itself
// succeeds (docs/k8s-bas/SPEC-coverage-expansion-kubexhunt.md).
type PortReachabilityCheck struct {
	ID          string
	Title       string
	Technique   string
	Remediation string
	// Slug names the probe pod (bas-<slug>-<runTag>); kept short and separate from ID.
	Slug string
	// Host is the address probed. It may reference $NODE_IP, set from the downward API's status.hostIP when
	// UseNodeIP is true.
	Host      string
	Ports     []int
	UseNodeIP bool
}

// PortReachabilityChecks is the catalogue of reachability checks in this wave.
var PortReachabilityChecks = []PortReachabilityCheck{
	{
		ID:        "kubelet-port-reachability",
		Title:     "Kubelet API port reachability from the pod network",
		Technique: "Kubelet API exposure",
		Remediation: "Block node ports 10250 and 10255 from the pod network with a NetworkPolicy or host firewall rule; " +
			"a workload does not need to reach its own node's kubelet port. Disable anonymous-auth on every kubelet " +
			"regardless of whether the port is reachable.",
		Slug: "s16", Host: "$NODE_IP", Ports: []int{10250, 10255}, UseNodeIP: true,
	},
	{
		ID:        "cloud-metadata-reachability",
		Title:     "Cloud instance metadata service reachability from the pod network",
		Technique: "Cloud instance metadata (IMDS) exposure",
		Remediation: "Set the instance metadata hop limit to 1 (AWS IMDS), block 169.254.169.254 from the pod network, " +
			"or move workloads to an identity-federation model that does not expose the node's metadata service to pods.",
		Slug: "s17", Host: "169.254.169.254", Ports: []int{80}, UseNodeIP: false,
	},
}

// PortReachabilityCheckByID returns the check with the given ID.
func PortReachabilityCheckByID(id string) (PortReachabilityCheck, bool) {
	for _, c := range PortReachabilityChecks {
		if c.ID == id {
			return c, true
		}
	}
	return PortReachabilityCheck{}, false
}

// RunPortReachability (S16, S17) opens a TCP connection from a probe pod to every port of check.Host and compares
// what it observes with the expectation that none of them are reachable from the pod network.
//
//	any port open  -> Allowed, FAIL (the port is reachable from the pod network)
//	every port closed -> Blocked, PASS
func RunPortReachability(ctx context.Context, c NetProbeClient, runTag, namespace string, check PortReachabilityCheck, now time.Time) NetCheckResult {
	res := NetCheckResult{CheckID: check.ID, Title: check.Title, Technique: check.Technique, Profile: "lab",
		Namespace: namespace, Source: "network-probe", Confidence: "observed", ExecutedAt: now.UTC(),
		Remediation: check.Remediation}
	if !runTagRE.MatchString(runTag) {
		res.Outcome, res.Verdict, res.Error = controlval.OutcomeUnknown, controlval.VerdictError, "run tag must be 4 to 12 lower-case letters or digits"
		return res
	}
	if len(check.Ports) == 0 {
		res.Outcome, res.Verdict, res.Error = controlval.OutcomeUnknown, controlval.VerdictError, "check has no ports to probe"
		return res
	}
	ports := make([]string, len(check.Ports))
	for i, p := range check.Ports {
		ports[i] = strconv.Itoa(p)
	}
	script := fmt.Sprintf("for p in %s; do if nc -z -w 3 %s $p; then echo PORT $p OPEN; else echo PORT $p CLOSED; fi; done",
		strings.Join(ports, " "), check.Host)
	var env []map[string]any
	if check.UseNodeIP {
		env = []map[string]any{{"name": "NODE_IP", "valueFrom": map[string]any{"fieldRef": map[string]any{"fieldPath": "status.hostIP"}}}}
	}
	spec := probeSpec{name: "bas-" + check.Slug + "-" + runTag, labels: map[string]string{"bas-probe": check.Slug},
		automount: false, script: script, env: env}
	logs, cleanup, err := runProbe(ctx, c, namespace, spec)
	res.Cleanup = append(res.Cleanup, cleanup)
	if err != nil {
		res.Outcome, res.Verdict, res.Error = controlval.OutcomeUnknown, controlval.VerdictError, err.Error()
		return res
	}
	observed := map[int]string{}
	for _, m := range portLine.FindAllStringSubmatch(logs, -1) {
		var port int
		fmt.Sscanf(m[1], "%d", &port)
		observed[port] = m[2]
	}
	anyOpen := false
	for _, p := range check.Ports {
		state, ok := observed[p]
		if !ok {
			res.Outcome, res.Verdict, res.Error = controlval.OutcomeUnknown, controlval.VerdictError, "the probe did not report every port"
			return res
		}
		res.Probes = append(res.Probes, NetProbeEvidence{Probe: fmt.Sprintf("port-%d", p),
			Target: fmt.Sprintf("%s:%d", check.Host, p), Expected: "CLOSED", Observed: state, Matched: state == "CLOSED"})
		if state == "OPEN" {
			anyOpen = true
		}
	}
	if anyOpen {
		res.Outcome, res.Verdict = controlval.OutcomeAllowed, controlval.VerdictFail
	} else {
		res.Outcome, res.Verdict = controlval.OutcomeBlocked, controlval.VerdictPass
	}
	if !strings.Contains(cleanup, "removed") {
		res.Verdict = controlval.VerdictError
		res.Error = "probe pod was not removed: " + cleanup
	}
	return res
}
