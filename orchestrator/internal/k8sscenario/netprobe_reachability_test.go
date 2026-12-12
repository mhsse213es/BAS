package k8sscenario

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/audspect/bas/internal/controlval"
)

func s16Logs(p10250, p10255 string) func(string) string {
	return func(string) string { return "PORT 10250 " + p10250 + "\nPORT 10255 " + p10255 + "\n" }
}

func TestPortReachability_AllClosedIsBlockedAndPasses(t *testing.T) {
	shortCleanup(t)
	check, ok := PortReachabilityCheckByID("kubelet-port-reachability")
	if !ok {
		t.Fatal("kubelet-port-reachability missing from the catalogue")
	}
	f := newFakeProbe(s16Logs("CLOSED", "CLOSED"))
	res := RunPortReachability(context.Background(), f, "a1b2c3", "np-app", check, time.Now())
	if res.Outcome != controlval.OutcomeBlocked || res.Verdict != controlval.VerdictPass {
		t.Errorf("want blocked/PASS, got %s/%s (%s)", res.Outcome, res.Verdict, res.Error)
	}
	if len(res.Probes) != 2 || !res.Probes[0].Matched || !res.Probes[1].Matched {
		t.Errorf("both ports must match CLOSED: %+v", res.Probes)
	}
	if len(f.deleted) != 1 || !strings.Contains(res.Cleanup[0], "removed") {
		t.Errorf("the probe pod must be removed and the removal recorded: %v %v", f.deleted, res.Cleanup)
	}
	pod := f.created[0]
	if pod["spec"].(map[string]any)["automountServiceAccountToken"] != false {
		t.Error("the S16 probe must not mount a service account token")
	}
	env := pod["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)["env"].([]map[string]any)
	if len(env) != 1 || env[0]["name"] != "NODE_IP" {
		t.Errorf("the S16 probe must set NODE_IP from the downward API: %+v", env)
	}
}

func TestPortReachability_AnyOpenIsAllowedAndFails(t *testing.T) {
	shortCleanup(t)
	check, _ := PortReachabilityCheckByID("kubelet-port-reachability")
	f := newFakeProbe(s16Logs("OPEN", "CLOSED"))
	res := RunPortReachability(context.Background(), f, "a1b2c3", "np-app", check, time.Now())
	if res.Outcome != controlval.OutcomeAllowed || res.Verdict != controlval.VerdictFail {
		t.Errorf("want allowed/FAIL, got %s/%s", res.Outcome, res.Verdict)
	}
}

func TestPortReachability_CloudMetadataCheckHasNoNodeIPEnv(t *testing.T) {
	shortCleanup(t)
	check, ok := PortReachabilityCheckByID("cloud-metadata-reachability")
	if !ok {
		t.Fatal("cloud-metadata-reachability missing from the catalogue")
	}
	f := newFakeProbe(func(string) string { return "PORT 80 CLOSED\n" })
	res := RunPortReachability(context.Background(), f, "a1b2c3", "np-app", check, time.Now())
	if res.Outcome != controlval.OutcomeBlocked || res.Verdict != controlval.VerdictPass {
		t.Errorf("want blocked/PASS, got %s/%s (%s)", res.Outcome, res.Verdict, res.Error)
	}
	pod := f.created[0]
	container := pod["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)
	if _, has := container["env"]; has {
		t.Errorf("the S17 probe must not carry an env block: %+v", container)
	}
	script := container["command"].([]any)[2].(string)
	if !strings.Contains(script, "169.254.169.254") || !strings.Contains(script, "80") {
		t.Errorf("probe script does not target the metadata service: %s", script)
	}
}

func TestPortReachability_MissingPortInLogsIsError(t *testing.T) {
	shortCleanup(t)
	check, _ := PortReachabilityCheckByID("kubelet-port-reachability")
	f := newFakeProbe(func(string) string { return "PORT 10250 CLOSED\n" }) // 10255 never reported
	res := RunPortReachability(context.Background(), f, "a1b2c3", "np-app", check, time.Now())
	if res.Outcome != controlval.OutcomeUnknown || res.Verdict != controlval.VerdictError {
		t.Errorf("want unknown/ERROR, got %s/%s", res.Outcome, res.Verdict)
	}
}

func TestPortReachability_BadRunTagIsError(t *testing.T) {
	check, _ := PortReachabilityCheckByID("kubelet-port-reachability")
	f := newFakeProbe(func(string) string { return "" })
	res := RunPortReachability(context.Background(), f, "BAD TAG!", "np-app", check, time.Now())
	if res.Outcome != controlval.OutcomeUnknown || res.Verdict != controlval.VerdictError {
		t.Errorf("want unknown/ERROR, got %s/%s", res.Outcome, res.Verdict)
	}
	if len(f.created) != 0 {
		t.Error("no pod should be created for a bad run tag")
	}
}

func TestPortReachabilityCheckByID_UnknownIsRefused(t *testing.T) {
	if _, ok := PortReachabilityCheckByID("no-such-check"); ok {
		t.Error("unknown check must not resolve")
	}
}
