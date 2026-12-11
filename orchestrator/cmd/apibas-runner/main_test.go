package main

import (
	"encoding/json"
	"io"
	"os"
	"testing"

	"github.com/audspect/bas/internal/apibas/runnerproto"
)

func TestCheckTargetAllowsOnlyLoopbackOrListedHosts(t *testing.T) {
	for _, ok := range []string{"http://127.0.0.1:8099", "http://localhost:1", "http://[::1]:2"} {
		if err := checkTarget(ok, ""); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	if err := checkTarget("http://lab.internal:80", " other , lab.internal "); err != nil {
		t.Errorf("listed host refused: %v", err)
	}
	if err := checkTarget("http://example.com", "lab.internal"); err == nil {
		t.Error("an unlisted remote host must be refused")
	}
}

func TestSecretsFromEnvRequiresCustomerAndAdminTokens(t *testing.T) {
	t.Setenv("APIBAS_CUSTOMER_A_TOKEN", "BAS-SIM-A")
	t.Setenv("APIBAS_CUSTOMER_B_TOKEN", "BAS-SIM-B")
	t.Setenv("APIBAS_LAB_ADMIN_TOKEN", "")
	t.Setenv("APIBAS_CUSTOMER_A_REVOKED_TOKEN", "")
	if _, _, err := secretsFromEnv(); err == nil {
		t.Fatal("a missing admin token must be refused")
	}
	t.Setenv("APIBAS_LAB_ADMIN_TOKEN", "BAS-SIM-ADMIN")
	if _, admin, err := secretsFromEnv(); err != nil || admin != "BAS-SIM-ADMIN" {
		t.Fatalf("admin=%q err=%v", admin, err)
	}
}

// A job that cannot be run must come back as a failed result with a reason and no reports, never as success.
func TestRunJobWithAnUnreadableRequestWritesAFailedResult(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	code := runJob(t.TempDir() + "/absent.json")
	os.Stdout = old
	_ = w.Close()
	raw, _ := io.ReadAll(r)

	var res runnerproto.JobResult
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatalf("result is not JSON: %v (%s)", err, raw)
	}
	if code != 1 || res.Status != runnerproto.StatusFailed || res.Error == "" || len(res.Reports) != 0 {
		t.Fatalf("code=%d result=%+v", code, res)
	}
}

func TestFindScenarioRefusesAnUnknownID(t *testing.T) {
	if _, err := findScenario("API-BAS-NOPE-999"); err == nil {
		t.Fatal("an unknown scenario id must be an error")
	}
}
