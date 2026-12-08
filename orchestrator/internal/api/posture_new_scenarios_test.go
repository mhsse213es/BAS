package api

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/audspect/bas/internal/scenario"
)

// The posture-only enterprise scenarios load through the real engine, verify their
// signatures, and expose the steps and verdict contract the posture runner needs.
func TestPostureScenarios_LoadAndDeclareSteps(t *testing.T) {
	eng := scenario.NewEngine(filepath.Join("..", "..", "..", "scenarios"))
	if err := eng.Load(); err != nil {
		t.Fatalf("engine load: %v", err)
	}
	for _, id := range []string{"windows-persistence-posture", "windows-east-west-host-firewall-posture", "windows-backup-posture", "windows-detection-prerequisites-posture", "windows-credential-protection-posture", "windows-execution-control-posture", "linux-ssh-hardening-posture", "linux-audit-logging-posture", "linux-account-privilege-posture", "linux-network-kernel-exposure-posture"} {
		sc, ok := eng.Get(id)
		if !ok {
			t.Fatalf("%s did not load (signature or parse)", id)
		}
		if sc.Executable {
			t.Fatalf("%s must be posture-only (executable: false)", id)
		}
		if len(sc.Steps) == 0 {
			t.Fatalf("%s has no steps", id)
		}
		for _, st := range sc.Steps {
			if st.Command == "" || st.TechniqueID == "" || st.CheckID == "" {
				t.Fatalf("%s step %q is missing command, technique or check id", id, st.Name)
			}
			// A step must emit a verdict. SKIP is a defined verdict for checks that
			// cannot be assessed on a host (for example an idle host with no logon
			// events), so it counts as a verdict alongside PASS and FAIL.
			if !strings.Contains(st.Command, "PASS:") && !strings.Contains(st.Command, "FAIL:") && !strings.Contains(st.Command, "SKIP:") {
				t.Fatalf("%s step %q does not emit a PASS, FAIL or SKIP verdict", id, st.Name)
			}
		}
	}
}
