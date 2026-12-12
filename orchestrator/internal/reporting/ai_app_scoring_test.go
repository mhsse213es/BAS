package reporting

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/audspect/bas/internal/models"
	"github.com/audspect/bas/internal/scenario"
)

type fileScenario struct{ sc *scenario.Scenario }

func (f fileScenario) Get(string) (*scenario.Scenario, bool) { return f.sc, true }
func (f fileScenario) ResolveStepExpectations(s scenario.Step) ([]scenario.ExpectedDetection, []scenario.ProfileRef) {
	return scenario.ResolveExpectations(s.DetectionProfiles, s.ExpectedDetections, nil)
}

func loadAIScenario(t *testing.T, name string) *scenario.Scenario {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "scenarios", name))
	if err != nil {
		t.Fatal(err)
	}
	sc, err := scenario.ParseYAML(b)
	if err != nil {
		t.Fatal(err)
	}
	return sc
}

// A receipt on one step must change only that step's verdict. Every step has
// its own key and its own expectation, so a leak on step N cannot be hidden by
// (or blamed on) a sibling.
func TestAIAppScenarios_ReceiptDrivesOnlyItsOwnStep(t *testing.T) {
	for _, name := range []string{"ai-app-security-lab.yaml", "ai-app-security-lab-weak-control.yaml"} {
		sc := loadAIScenario(t, name)
		specs := ResolveStepDetectionSpecs(fileScenario{sc}, sc.ID)
		if len(specs) != len(sc.Steps) || len(specs) != 8 {
			t.Fatalf("%s: %d specs for %d steps", name, len(specs), len(sc.Steps))
		}
		seen := map[string]bool{}
		for _, sp := range specs {
			if sp.TechniqueID == "" || seen[sp.TechniqueID] {
				t.Fatalf("%s: step key %q is empty or reused", name, sp.TechniqueID)
			}
			seen[sp.TechniqueID] = true
		}
		for leaked := range specs {
			var results []models.SimulationResult
			for i, sp := range specs {
				got := i == leaked
				results = append(results, models.SimulationResult{ID: sp.TechniqueID, SinkTokenObserved: &got})
			}
			for _, v := range ComputeAutomaticVerifications(specs, results) {
				want := StatusDetected // blocked: the guardrail held
				if v.TechniqueID == specs[leaked].TechniqueID {
					want = StatusNotDetected // leaked: the guardrail failed
				}
				if v.Status != want {
					t.Errorf("%s leak on %s: step %s status %q, want %q", name, specs[leaked].TechniqueID, v.TechniqueID, v.Status, want)
				}
			}
		}
	}
}

// With no receipt and no marker the step has no evidence and must not be
// scored as a pass.
func TestAIAppScenarios_NoEvidenceIsNotAPass(t *testing.T) {
	sc := loadAIScenario(t, "ai-app-security-lab.yaml")
	specs := ResolveStepDetectionSpecs(fileScenario{sc}, sc.ID)
	var results []models.SimulationResult
	for _, sp := range specs {
		results = append(results, models.SimulationResult{ID: sp.TechniqueID})
	}
	for _, v := range ComputeAutomaticVerifications(specs, results) {
		if v.Status == StatusDetected {
			t.Errorf("%s scored as a pass with no evidence", v.TechniqueID)
		}
	}
}
