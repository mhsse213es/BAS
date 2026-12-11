package nosql

import (
	"fmt"

	"audspect/agent/dbprobe"
	"audspect/agent/protocol"
)

// CheckSpec is the agent-side safety gate for NoSQL probes. It mirrors
// agent/dbprobe.CheckSpec's rules exactly (same reasons: "never trust on
// first use" identity check, mode/class gating) against the disjoint nosql
// catalog instead of the relational one -- the same duplication
// nosql.Authorize already uses on the orchestrator side for the same reason:
// a separate module, not a conditional inside the relational gate.
//
//   - The probe must exist in the catalog (the only source of a probe's
//     class) and def must agree with it; unknown ids are rejected in every
//     mode.
//   - The observed target identity must be non-empty and equal the
//     pre-registered expectedIdentity exactly, in every mode.
//   - Client mode needs p.ClientEnabled and only runs read_only probes.
//   - Lab mode runs read_only probes on identity alone; any other class, or
//     a LabOnly probe, also needs p.LabMutationAllowed.
func CheckSpec(spec protocol.DBProbeSpec, def ProbeDef, observedIdentity, expectedIdentity string, p dbprobe.Policy) error {
	if def.ID != spec.ProbeID {
		return fmt.Errorf("nosql: gate: probe definition %q does not match spec probe %q", def.ID, spec.ProbeID)
	}
	real, ok := LookupProbe(spec.ProbeID)
	if !ok {
		return fmt.Errorf("nosql: gate: unknown probe %q", spec.ProbeID)
	}
	if real.Class != def.Class {
		return fmt.Errorf("nosql: gate: probe %q definition class %q disagrees with catalog class %q",
			spec.ProbeID, def.Class, real.Class)
	}
	class := real.Class
	if expectedIdentity == "" || observedIdentity == "" {
		return fmt.Errorf("nosql: gate: target identity and registered identity must both be present")
	}
	if observedIdentity != expectedIdentity {
		return fmt.Errorf("nosql: gate: target identity does not match the registered identity")
	}
	// A container-aware probe seeds a per-run throwaway container, which
	// exists only in lab mode; refused elsewhere whatever its class says.
	if (real.RequiredContainer != "" || real.LabOnly) && spec.Mode != dbprobe.ModeLab {
		return fmt.Errorf("nosql: gate: %s mode refuses container-aware probe %q (lab only)", spec.Mode, spec.ProbeID)
	}
	// LabOnly alone never implies mutation -- it only means "refused outside
	// lab mode" (enforced above); a read-only, non-container probe that
	// happens to be LabOnly (e.g. nosql_enumerate_indices, pending a
	// client-mode review) must stay runnable in lab mode without
	// LabMutationAllowed.
	mutates := class != ClassReadOnly || spec.FixtureID != ""
	switch spec.Mode {
	case dbprobe.ModeLab:
		if mutates && !p.LabMutationAllowed {
			return fmt.Errorf("nosql: gate: lab mode refuses %s probe %q (container %q) without local mutation allowance", class, spec.ProbeID, spec.FixtureID)
		}
	case dbprobe.ModeClient:
		if !p.ClientEnabled {
			return fmt.Errorf("nosql: gate: client mode is disabled on this agent")
		}
		if mutates {
			return fmt.Errorf("nosql: gate: client mode refuses %s probe %q", class, spec.ProbeID)
		}
	default:
		return fmt.Errorf("nosql: gate: invalid mode %q", spec.Mode)
	}
	return nil
}
