package nosql

import (
	"fmt"
	"strings"
	"time"

	"github.com/audspect/bas/internal/dbsim"
)

// AuthInput carries the per-dispatch inputs to Authorize. Mirrors
// dbsim.AuthInput; kept as its own type so this package never depends on the
// relational probe registry dbsim.Authorize re-validates against internally.
type AuthInput struct {
	// ClientGate reports the Admin-enabled client mode setting (default off).
	// Nil means off: client mode is refused (fail closed).
	ClientGate dbsim.ClientModeGate
	// MutationApproved is the scenario-level approval for non-read_only probes.
	MutationApproved bool
	// Container is true when the step names a container to seed. Seeding one
	// mutates the lab target, so it is gated as a mutation whatever the
	// probe's class is, same rule as dbsim.AuthInput.Fixture (R-AI).
	Container bool
	RunExpiry time.Time // required; zero is refused
	Now       time.Time // zero means time.Now()
}

// clientModeOn reads the gate fail closed: a nil gate, or one that panics, is
// OFF. Mirrors dbsim's unexported clientModeOn (targets.go) so this leaf
// package never imports dbsim's internals, only its exported Target/gate
// types.
func clientModeOn(g dbsim.ClientModeGate) (on bool) {
	if g == nil {
		return false
	}
	defer func() {
		if recover() != nil {
			on = false
		}
	}()
	return g.ClientModeEnabled()
}

// Authorize is the orchestrator-side gate for the NoSQL corruption-simulation
// probes, mirroring dbsim.Authorize's trust boundary exactly (spec section 8,
// R4, R6, R8 as applied by docs/dbsim-nosql-madcat-plan.md): a probe must
// exist in this registry and the entry must agree with it; a run with no or
// an expired expiry is refused; every target needs a registered identity;
// client mode needs the gate on, a verified read-only identity and a
// read_only probe; lab mode runs read_only probes on identity alone, and any
// other class (or a container-aware probe) also needs a confirmed lab
// target and the scenario's mutation approval.
//
// t.AgentID is checked for non-emptiness only (its exact format was already
// enforced by targetreg.Normalize at registration; this gate does not
// re-validate shapes dbsim's own registration path already guarantees).
func Authorize(t dbsim.Target, def ProbeRegistryEntry, in AuthInput) error {
	if in.RunExpiry.IsZero() {
		return fmt.Errorf("nosql: authorize: run has no expiry")
	}
	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	if !now.Before(in.RunExpiry) {
		return fmt.Errorf("nosql: authorize: run expired")
	}
	real, ok := LookupProbeEntry(def.ID)
	if !ok {
		return fmt.Errorf("nosql: authorize: unknown probe %q", def.ID)
	}
	if real.Class != def.Class {
		return fmt.Errorf("nosql: authorize: probe %q entry class %q disagrees with registry class %q",
			def.ID, def.Class, real.Class)
	}
	class := real.Class
	supported := false
	for _, e := range real.Engines {
		if e == t.Engine {
			supported = true
		}
	}
	if !supported {
		return fmt.Errorf("nosql: authorize: probe %q does not support engine %q", def.ID, t.Engine)
	}
	if strings.TrimSpace(t.ExpectedIdentity) == "" {
		return fmt.Errorf("nosql: authorize: target %q has no pre-registered identity", t.ID)
	}
	if strings.TrimSpace(t.AgentID) == "" {
		return fmt.Errorf("nosql: authorize: target %q is not bound to an agent (re-register it)", t.ID)
	}
	containerAware := real.RequiredContainer != ""
	if (containerAware || real.LabOnly) && t.Mode != dbsim.ModeLab {
		return fmt.Errorf("nosql: authorize: probe %q is lab-only (target mode %q)", def.ID, t.Mode)
	}
	switch t.Mode {
	case dbsim.ModeLab:
		// LabOnly alone never requires mutation approval -- it only means
		// "refused for client targets" (enforced above); a read-only,
		// non-container probe that happens to be LabOnly (e.g.
		// nosql_enumerate_indices, pending a client-mode review) must stay
		// approvable without blanket mutation approval.
		if class != ClassReadOnly || in.Container || containerAware {
			if !t.LabConfirmed {
				return fmt.Errorf("nosql: authorize: %s probe %q requires a confirmed lab target", class, def.ID)
			}
			if !in.MutationApproved {
				return fmt.Errorf("nosql: authorize: %s probe %q requires scenario mutation approval", class, def.ID)
			}
		}
	case dbsim.ModeClient:
		if !clientModeOn(in.ClientGate) {
			return fmt.Errorf("nosql: authorize: client mode is disabled")
		}
		if !t.ReadOnlyIdentityVerified {
			return fmt.Errorf("nosql: authorize: client target %q read-only identity not verified", t.ID)
		}
		if class != ClassReadOnly || in.Container {
			return fmt.Errorf("nosql: authorize: client mode refuses %s probe %q", class, def.ID)
		}
	default:
		return fmt.Errorf("nosql: authorize: invalid mode %q", t.Mode)
	}
	return nil
}
