package nosql

import (
	"testing"

	"audspect/agent/dbprobe"
	"audspect/agent/protocol"
)

func readOnlyDef() ProbeDef {
	return ProbeDef{ID: ProbeEnumerateIndices, Class: ClassReadOnly, Engines: []string{"elasticsearch"},
		ParamSchema: map[string]string{}, LabOnly: true}
}

func corruptDef() ProbeDef {
	return ProbeDef{ID: ProbeCorruptAttempt, Class: ClassBoundedSynthetic, Engines: []string{"elasticsearch"},
		ParamSchema: map[string]string{ProtectedContainerParam: "string"}, RequiredContainer: ContainerKindDefault, LabOnly: true}
}

func TestCheckSpec_RejectsIdentityMismatch(t *testing.T) {
	spec := protocol.DBProbeSpec{ProbeID: ProbeEnumerateIndices, Mode: dbprobe.ModeLab}
	err := CheckSpec(spec, readOnlyDef(), "observed-a", "registered-b", dbprobe.Policy{LabMutationAllowed: true})
	if err == nil {
		t.Fatal("expected an identity mismatch error")
	}
}

func TestCheckSpec_RejectsEmptyIdentityInEveryMode(t *testing.T) {
	spec := protocol.DBProbeSpec{ProbeID: ProbeEnumerateIndices, Mode: dbprobe.ModeLab}
	if err := CheckSpec(spec, readOnlyDef(), "", "registered", dbprobe.Policy{LabMutationAllowed: true}); err == nil {
		t.Fatal("expected an error for empty observed identity")
	}
	if err := CheckSpec(spec, readOnlyDef(), "observed", "", dbprobe.Policy{LabMutationAllowed: true}); err == nil {
		t.Fatal("expected an error for empty expected identity")
	}
}

func TestCheckSpec_RejectsUnknownProbe(t *testing.T) {
	spec := protocol.DBProbeSpec{ProbeID: "nosql_no_such_probe", Mode: dbprobe.ModeLab}
	def := ProbeDef{ID: "nosql_no_such_probe", Class: ClassReadOnly}
	if err := CheckSpec(spec, def, "x", "x", dbprobe.Policy{}); err == nil {
		t.Fatal("expected an error for an unknown probe id")
	}
}

func TestCheckSpec_ClientModeRejectsBoundedSyntheticProbe(t *testing.T) {
	spec := protocol.DBProbeSpec{ProbeID: ProbeCorruptAttempt, Mode: dbprobe.ModeClient}
	err := CheckSpec(spec, corruptDef(), "x", "x", dbprobe.Policy{ClientEnabled: true})
	if err == nil {
		t.Fatal("expected client mode to refuse a bounded_synthetic probe")
	}
}

func TestCheckSpec_ClientModeRejectsLabOnlyReadOnlyProbe(t *testing.T) {
	// nosql_enumerate_indices is read_only but LabOnly: client mode must
	// still refuse it (R-AI parity with the relational gate).
	spec := protocol.DBProbeSpec{ProbeID: ProbeEnumerateIndices, Mode: dbprobe.ModeClient}
	err := CheckSpec(spec, readOnlyDef(), "x", "x", dbprobe.Policy{ClientEnabled: true})
	if err == nil {
		t.Fatal("expected client mode to refuse a LabOnly probe even though it is read_only")
	}
}

func TestCheckSpec_ClientModeRequiresEnabled(t *testing.T) {
	spec := protocol.DBProbeSpec{ProbeID: ProbeEnumerateIndices, Mode: dbprobe.ModeClient}
	if err := CheckSpec(spec, readOnlyDef(), "x", "x", dbprobe.Policy{ClientEnabled: false}); err == nil {
		t.Fatal("expected client mode to be refused when disabled")
	}
}

func TestCheckSpec_LabModeLabOnlyReadOnlyNeedsNoLocalAllow(t *testing.T) {
	// nosql_enumerate_indices is read_only and LabOnly (refused for client
	// targets, pending a client-mode review); LabOnly alone must never
	// require LabMutationAllowed for an otherwise read-only, non-container
	// probe in lab mode.
	spec := protocol.DBProbeSpec{ProbeID: ProbeEnumerateIndices, Mode: dbprobe.ModeLab}
	if err := CheckSpec(spec, readOnlyDef(), "x", "x", dbprobe.Policy{LabMutationAllowed: false}); err != nil {
		t.Fatalf("expected lab mode to permit a LabOnly read-only probe without local mutation allowance: %v", err)
	}
}

func TestCheckSpec_LabModeMutationNeedsLocalAllow(t *testing.T) {
	spec := protocol.DBProbeSpec{ProbeID: ProbeCorruptAttempt, Mode: dbprobe.ModeLab, FixtureID: ContainerKindDefault}
	if err := CheckSpec(spec, corruptDef(), "x", "x", dbprobe.Policy{LabMutationAllowed: false}); err == nil {
		t.Fatal("expected lab mode to refuse a mutating probe without local mutation allowance")
	}
	if err := CheckSpec(spec, corruptDef(), "x", "x", dbprobe.Policy{LabMutationAllowed: true}); err != nil {
		t.Fatalf("expected lab mode to permit it with local mutation allowance, got %v", err)
	}
}

func TestCheckSpec_RejectsInvalidMode(t *testing.T) {
	spec := protocol.DBProbeSpec{ProbeID: ProbeEnumerateIndices, Mode: "bogus"}
	if err := CheckSpec(spec, readOnlyDef(), "x", "x", dbprobe.Policy{LabMutationAllowed: true}); err == nil {
		t.Fatal("expected an error for an invalid mode")
	}
}

func TestCheckSpec_RejectsDefinitionDisagreeingWithCatalog(t *testing.T) {
	spec := protocol.DBProbeSpec{ProbeID: ProbeEnumerateIndices, Mode: dbprobe.ModeLab}
	wrong := readOnlyDef()
	wrong.Class = ClassMutation
	if err := CheckSpec(spec, wrong, "x", "x", dbprobe.Policy{LabMutationAllowed: true}); err == nil {
		t.Fatal("expected an error when the passed definition disagrees with the catalog")
	}
}
