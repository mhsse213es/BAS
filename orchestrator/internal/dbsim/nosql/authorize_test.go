package nosql

import (
	"testing"
	"time"

	"github.com/audspect/bas/internal/dbsim"
)

func validTarget() dbsim.Target {
	return dbsim.Target{
		ID: "es-lab-1", Engine: "elasticsearch", Host: "es1.lab", Port: 9200,
		CredentialRef: "dbcred:es-lab", AgentID: "0123456789abcdef",
		Mode: dbsim.ModeLab, ExpectedIdentity: "cluster-uuid-abc", LabConfirmed: true,
	}
}

func validInput() AuthInput {
	return AuthInput{MutationApproved: true, RunExpiry: time.Now().Add(time.Hour)}
}

func TestAuthorize_ReadOnlyLabNeedsNoApproval(t *testing.T) {
	probeRegistry["fake_read"] = ProbeRegistryEntry{ID: "fake_read", Class: ClassReadOnly, Engines: []string{"elasticsearch"}}
	defer delete(probeRegistry, "fake_read")

	in := validInput()
	in.MutationApproved = false
	if err := Authorize(validTarget(), probeRegistry["fake_read"], in); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestAuthorize_LabOnlyReadOnlyNeedsNoApproval(t *testing.T) {
	// nosql_enumerate_indices is ClassReadOnly but LabOnly=true (refused for
	// client targets, pending a client-mode review); LabOnly alone must
	// never require mutation approval for an otherwise read-only probe.
	probeRegistry["fake_labonly_read"] = ProbeRegistryEntry{ID: "fake_labonly_read", Class: ClassReadOnly, Engines: []string{"elasticsearch"}, LabOnly: true}
	defer delete(probeRegistry, "fake_labonly_read")

	in := validInput()
	in.MutationApproved = false
	tgt := validTarget()
	tgt.LabConfirmed = false
	if err := Authorize(tgt, probeRegistry["fake_labonly_read"], in); err != nil {
		t.Fatalf("unexpected error for a LabOnly read-only probe without mutation approval or a confirmed lab target: %v", err)
	}
}

func TestAuthorize_BoundedSyntheticLabNeedsMutationApproval(t *testing.T) {
	probeRegistry["fake_mut"] = ProbeRegistryEntry{ID: "fake_mut", Class: ClassBoundedSynthetic, Engines: []string{"elasticsearch"}}
	defer delete(probeRegistry, "fake_mut")

	tgt := validTarget()
	in := validInput()
	in.MutationApproved = false
	if err := Authorize(tgt, probeRegistry["fake_mut"], in); err == nil {
		t.Fatal("expected an error without mutation approval")
	}
	in.MutationApproved = true
	if err := Authorize(tgt, probeRegistry["fake_mut"], in); err != nil {
		t.Fatalf("unexpected error with mutation approval: %v", err)
	}
}

func TestAuthorize_BoundedSyntheticLabNeedsLabConfirmed(t *testing.T) {
	probeRegistry["fake_mut2"] = ProbeRegistryEntry{ID: "fake_mut2", Class: ClassBoundedSynthetic, Engines: []string{"elasticsearch"}}
	defer delete(probeRegistry, "fake_mut2")

	tgt := validTarget()
	tgt.LabConfirmed = false
	if err := Authorize(tgt, probeRegistry["fake_mut2"], validInput()); err == nil {
		t.Fatal("expected an error for an unconfirmed lab target")
	}
}

func TestAuthorize_RequiredContainerRefusedOutsideLab(t *testing.T) {
	probeRegistry["fake_container"] = ProbeRegistryEntry{
		ID: "fake_container", Class: ClassReadOnly, Engines: []string{"elasticsearch"}, RequiredContainer: "index",
	}
	defer delete(probeRegistry, "fake_container")

	tgt := validTarget()
	tgt.Mode = dbsim.ModeClient
	tgt.ReadOnlyIdentityVerified = true
	if err := Authorize(tgt, probeRegistry["fake_container"], validInput()); err == nil {
		t.Fatal("expected a container-aware probe to be refused for a client target")
	}
}

func TestAuthorize_ClientModeNeedsGateVerifiedIdentityAndReadOnly(t *testing.T) {
	probeRegistry["fake_client"] = ProbeRegistryEntry{ID: "fake_client", Class: ClassReadOnly, Engines: []string{"elasticsearch"}}
	defer delete(probeRegistry, "fake_client")

	tgt := validTarget()
	tgt.Mode = dbsim.ModeClient
	tgt.ReadOnlyIdentityVerified = true
	in := validInput()
	in.ClientGate = dbsim.StaticClientGate(true)
	if err := Authorize(tgt, probeRegistry["fake_client"], in); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Gate off.
	in.ClientGate = dbsim.StaticClientGate(false)
	if err := Authorize(tgt, probeRegistry["fake_client"], in); err == nil {
		t.Fatal("expected an error when the client-mode gate is off")
	}

	// Identity not verified.
	in.ClientGate = dbsim.StaticClientGate(true)
	tgt.ReadOnlyIdentityVerified = false
	if err := Authorize(tgt, probeRegistry["fake_client"], in); err == nil {
		t.Fatal("expected an error when the target's read-only identity is not verified")
	}
}

func TestAuthorize_ClientModeRefusesNonReadOnly(t *testing.T) {
	probeRegistry["fake_client_mut"] = ProbeRegistryEntry{ID: "fake_client_mut", Class: ClassBoundedSynthetic, Engines: []string{"elasticsearch"}}
	defer delete(probeRegistry, "fake_client_mut")

	tgt := validTarget()
	tgt.Mode = dbsim.ModeClient
	tgt.ReadOnlyIdentityVerified = true
	in := validInput()
	in.ClientGate = dbsim.StaticClientGate(true)
	if err := Authorize(tgt, probeRegistry["fake_client_mut"], in); err == nil {
		t.Fatal("expected client mode to refuse a non-read_only probe")
	}
}

func TestAuthorize_RefusesUnknownProbe(t *testing.T) {
	if err := Authorize(validTarget(), ProbeRegistryEntry{ID: "no-such-probe", Class: ClassReadOnly}, validInput()); err == nil {
		t.Fatal("expected an error for an unregistered probe")
	}
}

func TestAuthorize_RefusesUnsupportedEngine(t *testing.T) {
	probeRegistry["fake_engine_scope"] = ProbeRegistryEntry{ID: "fake_engine_scope", Class: ClassReadOnly, Engines: []string{"cassandra"}}
	defer delete(probeRegistry, "fake_engine_scope")

	if err := Authorize(validTarget(), probeRegistry["fake_engine_scope"], validInput()); err == nil {
		t.Fatal("expected an error: target engine elasticsearch is not in the probe's engine list")
	}
}

func TestAuthorize_RefusesMissingIdentityAndExpiredRun(t *testing.T) {
	probeRegistry["fake_id"] = ProbeRegistryEntry{ID: "fake_id", Class: ClassReadOnly, Engines: []string{"elasticsearch"}}
	defer delete(probeRegistry, "fake_id")

	tgt := validTarget()
	tgt.ExpectedIdentity = ""
	if err := Authorize(tgt, probeRegistry["fake_id"], validInput()); err == nil {
		t.Fatal("expected an error for a target with no pre-registered identity")
	}

	in := validInput()
	in.RunExpiry = time.Now().Add(-time.Minute)
	if err := Authorize(validTarget(), probeRegistry["fake_id"], in); err == nil {
		t.Fatal("expected an error for an expired run")
	}
}
