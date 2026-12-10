package dbsim

import (
	"errors"
	"testing"
)

// TestRegistrationNormalize_NoSQLEngines confirms the six NoSQL
// corruption-simulation engines (docs/dbsim-nosql-madcat-plan.md) register
// with their default port and accept any non-empty identity string, since no
// engine-specific identity format is enforced until that engine's own phase
// lands (targetreg.go Normalize, the identity switch's trailing comment).
func TestRegistrationNormalize_NoSQLEngines(t *testing.T) {
	cases := []struct {
		engine   string
		wantPort int
	}{
		{"elasticsearch", 9200},
		{"couchdb", 5984},
		{"cassandra", 9042},
		{"mongodb", 27017},
		{"redis", 6379},
		{"hdfs", 9870},
	}
	for _, c := range cases {
		r := validPGReg()
		r.ID, r.Engine, r.Port = "nosql-"+c.engine, c.engine, 0
		r.ExpectedIdentity = "placeholder-identity-" + c.engine

		got, err := r.Normalize()
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", c.engine, err)
		}
		if got.Port != c.wantPort {
			t.Errorf("%s: got port %d, want %d", c.engine, got.Port, c.wantPort)
		}
		if got.ExpectedIdentity != r.ExpectedIdentity {
			t.Errorf("%s: identity was altered: got %q, want %q", c.engine, got.ExpectedIdentity, r.ExpectedIdentity)
		}
	}
}

// TestRegistrationNormalize_NoSQLEngineStillRequiresIdentity confirms the
// "never trust on first use" rule (an empty expected identity is refused) is
// not accidentally relaxed for an engine with no format check of its own.
func TestRegistrationNormalize_NoSQLEngineStillRequiresIdentity(t *testing.T) {
	r := validPGReg()
	r.ID, r.Engine, r.Port, r.ExpectedIdentity = "nosql-redis-1", "redis", 0, ""
	if _, err := r.Normalize(); !errors.Is(err, ErrTargetInvalid) {
		t.Fatalf("expected ErrTargetInvalid for an empty identity, got %v", err)
	}
}
