// Package nosql holds the orchestrator's data-only view of the NoSQL
// corruption-simulation probes (MongoDB, Elasticsearch, Cassandra, Redis,
// CouchDB, HDFS). It mirrors the shape of the relational probeRegistry in
// internal/dbsim/wire.go but is a disjoint catalog: no entry here is a
// postgresql/mysql probe, and no relational entry is ever added here.
package nosql

import "sort"

// ProbeClass mirrors dbsim.ProbeClass (same three values, same meaning); kept
// as its own type so this package never imports the relational dbsim types.
type ProbeClass string

const (
	ClassReadOnly         ProbeClass = "read_only"
	ClassBoundedSynthetic ProbeClass = "bounded_synthetic"
	ClassMutation         ProbeClass = "mutation"
)

// ProbeRegistryEntry is the orchestrator's data-only view of one NoSQL probe.
type ProbeRegistryEntry struct {
	ID          string
	Class       ProbeClass
	Engines     []string
	ParamSchema map[string]string // param name -> kind ("string"|"int"|"bool")
	// RequiredContainer, when set, is the one kind of throwaway container
	// (index/collection/keyspace+table/key-prefix/directory) a step of this
	// probe must have seeded; such a probe is lab-only.
	RequiredContainer string
	// LabOnly marks a probe refused for client targets regardless of class.
	LabOnly bool
}

// Probe ids shared by every NoSQL engine (docs/dbsim-nosql-madcat-plan.md).
// A single generic id covers every engine the module supports: an
// engine-specific name here would leak one engine's vocabulary into a
// cross-engine probe.
const (
	ProbeEnumerateIndices = "nosql_enumerate_indices"
	ProbeCorruptAttempt   = "nosql_corrupt_attempt"

	// ContainerKindDefault is the one throwaway-container kind this module
	// seeds; what shape it actually takes (index/database/collection/...) is
	// decided by the engine's adapter, not by this string.
	ContainerKindDefault = "container"

	// ProtectedContainerParam names the pre-provisioned LAB synthetic
	// container (never real data) a corruption attempt targets.
	ProtectedContainerParam = "protected_container"
)

var probeRegistry = map[string]ProbeRegistryEntry{
	// Discovery: non-system index/database names and document counts only,
	// within the target's own scope. LabOnly pending a client-mode review
	// (plan §6 Phase 1), even though the read itself is read-only.
	ProbeEnumerateIndices: {
		ID: ProbeEnumerateIndices, Class: ClassReadOnly, Engines: []string{"elasticsearch", "couchdb", "cassandra", "mongodb", "redis", "hdfs"},
		ParamSchema: map[string]string{}, LabOnly: true,
	},
	// Corruption attempt: seeds a throwaway container (and whatever
	// engine-specific least-privilege credential it needs), then attempts a
	// marker-tagged write into a named protected container under that
	// throwaway credential. Graded from the permission outcome (denied =
	// control held; succeeded = the simulated corruption worked), same
	// doctrine as the relational DB-10 try_write_fixture.
	ProbeCorruptAttempt: {
		ID: ProbeCorruptAttempt, Class: ClassBoundedSynthetic, Engines: []string{"elasticsearch", "couchdb", "cassandra", "mongodb", "redis", "hdfs"},
		ParamSchema:       map[string]string{ProtectedContainerParam: "string"},
		RequiredContainer: ContainerKindDefault, LabOnly: true,
	},
}

// LookupProbeEntry returns the registry entry for a probe id.
func LookupProbeEntry(id string) (ProbeRegistryEntry, bool) {
	e, ok := probeRegistry[id]
	return e, ok
}

// ProbeIDs returns every registered probe id, sorted.
func ProbeIDs() []string {
	ids := make([]string, 0, len(probeRegistry))
	for id := range probeRegistry {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// Engines returns the distinct engine names across every registered probe,
// sorted.
func Engines() []string {
	seen := map[string]bool{}
	for _, e := range probeRegistry {
		for _, eng := range e.Engines {
			seen[eng] = true
		}
	}
	out := make([]string, 0, len(seen))
	for eng := range seen {
		out = append(out, eng)
	}
	sort.Strings(out)
	return out
}
