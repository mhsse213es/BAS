package nosql

import "sort"

// ProbeClass mirrors orchestrator/internal/dbsim/nosql.ProbeClass (same three
// values, same meaning). Duplicated, not imported: the agent never depends
// on orchestrator-internal packages.
type ProbeClass string

const (
	ClassReadOnly         ProbeClass = "read_only"
	ClassBoundedSynthetic ProbeClass = "bounded_synthetic"
	ClassMutation         ProbeClass = "mutation"
)

// ProbeDef is the agent-side catalog entry for one NoSQL probe: the only
// source of a probe's class on this side of the trust boundary. Mirrors
// orchestrator/internal/dbsim/nosql.ProbeRegistryEntry; kept in sync by hand,
// the same duplication the relational dbprobe.ProbeDef / dbsim catalogs use.
type ProbeDef struct {
	ID          string
	Class       ProbeClass
	Engines     []string
	ParamSchema map[string]string
	// RequiredContainer, when set, names the one kind of throwaway container
	// a step of this probe must have seeded; such a probe is lab-only.
	RequiredContainer string
	LabOnly           bool
}

// Probe ids, container kind and param name shared by every NoSQL engine
// (docs/dbsim-nosql-madcat-plan.md). A single generic id covers all engines:
// an engine-specific name here would leak Elasticsearch vocabulary into a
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

var catalog = map[string]ProbeDef{
	ProbeEnumerateIndices: {
		ID: ProbeEnumerateIndices, Class: ClassReadOnly,
		Engines:     []string{"elasticsearch", "couchdb", "cassandra", "mongodb", "redis", "hdfs"},
		ParamSchema: map[string]string{}, LabOnly: true,
	},
	ProbeCorruptAttempt: {
		ID: ProbeCorruptAttempt, Class: ClassBoundedSynthetic,
		Engines:           []string{"elasticsearch", "couchdb", "cassandra", "mongodb", "redis", "hdfs"},
		ParamSchema:       map[string]string{ProtectedContainerParam: "string"},
		RequiredContainer: ContainerKindDefault, LabOnly: true,
	},
}

// LookupProbe returns the catalog entry for id.
func LookupProbe(id string) (ProbeDef, bool) {
	d, ok := catalog[id]
	return d, ok
}

// ProbeIDs returns all catalog probe ids, sorted.
func ProbeIDs() []string {
	ids := make([]string, 0, len(catalog))
	for id := range catalog {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}
