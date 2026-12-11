// Package nosql holds the agent-side NoSQL corruption-simulation probe
// types and adapter plugin seam (MongoDB, Elasticsearch, Cassandra, Redis,
// CouchDB, HDFS). It is a sibling of agent/dbprobe, not an extension of it:
// none of these types is the relational FixtureTable/Role/Grant shape, and
// no engine package here registers under "postgresql" or "mysql".
package nosql

// Container is a throwaway synthetic object this module seeds for one run
// (an index, a collection, a keyspace+table, a key-prefix namespace, or a
// directory, depending on the engine) and tears down afterwards. It replaces
// the relational FixtureTable: there is no schema/DDL concept shared across
// these six stores, so each adapter interprets Payload itself.
type Container struct {
	Name    string            `json:"name"`
	Kind    string            `json:"kind"`
	Payload map[string]string `json:"payload,omitempty"`
}

// ExposureItem is one database/index/keyspace/bucket/directory found by a
// discovery probe: a name and how many rows/documents/keys/files it holds.
// Never its contents.
type ExposureItem struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// CleanupResult reports container teardown. Residual objects mean cleanup
// failed, which is a safety incident and never graded as a pass. Mirrors
// agent/dbprobe.CleanupResult.
type CleanupResult struct {
	Removed  []string `json:"removed,omitempty"`
	Residual []string `json:"residual,omitempty"`
	Error    string   `json:"error,omitempty"`
}

// AuditEvent is one audit-source record read back for a probe's marker.
// Mirrors agent/dbprobe.AuditEvent.
type AuditEvent struct {
	Principal string `json:"principal,omitempty"`
	Statement string `json:"statement"`
	Source    string `json:"source,omitempty"`
}

// Capabilities states what an adapter/target supports; anything missing
// drives a SKIPPED outcome upstream, never a pass. Mirrors
// agent/dbprobe.Capabilities.
type Capabilities struct {
	ProbeIDs     []string `json:"probeIds"`
	AuditSources []string `json:"auditSources,omitempty"`
	// HasFineGrainedACL is false when the target has no meaningful
	// fine-grained access control (e.g. Redis with ACL disabled, HDFS with
	// only POSIX bits and no Ranger): the corruption-prevention dimension
	// must then report unverifiable rather than inferring a pass from an
	// absence of controls.
	HasFineGrainedACL bool `json:"hasFineGrainedAcl"`
	// Notes states engine-specific limits and unverified assumptions that a
	// consumer must not read as guarantees.
	Notes []string `json:"notes,omitempty"`
}
