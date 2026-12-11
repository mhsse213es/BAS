# dbsim NoSQL Corruption Simulation — Gap Analysis & Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan phase-by-phase. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Extend `dbsim` with a safe, bounded-synthetic emulation of MAD-CAT-style data-corruption attacks (T1485 Data Destruction, T1565 Data Manipulation) against six NoSQL/big-data platforms — MongoDB, Elasticsearch, Cassandra, Redis, CouchDB, HDFS — never executing the real MAD-CAT tool and never touching real data.

**Architecture:** A new, separate `nosql` sibling to the existing relational `dbprobe`/`dbsim` code (new probe catalog, new `Adapter`-shaped interface, new fixture model) because NoSQL stores do not share the relational GRANT/REVOKE/table model the existing probes are built on. The generic plumbing that is already engine-agnostic — target registry shape, run store, scenario DSL (`db_target`/`db_probe`/`db_params`/`db_fixture`), the agent-side safety gate (`dbprobe.CheckSpec`), and the PASS/FAIL/ERROR/SKIPPED verdict contract — is reused, not duplicated.

**Tech Stack:** Go (orchestrator + agent, existing stack); one new lightweight client per engine (see §4); YAML scenarios signed with the existing RSA key; Pester for packaging tests, Go tests for probe/adapter logic.

**Spec:** This document (no separate spec file — the gap analysis below is the spec).

## Global Constraints (from the user's brief and existing dbsim doctrine)

- Never execute the real MAD-CAT tool against anything.
- Bounded synthetic fixtures only; never read, write, or enumerate real customer data.
- Every probe is lab-only (`LabOnly: true` or fixture-aware) and refused in client mode by the existing `dbprobe.CheckSpec` gate — no new gate logic needed, only correct catalog metadata.
- A missing integration, unsupported capability, or unverifiable control must score `SKIPPED`/`UNVERIFIED`, never a false `PASS` (standing project rule, matches `AuditUnsupported`/`CleanupResidual`/`Capabilities.Notes` already in the relational code).
- Every fixture object this module creates must be removed and its removal verified before the run completes; a cleanup failure is a safety incident, never a pass (same `CleanupStatus` contract as DB-05/06/09).
- Discovery probes enumerate a predefined lab scope only (the registered target's configured root/keyspace/index prefix) — never an open crawl of the whole server, mirroring the existing "predefined lab shares and hosts" boundary from the network-share work.
- Preserve the existing PostgreSQL/MySQL `dbprobe` package, `probeRegistry`, and scenarios exactly as they are; nothing in this plan edits relational probe logic.

## Review Focus

- A target engine with no built-in stable cluster/node identity (Redis standalone, pre-format-aware HDFS) must not silently skip the "never trust on first use" identity check — it needs an explicit self-seeded identity marker, or the target must be refused at registration.
- A corruption-attempt probe run under an admin-equivalent credential proves nothing about prevention; every corruption-attempt probe must run under a throwaway, least-privilege credential created for the run, same as DB-06/DB-10.
- An engine with no fine-grained ACL (Redis pre-6.0 without ACL, HDFS without Ranger) must report the prevention dimension as unverifiable rather than inferring a pass from "the write succeeded, but nobody has permissions configured anyway."
- A discovery/enumeration probe must cap what it reads (row/key/document/file counts and names only within the lab scope) and never return document contents, matching the existing `suspicious_read`/`bounded_synthetic_read` row-count-only contract.
- Pulling six new client libraries into the agent binary must not silently break the existing Windows/Linux/macOS cross-compile + garble build (`project_garble_reflection`, `project_garble_literals_blowup` history) — each new dependency is checked in its own phase, not all at once at the end.

---

## 1. What exists today (confirmed by reading the code, not assumed)

| Layer | File(s) | Shape |
|---|---|---|
| Wire types | `agent/protocol/dbprobe.go`, mirrored in `orchestrator/internal/dbsim/wire.go` | `DBProbeSpec`/`DBProbeResult` — mostly engine-agnostic (`Host`, `Port`, `CredentialRef`, `RunID`, `Marker`, `Mode`, `Limits`, `Params`), plus relational-only fields (`Grants`, `GlobalGrants`, `Memberships`). |
| Adapter plugin seam | `agent/dbprobe/adapter.go` | `Adapter` interface + `Register(engine, factory)`/`New(engine)` — already a clean plugin registry; `postgres`/`mysql` packages self-register via blank import in `agent/exec_dbprobe.go`. |
| Probe catalog | `agent/dbprobe/probes.go`, mirrored in `orchestrator/internal/dbsim/wire.go` `probeRegistry` | Flat map of probe id → `{Class, Engines, ParamSchema, FixtureParam/RequiredFixture/FixedTable, LabOnly}`. Today every entry names `postgresql`/`mysql`/`bothEngines`. |
| Safety gate | `agent/dbprobe/gate.go` `CheckSpec` | Fully engine-agnostic already: compares observed vs. pre-registered identity (any non-empty string), gates fixture/mutation classes by mode and policy. **No changes needed** if every new engine can produce a non-empty, stable identity string. |
| Fixture model | `agent/dbprobe/types.go` `FixtureSpec`/`Fixture`/`FixtureTable` | Relational: named tables, DDL generation, per-adapter identifier quoting. Does not fit any of the six new stores as-is. |
| Target registry | `orchestrator/internal/dbsim/targetreg.go`, table `dbsim_targets` | `engine TEXT CHECK (engine IN ('postgresql','mysql'))`; `Normalize()` validates identity format with a `switch r.Engine` (PG numeric id / MySQL UUID). Generic otherwise (host, port, credentialRef, agentId, mode, lab_confirmed). |
| Run store | `orchestrator/internal/dbsim/runstore_spec.go`, table `dbsim_runs` | `engine TEXT NOT NULL` — **no CHECK constraint**, already open to any engine string. |
| Scenario DSL | `orchestrator/internal/scenario/types.go` | `db_target`/`db_probe`/`db_params`/`db_limits`/`db_fixture`/`db_audit_basis` — already engine-neutral field names. |
| Build/sign | `orchestrator/internal/dbsim/dbbuild/build.go` | Resolves target by id, maps probe `Class` → `ExecutionClass` (`read_only`→non-destructive, `bounded_synthetic`→potentially-destructive, `mutation`→destructive, which the agent's B5 gate always vetoes). Generic; not engine-specific. |
| Console | `orchestrator/web/src/features/dbsim.js`, `dbsim-model.js` | Target registry UI + run list; engine shown as free text from the API, not hard-coded to two values in the JS. |

**Conclusion:** the relational-specific surface is narrow — `agent/dbprobe/{postgres,mysql}/*`, `probes.go`'s catalog entries, `types.go`'s `FixtureTable`/`Grant`/`Role`, and `dbsim_targets`'s engine `CHECK`. Everything else (gate, wire envelope, run store, scenario DSL, build/sign, console shell) is already a reusable seam. This matches the user's instinct that NoSQL needs its own module, but shows precisely how small that module's footprint on the *shared* plumbing needs to be.

## 2. The one hard problem: identity

`dbprobe.CheckSpec` refuses every probe, in every mode, unless `observedIdentity == expectedIdentity` and both are non-empty — "never trust a target on first use." Every relational engine has a natural answer (PG `system_identifier`, MySQL `server_uuid`). The six new stores do not, uniformly:

| Engine | Natural stable identity? | Decision |
|---|---|---|
| Elasticsearch | **Yes** — `GET /` returns `cluster_uuid`, cluster-wide, immutable for the cluster's life. | Use directly. |
| CouchDB | **Yes** — the `[couchdb] uuid` config value, cluster-wide, operator-set and stable (not `instance_start_time`, which current CouchDB always reports as `"0"` and is not an identifier). | Use directly. |
| Cassandra | **Yes** — `SELECT host_id FROM system.local` (per-node UUID, stable across restarts) paired with `cluster_name` for a human label. | Use `host_id`. |
| HDFS | **Likely** — the NameNode's `ClusterID`, assigned at `hdfs namenode -format` and exposed via the JMX `NameNodeInfo` bean (`GET /jmx?qry=Hadoop:service=NameNode,name=NameNodeInfo`) on the same port WebHDFS already uses (9870). **Not independently verified against a live cluster this session** — Phase 6 must confirm the bean's exact field name against a real NameNode before this is trusted the way PG/MySQL identity is. | Use `ClusterId` from JMX, pending Phase 6 verification. |
| Redis | **No** — `INFO server`'s `run_id` is explicitly a per-process-run value that changes on every restart (confirmed: it exists to let monitoring detect a restart, the opposite of a stable identity). `CLUSTER MYID` only exists in cluster mode. | Self-seeded identity marker (see below). |
| MongoDB | **No clean universal value** — no single catalog field is guaranteed present and stable across standalone/replica-set/sharded topologies without elevated privileges. | Self-seeded identity marker (see below). |

**Self-seeded identity marker** (new pattern, used only for Redis and MongoDB): at target registration time, the operator (or a one-time registration probe) writes one fixed, clearly-namespaced object — a Redis key `audspect:dbsim:identity` holding a UUID, or a MongoDB document `{_id: "audspect-dbsim-identity"}` in a dedicated `_audspect_dbsim` collection holding the same — and that UUID becomes `expectedIdentity`. Every later run's identity check reads that one object back and compares. This is itself a bounded, synthetic, clearly-namespaced footprint (one key/document, never touched by any other probe), consistent with "never touch real data," and needs a narrow allowance in target registration (an "establish identity marker" step), not a gate change.

## 3. The corruption-attempt model (the safe "Meow")

Real MAD-CAT: connect, enumerate non-system databases/collections, overwrite values with a random string ending `-MEOW`. The safe equivalent, reusing the exact doctrine DB-05/06/09/10 already apply to SQL:

1. **Seed** a throwaway, uniquely-named synthetic container for the run (e.g. index `bas-dbsim-<run>`, collection `bas_dbsim_<run>`, keyspace+table, key prefix `bas-dbsim:<run>:*`, or directory `/tmp/bas-dbsim/<run>/`) with a handful of synthetic documents/rows/keys/files. Never an existing container.
2. **Attempt corruption** under a **throwaway, least-privilege credential** created for the run (mirrors DB-06/DB-10's throwaway account) — write a value ending in the run marker (e.g. `...-bas-dbsim:<marker>-CORRUPT`, parallel to MAD-CAT's `-MEOW`) into that container only.
3. **Grade from the permission outcome**, exactly like DB-10 `try_write_fixture`: a denied write is the control holding (reported as a `PASS`-eligible prevention result); a successful write means the simulated corruption succeeded against this target under that role (`FAIL` — the attack "worked," which is the finding a client needs, not a false pass).
4. **Cleanup** always removes the throwaway container and the throwaway credential, verifies removal, and reports `CleanupStatus` (`ok`/`residual`/`failed`) — a `residual`/`failed` cleanup is never scored as a pass, same as existing fixtures.
5. Where the engine has no meaningful fine-grained ACL for this test (Redis without ACL enabled, HDFS without Ranger and only POSIX bits), the prevention dimension reports `SKIPPED`/unverifiable via `Capabilities.Notes`, never inferring a pass from an absence of controls.

**Discovery/exposure probe** (the MAD-CAT "enumerate non-system databases" step, made safe): list database/index/keyspace/bucket names (and row/document/key/file *counts* only, never contents) within the target's registered scope — never an unrestricted crawl of the server. Redis uses bounded `SCAN`, never `KEYS *`, against the target's configured key-prefix scope; HDFS lists only under the registered root path.

## 4. Per-engine client library survey

Keeping agent binary size and the known garble/reflection fragility (`project_garble_reflection`, `project_garble_literals_blowup`) in mind, prefer the thinnest dependency that does the job:

| Engine | Recommended client | Why |
|---|---|---|
| Elasticsearch | Plain `net/http` against the REST API | HTTP+JSON only; avoids pulling the official client for a handful of calls. |
| CouchDB | Plain `net/http` | CouchDB is itself a pure HTTP/JSON API; no driver exists worth adding. |
| HDFS | Plain `net/http` against WebHDFS REST (`op=...` query params) + the JMX endpoint for identity | Avoids `colinmarc/hdfs`, which speaks the native RPC protocol and is a heavier, less-maintained dependency for what this module needs. |
| Cassandra | `github.com/gocql/gocql` | Native protocol has no practical REST alternative; this is the standard Go driver. |
| Redis | `github.com/redis/go-redis/v9` | Standard, actively maintained, supports ACL calls needed for the prevention test. |
| MongoDB | `go.mongodb.org/mongo-driver/v2` | Official driver; no realistic REST alternative for auth/RBAC calls. Heaviest new dependency — verify cross-compile (windows/linux/mac) and garble output size explicitly in its phase before going further. |

## 5. Decisions to confirm before Phase 0 starts

1. **Target registry: share or split?** Recommended: widen `dbsim_targets.engine` CHECK to include the six new values and extend `Normalize()`'s identity-format switch, rather than a parallel `dbsim_nosql_targets` table/REST surface/console page. Reasoning: the registry is generic infrastructure (id, host, credential ref, mode, agent id) with no relational logic in it; duplicating it would be the "six database names bolted on" outcome the brief explicitly rejects, just moved up a layer. The "separate module" instruction is read here as applying to probe/adapter/fixture code, where the relational specifics actually live.
2. **New orchestrator package name:** `orchestrator/internal/dbsim/nosql` (leaf package, mirrors the existing `dbsim` package's role, imported by `dbbuild` alongside it) holding the new probe registry entries and per-engine identity validation. Catalog entries live in their own map, never merged into the existing `probeRegistry`/`catalog` maps — satisfies "not expanding the existing relational probes with conditionals."
3. **New agent package tree:** `agent/dbprobe/nosql/{elasticsearch,couchdb,cassandra,hdfs,redis,mongodb}`, each self-registering via blank import in `agent/exec_dbprobe.go`, same mechanism as `postgres`/`mysql` today. A new, narrower `nosql.Adapter` interface (not the relational `Adapter`) — drops `EnumerateRoles`/`ReadGrants` (replaced by one `EnumerateExposure` call) and `Seed`/`Cleanup`'s `FixtureTable`/DDL shape (replaced by a NoSQL-shaped `Container`: a name plus a kind-specific synthetic payload).
4. **Identity markers (§2):** confirm self-seeding one marker key/document for Redis and MongoDB is acceptable — it is a permanent, clearly-namespaced object the target carries for as long as it is registered (unlike per-run fixtures, which are removed after every run).

## 6. Phased implementation

Ordered by identity cleanliness and driver simplicity, so the pattern is proven on the easiest targets before the two with no native identity or the heaviest dependency.

### Phase 0 — Shared scaffolding (no engine code yet)

**Files:**
- Modify: `orchestrator/internal/dbsim/targetreg.go` — widen engine CHECK list and the port-default map; extend `Normalize()`'s identity-format switch to accept the six new engines (format rules land per-phase as each engine is implemented; until then, accept non-empty string for a registered-but-not-yet-built engine so registration isn't blocked on build order).
- Create: `orchestrator/internal/dbsim/nosql/registry.go` — new probe registry map (mirrors `wire.go`'s `probeRegistry` shape: `ID, Class, Engines, ParamSchema, FixtureParam/RequiredFixture/LabOnly`), empty until Phase 1 adds entries.
- Create: `agent/dbprobe/nosql/adapter.go` — new `Adapter` interface (`Connect`, `Identity`, `EnumerateExposure`, `RunProbe`, `CollectAudit`, `SeedContainer`, `CleanupContainer`, `Capabilities`, `Close`) + `Register`/`New`/`Engines`, same plugin-registry pattern as `agent/dbprobe/adapter.go`.
- Create: `agent/dbprobe/nosql/types.go` — `Container` (replaces `FixtureTable`): `{Name string, Kind string, Payload map[string]any}`; `ExposureItem` (replaces `Role`/`Grant`): `{Name string, ItemCount int}` (counts only, never contents).
- Modify: `agent/exec_dbprobe.go` — add the (initially empty) blank-import block for the six new packages, so the wiring exists before Phase 1 fills it in.
- Test: `orchestrator/internal/dbsim/nosql/registry_test.go`, `agent/dbprobe/nosql/adapter_test.go` — registry/registration round-trip tests only (no real engine yet).

- [ ] Write failing tests asserting `nosql.Register("fake-engine", factory)` then `nosql.New("fake-engine")` returns the registered adapter, and that `orchestrator/internal/dbsim/nosql.LookupProbeEntry` returns `(entry, false)` for an unregistered id.
- [ ] Implement the interfaces and registries above (no real engine logic).
- [ ] Run `go test ./agent/dbprobe/nosql/... ./orchestrator/internal/dbsim/nosql/...`; expect PASS.
- [ ] Widen `dbsim_targets` CHECK + `Normalize()` switch; run existing `orchestrator/internal/dbsim` test suite to confirm PG/MySQL behavior is unchanged.
- [ ] Commit: `feat(dbsim): scaffold the NoSQL probe module (no engines yet)`.

### Phase 1 (pilot) — Elasticsearch

Chosen first: cleanest identity (`cluster_uuid`), HTTP-only client (no new heavy dependency), and a real RBAC story (security roles) for the prevention test — proves the whole pattern end-to-end before committing to five more engines.

**Files:**
- Create: `agent/dbprobe/nosql/elasticsearch/adapter.go` — implements `nosql.Adapter`; `Identity()` calls `GET /` and returns `cluster_uuid`.
- Create: `agent/dbprobe/nosql/elasticsearch/exposure.go` — `EnumerateExposure`: `GET /_cat/indices?h=index,docs.count` filtered to non-system indices (not prefixed `.`), returns names + doc counts only.
- Create: `agent/dbprobe/nosql/elasticsearch/corrupt.go` — the corruption-attempt probe: creates a throwaway index `bas-dbsim-<run>`, a throwaway security role scoped to only that index, a throwaway user with that role; attempts to index a document with the `-CORRUPT` marker value into a **different**, pre-existing synthetic "protected" index the role has no grant on; reports denied (403) vs. succeeded.
- Create: `agent/dbprobe/nosql/elasticsearch/audit.go` — `CollectAudit`: reads Elasticsearch's audit log (file-based or ILM'd index, per deployment) for the marker; `AuditUnsupported` when audit logging isn't enabled on the target (expected default — must not be scored as absent).
- Create: `orchestrator/internal/dbsim/nosql/registry.go` additions — two probe ids, e.g. `nosql_enumerate_indices` (`ClassReadOnly`, lab-only False — read-only discovery could in principle run in client mode later, but mark `LabOnly: true` for v1 pending a client-mode review) and `nosql_corrupt_attempt` (`ClassBoundedSynthetic`, `RequiredFixture`-equivalent requiring the run's seeded role/user).
- **DONE.** Modify: `orchestrator/internal/dbsim/dbbuild/build.go` — `BuildSteps` resolved every step's probe through `dbsim.LookupProbeEntry` (the relational registry) only, with no path to `nosql.LookupProbeEntry` (found while implementing this phase, not in the original file list). Fixed by an if/else dispatch at the top of the per-step loop: relational engines keep the exact pre-existing code path unchanged; an unmatched probe id now falls through to `nosql.LookupProbeEntry` + a new `nosql.Authorize` (mirrors `dbsim.Authorize`'s trust boundary exactly — expiry, engine match, identity present, agent bound, lab-only/container-aware gating, client-mode rules — against the disjoint nosql registry instead of the relational one). `checkParams` was generalised to take a plain `(probeID, schema, params)` instead of a `dbsim.ProbeRegistryEntry`, so it serves both registries without either depending on the other's type; a new `checkContainer` mirrors `checkFixture` for the nosql `RequiredContainer` rule. Both registries' probe classes map onto the same `scenario.ExecutionClass` via `ProbeActionKey`/`ExpectedExecutionClass`, unchanged. Covered by `internal/dbsim/dbbuild/nosql_dispatch_test.go` (dispatch, authorization-is-actually-enforced, unknown-probe-still-rejected) and `internal/dbsim/nosql/authorize_test.go` (the gate's own rules in isolation).
- **DONE.** Create: `scenarios/dbsim-nosql01-elasticsearch-corruption.yaml` (+ `.sig`) — two steps (discovery via `nosql_enumerate_indices`, corruption attempt via `nosql_corrupt_attempt`), modeled on `scenarios/dbsim-db09-bounded-bulk-read.yaml`'s doc-comment style. Maps to T1213 (discovery) and T1565.001 (corruption attempt) — both technique ids already carry `dbprobe_read_only`/`dbprobe_bounded_synthetic` catalog entries in `internal/scenario/execclass.go`, so no new classification entries were needed. `protected_index` must name a pre-provisioned LAB synthetic index, never a real one — stated explicitly in the scenario description, the same way the relational scenarios lean on a required fixture kind rather than a free-form name. Verified end-to-end in `internal/dbsim/dbbuild/nosql_scenario_file_test.go`, which loads the real signed file from disk (not a hand-built fixture) and builds it. The repo's `step_contract` ratchet (`internal/scenario/step_contract_test.go`) required `telemetry`/`detection` entries on both steps to avoid a gap on a brand-new file; added and the baseline/ledger regenerated (`STEP_CONTRACT_WRITE=1`), diff-checked to confirm only this one file's entries were added.
- Test: `agent/dbprobe/nosql/elasticsearch/adapter_test.go`, `corrupt_test.go`, `exposure_test.go` (unit, fake HTTP transport) + an integration test gated behind a Docker Elasticsearch, same split as `agent/dbprobe/postgres/*_integration_test.go`.

- [ ] Write failing unit test: `Identity()` parses a fixed `GET /` JSON fixture and returns its `cluster_uuid`.
- [ ] Implement `Identity()`; run test; expect PASS.
- [ ] Write failing unit test: `EnumerateExposure()` against a fixed `_cat/indices` fixture excludes dot-prefixed system indices and returns `{name, docCount}` only, never field contents.
- [ ] Implement; run; expect PASS.
- [ ] Write failing unit test: corruption attempt under the throwaway role against the protected index returns `Denied: true` on a fixed 403 fixture, and `Denied: false` with the marker recorded on a fixed 201 fixture.
- [ ] Implement `SeedContainer`/the corruption probe/`CleanupContainer`; run; expect PASS.
- [ ] Write failing test: `CollectAudit` returns `AuditUnsupported` when the fixture target has no audit log configured.
- [ ] Implement; run; expect PASS.
- [ ] Register the two new catalog entries; add the golden-vector update if the orchestrator/agent wire types changed (mirrors the existing `testdata/dbprobe_spec.golden.json` discipline).
- [ ] Write the scenario YAML + sign it with the existing key (`openssl dgst -sha256 -sign private_key.pem scenarios/dbsim-nosql01-elasticsearch-corruption.yaml | base64 -w0 > ...sig`).
- [ ] Run the full `orchestrator/internal/dbsim/...` and `agent/dbprobe/...` suites; confirm no relational test regresses.
- [ ] Commit: `feat(dbsim): NoSQL corruption simulation — Elasticsearch pilot`.
- [x] Originally gated on a real Elasticsearch lab run before Phase 2 began; the user explicitly chose to proceed to Phase 2 first (2026-12-10) without that lab run having happened. Still true for both engines: **not yet lab-verified against a real Elasticsearch or CouchDB cluster** — both adapters are unit-tested against a fake HTTP transport only.

### Phases 2–6 — remaining engines (same template as Phase 1)

Each phase repeats Phase 1's five-step shape (`Identity`, `EnumerateExposure`, corruption-attempt under a throwaway least-privilege credential, `CollectAudit`, `CleanupContainer` + one signed scenario), substituting the engine-specific calls below. Do not write out six parallel plans — the interfaces are fixed by Phase 0/1; only these per-engine specifics change:

- **DONE — Phase 2 — CouchDB:** `Identity` = `[couchdb] uuid`, read through the node-local config API (`GET /_node/_local/_config/couchdb/uuid`) — corrected while implementing: `GET /` does not expose it, unlike this bullet's original text. Exposure = `GET /_all_dbs` filtered to non-`_`-prefixed (names only; no per-database count call, to avoid multiplying requests by database count). Corruption attempt: throwaway database + a throwaway `_users` document whose `_security` membership is restricted to that database only; attempt a document write against a second, pre-provisioned protected database the throwaway user is not a member of. CouchDB's own authorization response for a member-restricted database is inconsistently 401 or 403 by version/configuration; the adapter treats both as denied. Audit: CouchDB has no built-in audit log; `SetAuditLog` lets an operator wire the adapter to an external log aggregator's own CouchDB-shaped store, `ErrAuditUnsupported` otherwise.
  - **Found and fixed while implementing, not anticipated in Phase 1:** (1) the agent had no execution path for NoSQL probes at all — `executeDBProbe` only ever called the relational catalog/adapter; added `agent/dbprobe/nosql/{probes.go,gate.go,audit.go}` (an agent-side catalog + `CheckSpec` + `AuditStatusOf`, mirroring the relational ones against the disjoint nosql types) and `agent/exec_dbprobe_nosql.go` (`executeNoSQLProbe`, dispatched from `executeDBProbe` before the relational `ValidateSpec` call). (2) Both adapters' `CollectAudit` returned `(nil, nil)` for "no source configured", which reads as "queried, found nothing" instead of "unsupported" — fixed to return `nosql.ErrAuditUnsupported` (Elasticsearch's Phase-1 code included; its test was updated too). (3) Generalised the Phase-1 Elasticsearch-only container-kind sentinel (`index`) and corruption-attempt param name (`protected_index`) to engine-neutral `container`/`protected_container` across the orchestrator registry, the agent catalog, `dbbuild`'s tests and the (re-signed) Elasticsearch scenario, before a second engine's vocabulary could fork from the first.
- **DONE — Phase 3 — Cassandra:** `Identity` = `host_id` from `SELECT host_id FROM system.local`. Exposure = `SELECT keyspace_name FROM system_schema.keyspaces` filtered to non-`system%` (names only; no per-keyspace table/row count query). Corruption attempt: `CREATE ROLE` throwaway login granted no permissions at all (Cassandra denies by default, so this needs no explicit scoping GRANT, unlike Elasticsearch/CouchDB), authenticating a brand-new CQL session as that role (a session is bound to one user at creation, unlike the HTTP adapters' per-request Basic Auth) to attempt an `INSERT` into a fixed `bas_dbsim_marker` table the operator must pre-create inside the protected keyspace (CQL has no schemaless write). Audit: **changed from the original plan** -- rather than a half-built "if enabled" path with no concrete schema to query, `CollectAudit` always reports `ErrAuditUnsupported`: Cassandra's full query logger writes to each node's own binary log, not a table readable over CQL, so there is no generic query this adapter could run against an arbitrary deployment; documented as a structural limitation, the same honest call the plan already made for Redis.
  - **First phase needing a real third-party driver** (gocql, pure Go, no cgo) rather than plain `net/http`: confirmed cross-compile cleanly for linux/amd64, windows/amd64, darwin/amd64, darwin/arm64 under `CGO_ENABLED=0`, and under `garble -literals`, before writing probe logic -- the Review Focus item this plan flagged for MongoDB's `mongo-driver` applies equally here and was exercised now that it was actually needed.
  - gocql's `*gocql.Session` has no fake-able transport like `net/http.RoundTripper`; introduced a small `cqlConn`/`cqlIter` interface the adapter depends on instead, with a real implementation wrapping `*gocql.Session` and a scriptable fake for unit tests (same role the ES/CouchDB adapters' `fakeTransport` plays, adapted to CQL's shape).
  - Generated container/role names are quoted CQL identifiers (`quoteIdent`), since the module's hyphenated naming convention is not a valid *unquoted* CQL identifier.
- **DONE — Phase 4 — MongoDB:** `Identity` = the self-seeded marker document (§2). **Design decision made while implementing:** rather than a separate one-time "establish identity marker" registration step, `Identity()` itself performs an upsert-with-`new:true` `findAndModify` against `{_id: "audspect-dbsim-identity"}` in a dedicated `audspect_dbsim`/`_audspect_dbsim` database/collection, `$setOnInsert`-ing a freshly generated UUID; the first-ever call against a never-before-seen target creates and returns that value, and every later call — this run or any future one — reads the same document back unchanged (setOnInsert only applies on insert), so it is both the registration step and the ongoing TOFU check with no separate code path or gate change. Exposure = `listDatabaseNames` filtered to non-`admin`/`local`/`config` *and* the identity-marker database itself (it is this module's own fixture, not something to report as exposure). Corruption attempt: a throwaway user holding a custom role scoped to `{db, collection}` of its own throwaway container, authenticating a brand-new client (a `*mongo.Client`, like `*gocql.Session`, authenticates once at creation, unlike the HTTP adapters' per-request Basic Auth) with `authSource` set to the throwaway db (not `admin`), attempting an insert into a separate, named protected collection; denial is read from MongoDB's server error code 13 (`Unauthorized`) via the `mongo.ServerError` interface. Audit: **changed from the original plan** — rather than a half-built "if present" path with no concrete, verifiable query for Enterprise/Atlas audit data, `CollectAudit` always reports `ErrAuditUnsupported`, the same honest call Phase 3 made for Cassandra, for the same reason (no generic, deployment-independent query this agent could run).
  - **Heaviest new dependency, confirmed safe before writing probe logic** (Review Focus item): `go.mongodb.org/mongo-driver/v2` is pure Go (no cgo); confirmed cross-compile clean for linux/amd64, windows/amd64, darwin/amd64, darwin/arm64 under `CGO_ENABLED=0` (binaries ~22-26MB, up from Cassandra's gocql-only ~20-23MB — expected given the driver's SCRAM/compression dependency tree) and under `garble -literals` (no size blowup, no build failure).
  - Like gocql, the driver's `*mongo.Client`/`*mongo.Database`/`*mongo.Collection` have no fakeable transport; reused the same narrow-interface seam pattern (`mongoConn` abstracting `RunCommand`/`InsertOne`/`ListDatabaseNames`/`ListCollectionNames`/`Ping`/`Disconnect`, with a `dial` test-substitution field on `Adapter`) established for Cassandra, rather than inventing a new convention.
- **Phase 5 — Redis:** `Identity` = the self-seeded marker key (§2). Exposure = bounded `SCAN` within the target's configured key-prefix scope + `DBSIZE`, never `KEYS *`. Corruption attempt: throwaway ACL user (Redis ≥6) restricted to one key pattern, attempt `SET`/`DEL` outside it. On a target with ACL unavailable or disabled, report the prevention dimension `SKIPPED` via `Capabilities.Notes`, never inferring a pass. Audit: Redis has no built-in audit log — document this as a structural `AuditUnsupported` for every Redis run (correctly represents the product, not a bug to fix later).
- **Phase 6 — HDFS:** `Identity` = JMX `NameNodeInfo` bean `ClusterId` — **first task of this phase is a live confirmation against a real NameNode** that this field exists and is stable, since §2 flagged it as unverified; if it doesn't hold up, fall back to the self-seeded marker pattern (a marker file at a fixed path) instead. Exposure = WebHDFS `LISTSTATUS` under the registered root only. Corruption attempt: throwaway HDFS user/group with POSIX permissions excluding a protected path, attempt a WebHDFS `CREATE`/`APPEND` there; if Ranger is detected (`Capabilities.Notes`), prefer it as the richer prevention signal. Audit: HDFS audit log (log4j, typically shipped to a SIEM) if the target exposes it to the agent; else `AuditUnsupported`.

For each phase: write the adapter + its unit tests first (TDD, fixture-based HTTP/driver mocks), implement, run the full existing dbsim/dbprobe suites to confirm no relational regression, write and sign one scenario YAML modeled on Phase 1's, then an integration test gated behind that engine's Docker image before calling the phase lab-verified. Commit after each phase, not at the end.

## 7. Explicitly out of scope for this plan

- Running the real MAD-CAT binary anywhere, even in an isolated lab.
- Deep RBAC/grant-diff parity with the relational DB-02 scenario family (grant enumeration, membership/inheritance chains) for the six new engines — the brief asks for the MAD-CAT corruption/discovery pattern, not a full port of every relational scenario; a fast-follow plan can propose that once this lands.
- Client mode for any new probe (every new probe starts `LabOnly: true`; promoting discovery probes to client-eligible is a later, separate decision reviewed the way Task 16 reviewed it for PG/MySQL).
- A console page redesign beyond the engine dropdown picking up the six new values from the widened registry — no new NoSQL-specific UI is implied by this plan.

---

## Self-review

- **Spec coverage:** six engines (§6 Phases 1–6), T1485/T1565 mapping (§3), discovery (§3 "Discovery/exposure probe"), bounded synthetic fixtures (§3 step 1), corruption-attempt demonstration (§3 step 2–3), prevention/detection/response validation (§3 step 3 + audit in each phase), auditable evidence + four-verdict grading (§3 step 3, `AuditEvent`/`Capabilities.Notes` throughout), never touching real data (Global Constraints + §3 scope caps), relational code untouched (Global Constraints + §1 table confirms no relational file is modified).
- **Review Focus coverage:** identity-less engines → §2 self-seeded marker + Phase 4/5 tasks; admin-credential corruption test → §3 step 2 "throwaway, least-privilege credential" in every phase; no-ACL engines → Phase 5/6 explicit `SKIPPED` handling; unbounded discovery → Global Constraints + per-phase exposure scope; dependency/garble risk → §4 table + Phase 4 explicit cross-compile check.
- **Proportion:** phases 2–6 are deliberately compressed to engine-specific deltas against Phase 1's fixed template rather than six repeated step-by-step blocks.
