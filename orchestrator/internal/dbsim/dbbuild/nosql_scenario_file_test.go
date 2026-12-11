package dbbuild

import (
	"context"
	"os"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/audspect/bas/internal/dbsim"
	"github.com/audspect/bas/internal/scenario"
)

func couchdbLabTarget() dbsim.Target {
	return dbsim.Target{
		ID: "couchdb-lab-1", Engine: "couchdb", Host: "couch1.lab", Port: 5984,
		CredentialRef: "dbcred:couchdb-lab", Mode: dbsim.ModeLab,
		ExpectedIdentity: "couchdb-uuid-abc", LabConfirmed: true, AgentID: "0123456789abcdef",
	}
}

func cassandraLabTarget() dbsim.Target {
	return dbsim.Target{
		ID: "cassandra-lab-1", Engine: "cassandra", Host: "cass1.lab", Port: 9042,
		CredentialRef: "dbcred:cassandra-lab", Mode: dbsim.ModeLab,
		ExpectedIdentity: "cassandra-host-id-abc", LabConfirmed: true, AgentID: "0123456789abcdef",
	}
}

func mongodbLabTarget() dbsim.Target {
	return dbsim.Target{
		ID: "mongodb-lab-1", Engine: "mongodb", Host: "mongo1.lab", Port: 27017,
		CredentialRef: "dbcred:mongodb-lab", Mode: dbsim.ModeLab,
		ExpectedIdentity: "mongodb-identity-marker-abc", LabConfirmed: true, AgentID: "0123456789abcdef",
	}
}

func redisLabTarget() dbsim.Target {
	return dbsim.Target{
		ID: "redis-lab-1", Engine: "redis", Host: "redis1.lab", Port: 6379,
		CredentialRef: "dbcred:redis-lab", Mode: dbsim.ModeLab,
		ExpectedIdentity: "redis-identity-marker-abc", LabConfirmed: true, AgentID: "0123456789abcdef",
	}
}

func hdfsLabTarget() dbsim.Target {
	return dbsim.Target{
		ID: "hdfs-lab-1", Engine: "hdfs", Host: "hdfs1.lab", Port: 9870,
		CredentialRef: "dbcred:hdfs-lab", Mode: dbsim.ModeLab,
		ExpectedIdentity: "hdfs-identity-marker-abc", LabConfirmed: true, AgentID: "0123456789abcdef",
	}
}

// TestNoSQLScenarioFiles_ParseAndBuild loads each real, signed NoSQL
// scenario from disk (not a hand-built fixture) and proves it both passes
// structural validation and builds two dbprobe steps through the nosql
// dispatch path.
func TestNoSQLScenarioFiles_ParseAndBuild(t *testing.T) {
	cases := []struct {
		file     string
		target   dbsim.Target
		targetID string
	}{
		{"dbsim-nosql01-elasticsearch-corruption.yaml", esLabTarget(), "es-lab-1"},
		{"dbsim-nosql02-couchdb-corruption.yaml", couchdbLabTarget(), "couchdb-lab-1"},
		{"dbsim-nosql03-cassandra-corruption.yaml", cassandraLabTarget(), "cassandra-lab-1"},
		{"dbsim-nosql04-mongodb-corruption.yaml", mongodbLabTarget(), "mongodb-lab-1"},
		{"dbsim-nosql05-redis-corruption.yaml", redisLabTarget(), "redis-lab-1"},
		{"dbsim-nosql06-hdfs-corruption.yaml", hdfsLabTarget(), "hdfs-lab-1"},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			data, err := os.ReadFile("../../../../scenarios/" + c.file)
			if err != nil {
				t.Fatal(err)
			}
			var sc scenario.Scenario
			if err := yaml.Unmarshal(data, &sc); err != nil {
				t.Fatal(err)
			}
			if err := sc.ValidateDBProbeSteps(); err != nil {
				t.Fatalf("ValidateDBProbeSteps: %v", err)
			}
			if len(sc.Steps) != 2 {
				t.Fatalf("got %d steps, want 2", len(sc.Steps))
			}

			for i := range sc.Steps {
				sc.Steps[i].DBTarget = c.targetID
			}
			opt := Options{
				Resolver: dbsim.NewMemoryResolver(c.target), RunExpiry: fixedNow.Add(time.Hour),
				Now: func() time.Time { return fixedNow }, MutationApproved: true,
			}
			steps, err := BuildSteps(context.Background(), &sc, opt)
			if err != nil {
				t.Fatalf("BuildSteps: %v", err)
			}
			if len(steps) != 2 {
				t.Fatalf("got %d built steps, want 2", len(steps))
			}
			if steps[0].Command != "nosql_enumerate_indices" || steps[1].Command != "nosql_corrupt_attempt" {
				t.Fatalf("got commands %q, %q", steps[0].Command, steps[1].Command)
			}
		})
	}
}
