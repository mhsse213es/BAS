// Package cassandra implements nosql.Adapter for Cassandra
// (docs/dbsim-nosql-madcat-plan.md Phase 3) via gocql, a pure-Go CQL driver
// (no cgo, so the agent's CGO_ENABLED=0 cross-compile is unaffected).
package cassandra

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/gocql/gocql"

	"audspect/agent/dbprobe/nosql"
)

// cqlIter abstracts *gocql.Iter so tests can substitute a fake without a
// real Cassandra cluster.
type cqlIter interface {
	Scan(dest ...any) bool
	Close() error
}

// cqlConn abstracts the subset of *gocql.Session this adapter uses.
type cqlConn interface {
	// Exec runs a statement that returns no rows (DDL, role management,
	// writes). args bind CQL '?' placeholders; identifiers (role/keyspace
	// names) are never bound this way and must already be quoted into stmt.
	Exec(ctx context.Context, stmt string, args ...any) error
	// ScanOne runs a statement expected to return exactly one row.
	ScanOne(ctx context.Context, stmt string, dest ...any) error
	// Iter runs a statement and returns its rows.
	Iter(ctx context.Context, stmt string) cqlIter
	Close()
}

type gocqlConn struct{ session *gocql.Session }

func (c *gocqlConn) Exec(ctx context.Context, stmt string, args ...any) error {
	return c.session.Query(stmt, args...).WithContext(ctx).Exec()
}
func (c *gocqlConn) ScanOne(ctx context.Context, stmt string, dest ...any) error {
	return c.session.Query(stmt).WithContext(ctx).Scan(dest...)
}
func (c *gocqlConn) Iter(ctx context.Context, stmt string) cqlIter {
	return &gocqlIterWrap{c.session.Query(stmt).WithContext(ctx).Iter()}
}
func (c *gocqlConn) Close() { c.session.Close() }

type gocqlIterWrap struct{ iter *gocql.Iter }

func (g *gocqlIterWrap) Scan(dest ...any) bool { return g.iter.Scan(dest...) }
func (g *gocqlIterWrap) Close() error          { return g.iter.Close() }

// dialGocql opens a new session authenticated as user/pass. Used both for
// the administrative connection (Connect) and the throwaway corruption
// attempt connection (AttemptCorruption): a CQL session is bound to one
// authenticated user at creation, unlike the HTTP adapters' per-request
// Basic Auth, so the two must never share a session.
func dialGocql(host string, port int, tlsMode, user, pass string) (cqlConn, error) {
	cluster := gocql.NewCluster(host)
	cluster.Port = port
	cluster.Authenticator = gocql.PasswordAuthenticator{Username: user, Password: pass}
	if tlsMode != "disable" {
		tlsCfg, err := nosql.TLSConfig(tlsMode)
		if err != nil {
			return nil, err
		}
		cluster.SslOpts = &gocql.SslOptions{
			Config:                 tlsCfg,
			EnableHostVerification: !tlsCfg.InsecureSkipVerify,
		}
	}
	session, err := cluster.CreateSession()
	if err != nil {
		return nil, err
	}
	return &gocqlConn{session: session}, nil
}

func userFor(containerName string) string { return "bas-dbsim-user-" + containerName }

func randomPassword() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("cassandra: generate throwaway password: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// quoteIdent produces a CQL quoted identifier, preserving case and allowing
// any character -- including the hyphens this module's generated container
// and role names use, which an unquoted CQL identifier cannot.
func quoteIdent(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

// quoteLiteral produces a CQL single-quoted string literal. Used instead of
// a '?' bind marker for CREATE ROLE's WITH PASSWORD value: unlike DML,
// Cassandra's support for preparing DDL/role-management statements has had
// version-dependent gaps (CASSANDRA-6471), and this project never relies on
// an unverified assumption when a documented-safe alternative exists -- CQL
// has always accepted a literal string there (the form every CQL reference
// shows).
func quoteLiteral(s string) string {
	return `'` + strings.ReplaceAll(s, `'`, `''`) + `'`
}
