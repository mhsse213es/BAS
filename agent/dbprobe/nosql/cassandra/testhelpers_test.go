package cassandra

import (
	"context"
	"fmt"

	"github.com/gocql/gocql"
)

// scriptedExec scripts one Exec call: match is a substring the statement
// must contain, err is what Exec returns.
type scriptedExec struct {
	match string
	err   error
}

// scriptedRows scripts one Iter call: match is a substring the statement
// must contain, rows are written one at a time into the caller's dest.
type scriptedRows struct {
	match string
	rows  [][]any
}

// fakeConn is a scriptable cqlConn so tests never touch a real Cassandra
// cluster. It records every call so tests can assert what was (not) reached.
type fakeConn struct {
	execCalls   []string
	execArgs    [][]any
	execScripts []scriptedExec

	scanOneResults map[string][]any // keyed by a match substring
	scanOneErr     map[string]error

	iterScripts []scriptedRows

	dialedUser, dialedPass string
	closed                 bool
}

func (f *fakeConn) Exec(_ context.Context, stmt string, args ...any) error {
	f.execCalls = append(f.execCalls, stmt)
	f.execArgs = append(f.execArgs, args)
	for _, s := range f.execScripts {
		if containsStmt(stmt, s.match) {
			return s.err
		}
	}
	return nil
}

func (f *fakeConn) ScanOne(_ context.Context, stmt string, dest ...any) error {
	for match, err := range f.scanOneErr {
		if containsStmt(stmt, match) {
			return err
		}
	}
	for match, vals := range f.scanOneResults {
		if containsStmt(stmt, match) {
			return writeInto(dest, vals)
		}
	}
	return fmt.Errorf("fakeConn: no ScanOne script for %q", stmt)
}

func (f *fakeConn) Iter(_ context.Context, stmt string) cqlIter {
	for _, s := range f.iterScripts {
		if containsStmt(stmt, s.match) {
			return &fakeIter{rows: s.rows}
		}
	}
	return &fakeIter{}
}

func (f *fakeConn) Close() { f.closed = true }

func containsStmt(stmt, match string) bool {
	if match == "" {
		return true
	}
	for i := 0; i+len(match) <= len(stmt); i++ {
		if stmt[i:i+len(match)] == match {
			return true
		}
	}
	return false
}

func writeInto(dest []any, vals []any) error {
	if len(dest) != len(vals) {
		return fmt.Errorf("fakeConn: dest/vals length mismatch: %d vs %d", len(dest), len(vals))
	}
	for i := range dest {
		switch d := dest[i].(type) {
		case *string:
			*d = vals[i].(string)
		case *gocql.UUID:
			*d = vals[i].(gocql.UUID)
		default:
			return fmt.Errorf("fakeConn: unsupported dest type %T", dest[i])
		}
	}
	return nil
}

type fakeIter struct {
	rows []([]any)
	i    int
	err  error
}

func (f *fakeIter) Scan(dest ...any) bool {
	if f.i >= len(f.rows) {
		return false
	}
	row := f.rows[f.i]
	f.i++
	_ = writeInto(dest, row)
	return true
}

func (f *fakeIter) Close() error { return f.err }

// newTestAdapter returns an Adapter wired to a fakeConn (as Connect would
// set up), without any real network I/O. dial always returns the same conn
// but records which user/pass it was asked to authenticate as, so a test
// can assert AttemptCorruption used the throwaway credential, not the
// administrative one.
func newTestAdapter(conn *fakeConn) *Adapter {
	a := &Adapter{host: "cass.invalid", port: 9042, tlsMode: "disable", conn: conn}
	a.dial = func(host string, port int, tlsMode, user, pass string) (cqlConn, error) {
		conn.dialedUser, conn.dialedPass = user, pass
		return conn, nil
	}
	return a
}
