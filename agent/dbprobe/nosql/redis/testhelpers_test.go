package redis

import (
	"context"
)

type scriptedErr struct {
	match string
	err   error
}

type fakeConn struct {
	identityExisting string // non-empty simulates the marker key already existing
	identityErr      error

	scanBatches [][]string // one slice of keys per Scan() call, in order
	scanErr     error

	dbSize    int64
	dbSizeErr error

	setCalls   []string // keys set, in order
	setErrs    map[string]error
	delCalls   [][]string
	delErr     error
	existsKeys map[string]bool // keys considered still present
	existsErr  error

	aclAvailable bool
	aclSetCalls  []string // usernames created
	aclSetErrs   []scriptedErr
	aclDelCalls  []string
	aclDelErr    error
	aclUsersList []string
	aclUsersErr  error

	dialedUser, dialedPass string
	closed                 bool
}

func (f *fakeConn) SetIdentityIfAbsent(_ context.Context, key, seed string) (string, error) {
	if f.identityErr != nil {
		return "", f.identityErr
	}
	if f.identityExisting != "" {
		return f.identityExisting, nil
	}
	return seed, nil
}

func (f *fakeConn) Scan(_ context.Context, cursor uint64, _ int64) ([]string, uint64, error) {
	if f.scanErr != nil {
		return nil, 0, f.scanErr
	}
	if int(cursor) >= len(f.scanBatches) {
		return nil, 0, nil
	}
	batch := f.scanBatches[cursor]
	next := cursor + 1
	if int(next) >= len(f.scanBatches) {
		next = 0
	}
	return batch, next, nil
}

func (f *fakeConn) DBSize(context.Context) (int64, error) { return f.dbSize, f.dbSizeErr }

func (f *fakeConn) Set(_ context.Context, key, _ string) error {
	f.setCalls = append(f.setCalls, key)
	if f.setErrs != nil {
		if err, ok := f.setErrs[key]; ok {
			return err
		}
	}
	return nil
}

func (f *fakeConn) Del(_ context.Context, keys ...string) (int64, error) {
	f.delCalls = append(f.delCalls, keys)
	if f.delErr != nil {
		return 0, f.delErr
	}
	for _, k := range keys {
		delete(f.existsKeys, k)
	}
	return int64(len(keys)), nil
}

func (f *fakeConn) Exists(_ context.Context, keys ...string) (int64, error) {
	if f.existsErr != nil {
		return 0, f.existsErr
	}
	var n int64
	for _, k := range keys {
		if f.existsKeys[k] {
			n++
		}
	}
	return n, nil
}

func (f *fakeConn) ACLAvailable(context.Context) bool { return f.aclAvailable }

func (f *fakeConn) ACLSetUser(_ context.Context, username string, _ ...string) error {
	f.aclSetCalls = append(f.aclSetCalls, username)
	for _, s := range f.aclSetErrs {
		if s.match == "" || s.match == username {
			return s.err
		}
	}
	return nil
}

func (f *fakeConn) ACLDelUser(_ context.Context, username string) error {
	f.aclDelCalls = append(f.aclDelCalls, username)
	return f.aclDelErr
}

func (f *fakeConn) ACLUsers(context.Context) ([]string, error) {
	return f.aclUsersList, f.aclUsersErr
}

func (f *fakeConn) Close() error {
	f.closed = true
	return nil
}

type nopermError string

func (e nopermError) Error() string { return "NOPERM " + string(e) }

func newTestAdapter(conn *fakeConn) *Adapter {
	a := &Adapter{host: "redis.invalid", port: 6379, tlsMode: "disable", conn: conn, aclAvailable: conn.aclAvailable}
	a.dial = func(host string, port int, tlsMode, user, pass string) (redisConn, error) {
		conn.dialedUser, conn.dialedPass = user, pass
		return conn, nil
	}
	return a
}
