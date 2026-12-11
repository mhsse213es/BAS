// Package hdfs implements nosql.Adapter for HDFS
// (docs/dbsim-nosql-madcat-plan.md Phase 6) via plain net/http against the
// WebHDFS REST API; there is no official Go client worth adding (the only
// alternative, colinmarc/hdfs, speaks the native RPC protocol instead).
package hdfs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// Adapter is the HDFS nosql.Adapter. baseURL/user are set by Connect.
// Unlike the other five engines, WebHDFS's "simple" security mode (no
// Kerberos) has no password at all: a caller's identity is asserted via the
// user.name query parameter and enforced entirely by the NameNode's POSIX
// permission (or Ranger policy) check against that name - there is nothing
// for this adapter to authenticate with, by design.
type Adapter struct {
	baseURL   string
	user      string
	transport http.RoundTripper
}

func (a *Adapter) httpClient() *http.Client {
	tr := a.transport
	if tr == nil {
		tr = http.DefaultTransport
	}
	// WebHDFS's own redirect dance (CREATE/OPEN) needs the raw 307 response
	// so the second leg's URL and body can be built by hand: the first
	// leg's body for CREATE must be empty and the second leg's body is the
	// actual file content, which Go's automatic redirect-follow cannot
	// express (it only ever resends the original request's body).
	return &http.Client{
		Transport:     tr,
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// webhdfsException mirrors WebHDFS's standard JSON error envelope
// ({"RemoteException": {...}}), used to tell a FileAlreadyExistsException
// (Identity's own create-if-absent race) apart from an
// AccessControlException (AttemptCorruption's actual prevention signal).
type webhdfsException struct {
	Exception string `json:"exception"`
	JavaClass string `json:"javaClassName"`
	Message   string `json:"message"`
}

type webhdfsEnvelope struct {
	RemoteException webhdfsException `json:"RemoteException"`
}

// httpError is returned for a non-2xx, non-redirect WebHDFS response.
type httpError struct {
	status    int
	exception string // "" if the body didn't parse as a WebHDFS envelope
	message   string
}

func (e *httpError) Error() string {
	if e.exception != "" {
		return fmt.Sprintf("hdfs: %s: %s (status %d)", e.exception, e.message, e.status)
	}
	return fmt.Sprintf("hdfs: status %d: %s", e.status, e.message)
}

func parseHTTPError(status int, body []byte) *httpError {
	var env webhdfsEnvelope
	if err := json.Unmarshal(body, &env); err == nil && env.RemoteException.Exception != "" {
		return &httpError{status: status, exception: env.RemoteException.Exception, message: env.RemoteException.Message}
	}
	return &httpError{status: status, message: string(body)}
}

// errNotFound is returned by read in place of a 404 (the file/directory
// does not exist): callers distinguish it from other errors via errors.Is.
var errNotFound = errors.New("hdfs: not found")

type rawResponse struct {
	status   int
	body     []byte
	location string
}

func (a *Adapter) doRaw(ctx context.Context, method, rawURL string, content []byte) (rawResponse, error) {
	var reader io.Reader
	if content != nil {
		reader = bytes.NewReader(content)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, reader)
	if err != nil {
		return rawResponse{}, fmt.Errorf("hdfs: build request: %w", err)
	}
	resp, err := a.httpClient().Do(req)
	if err != nil {
		return rawResponse{}, fmt.Errorf("hdfs: request failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return rawResponse{}, fmt.Errorf("hdfs: read response: %w", err)
	}
	return rawResponse{status: resp.StatusCode, body: body, location: resp.Header.Get("Location")}, nil
}

// request issues one single-step WebHDFS call (LISTSTATUS, GETFILESTATUS,
// MKDIRS, DELETE: no DataNode redirect involved) as user and decodes the
// 2xx JSON body into out, or returns a *httpError for any non-2xx response.
func (a *Adapter) request(ctx context.Context, method, path, user string, query url.Values, out any) error {
	query.Set("user.name", user)
	resp, err := a.doRaw(ctx, method, a.baseURL+"/webhdfs/v1"+path+"?"+query.Encode(), nil)
	if err != nil {
		return err
	}
	if resp.status < 200 || resp.status >= 300 {
		return parseHTTPError(resp.status, resp.body)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(resp.body, out); err != nil {
		return fmt.Errorf("hdfs: decode response: %w", err)
	}
	return nil
}

// write performs WebHDFS's CREATE redirect dance as user: an empty-body
// call to the NameNode, then (only once it answers 307) a second call
// carrying content to the DataNode URL from the Location header.
func (a *Adapter) write(ctx context.Context, path, user string, query url.Values, content []byte) error {
	query.Set("user.name", user)
	leg1, err := a.doRaw(ctx, "PUT", a.baseURL+"/webhdfs/v1"+path+"?"+query.Encode(), nil)
	if err != nil {
		return err
	}
	if leg1.status != http.StatusTemporaryRedirect || leg1.location == "" {
		return parseHTTPError(leg1.status, leg1.body)
	}
	leg2, err := a.doRaw(ctx, "PUT", leg1.location, content)
	if err != nil {
		return err
	}
	if leg2.status != http.StatusCreated && leg2.status != http.StatusOK {
		return parseHTTPError(leg2.status, leg2.body)
	}
	return nil
}

// read performs WebHDFS's OPEN redirect dance as user and returns the
// file's content.
func (a *Adapter) read(ctx context.Context, path, user string) ([]byte, error) {
	query := url.Values{"op": {"OPEN"}, "user.name": {user}}
	leg1, err := a.doRaw(ctx, "GET", a.baseURL+"/webhdfs/v1"+path+"?"+query.Encode(), nil)
	if err != nil {
		return nil, err
	}
	if leg1.status == http.StatusNotFound {
		return nil, errNotFound
	}
	if leg1.status != http.StatusTemporaryRedirect || leg1.location == "" {
		return nil, parseHTTPError(leg1.status, leg1.body)
	}
	leg2, err := a.doRaw(ctx, "GET", leg1.location, nil)
	if err != nil {
		return nil, err
	}
	if leg2.status != http.StatusOK {
		return nil, parseHTTPError(leg2.status, leg2.body)
	}
	return leg2.body, nil
}
