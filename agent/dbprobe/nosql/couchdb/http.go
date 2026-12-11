// Package couchdb implements nosql.Adapter for CouchDB
// (docs/dbsim-nosql-madcat-plan.md Phase 2). It talks plain REST/JSON over
// net/http; CouchDB is itself a pure HTTP/JSON API, so no client library is
// vendored.
package couchdb

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// Adapter is the CouchDB nosql.Adapter. baseURL/user/password are set by
// Connect; runUser/runPass are set by SeedContainer and must be used by
// AttemptCorruption (never the admin credential Connect established), so a
// corruption attempt always demonstrates a least-privilege credential.
type Adapter struct {
	baseURL    string
	user       string
	password   string
	runUser    string
	runPass    string
	runUserRev string // _rev of the throwaway user doc, needed to DELETE it
	transport  http.RoundTripper
	auditLog   string // configured audit-log source identifier, if any
}

func (a *Adapter) httpClient() *http.Client {
	tr := a.transport
	if tr == nil {
		tr = http.DefaultTransport
	}
	return &http.Client{Transport: tr, Timeout: 30 * time.Second}
}

// doRequest issues method against path (relative to baseURL) with the given
// credentials and an optional JSON body, and returns the status code and raw
// response body.
func (a *Adapter) doRequest(ctx context.Context, method, path, user, pass string, body any) (int, []byte, error) {
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, fmt.Errorf("couchdb: encode request: %w", err)
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.baseURL+path, reader)
	if err != nil {
		return 0, nil, fmt.Errorf("couchdb: build request: %w", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	resp, err := a.httpClient().Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("couchdb: request failed: %w", err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, fmt.Errorf("couchdb: read response: %w", err)
	}
	return resp.StatusCode, respBody, nil
}

// adminJSON issues method against path with the Connect-established
// (administrative) credential and decodes a 2xx JSON response into out.
func (a *Adapter) adminJSON(ctx context.Context, method, path string, body any, out any) error {
	status, respBody, err := a.doRequest(ctx, method, path, a.user, a.password, body)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("couchdb: %s %s: status %d: %s", method, path, status, string(respBody))
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(respBody, out); err != nil {
		return fmt.Errorf("couchdb: decode response: %w", err)
	}
	return nil
}
