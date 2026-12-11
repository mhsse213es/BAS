// Package elasticsearch implements nosql.Adapter for Elasticsearch
// (docs/dbsim-nosql-madcat-plan.md Phase 1 pilot). It talks plain REST/JSON
// over net/http; there is no official-client dependency.
package elasticsearch

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// Adapter is the Elasticsearch nosql.Adapter. baseURL/user/password are set
// by Connect; runUser/runPassword are set by SeedContainer and must be used
// by AttemptCorruption (never the admin credential Connect established) so a
// corruption attempt always demonstrates a least-privilege credential, not
// an admin-equivalent one.
type Adapter struct {
	baseURL    string
	user       string
	password   string
	runUser    string
	runPass    string
	transport  http.RoundTripper
	auditIndex string // configured audit-log index pattern, if any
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
			return 0, nil, fmt.Errorf("elasticsearch: encode request: %w", err)
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.baseURL+path, reader)
	if err != nil {
		return 0, nil, fmt.Errorf("elasticsearch: build request: %w", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	resp, err := a.httpClient().Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("elasticsearch: request failed: %w", err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, fmt.Errorf("elasticsearch: read response: %w", err)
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
		return fmt.Errorf("elasticsearch: %s %s: status %d: %s", method, path, status, string(respBody))
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(respBody, out); err != nil {
		return fmt.Errorf("elasticsearch: decode response: %w", err)
	}
	return nil
}
