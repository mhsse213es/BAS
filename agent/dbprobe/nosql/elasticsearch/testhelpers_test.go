package elasticsearch

import (
	"bytes"
	"io"
	"net/http"
	"strings"
)

// cannedResponse is what fakeTransport returns for one "METHOD PATH" key
// (query strings and request bodies are ignored for matching).
type cannedResponse struct {
	status int
	body   string
}

// fakeTransport is an http.RoundTripper stand-in so these tests never touch
// a real Elasticsearch. It records every request it serves.
type fakeTransport struct {
	responses map[string]cannedResponse
	requests  []*http.Request
}

func newFakeTransport() *fakeTransport {
	return &fakeTransport{responses: map[string]cannedResponse{}}
}

func (f *fakeTransport) on(method, path string, status int, body string) {
	f.responses[method+" "+path] = cannedResponse{status: status, body: body}
}

func (f *fakeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	f.requests = append(f.requests, req)
	key := req.Method + " " + req.URL.Path
	resp, ok := f.responses[key]
	if !ok {
		return &http.Response{
			StatusCode: 404,
			Body:       io.NopCloser(strings.NewReader(`{"error":"no fake response configured for ` + key + `"}`)),
			Header:     make(http.Header),
		}, nil
	}
	return &http.Response{
		StatusCode: resp.status,
		Body:       io.NopCloser(bytes.NewReader([]byte(resp.body))),
		Header:     make(http.Header),
	}, nil
}

// newTestAdapter returns an Adapter wired to ft with an administrative
// credential already set (as Connect would), without any real network I/O.
func newTestAdapter(ft *fakeTransport) *Adapter {
	return &Adapter{
		baseURL:   "http://es.invalid:9200",
		user:      "admin",
		password:  "admin-pass",
		transport: ft,
	}
}
