package hdfs

import (
	"bytes"
	"io"
	"net/http"
)

// cannedResponse is one scripted leg of a WebHDFS exchange.
type cannedResponse struct {
	status   int
	body     string
	location string
}

// fakeTransport is an http.RoundTripper stand-in so these tests never touch
// a real HDFS cluster. Unlike the Elasticsearch/CouchDB fake (keyed by
// method+path alone), WebHDFS routes different operations through the same
// path via the op= query parameter, and CREATE/OPEN need two legs (the
// NameNode's 307, then the DataNode's real response) for the same key: each
// key holds a FIFO queue of responses, consumed in order and then held at
// the last one.
type fakeTransport struct {
	responses map[string][]cannedResponse
	pos       map[string]int
	requests  []*http.Request
}

func newFakeTransport() *fakeTransport {
	return &fakeTransport{responses: map[string][]cannedResponse{}, pos: map[string]int{}}
}

func keyFor(req *http.Request) string {
	return req.Method + " " + req.URL.Path + " " + req.URL.Query().Get("op")
}

// on scripts the response sequence for one method+path+op key. Pass one
// response for a single-step call, or two (307-with-location, then the
// DataNode's real status) for a CREATE/OPEN redirect dance.
func (f *fakeTransport) on(method, path, op string, resp ...cannedResponse) {
	f.responses[method+" "+path+" "+op] = resp
}

func (f *fakeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	f.requests = append(f.requests, req)
	key := keyFor(req)
	seq, ok := f.responses[key]
	if !ok || len(seq) == 0 {
		return &http.Response{
			StatusCode: 404,
			Body:       io.NopCloser(bytes.NewReader([]byte(`{"RemoteException":{"exception":"NoFakeResponse","message":"no fake response configured for ` + key + `"}}`))),
			Header:     make(http.Header),
		}, nil
	}
	i := f.pos[key]
	if i >= len(seq) {
		i = len(seq) - 1
	}
	f.pos[key] = i + 1
	resp := seq[i]
	h := make(http.Header)
	if resp.location != "" {
		h.Set("Location", resp.location)
	}
	return &http.Response{StatusCode: resp.status, Body: io.NopCloser(bytes.NewReader([]byte(resp.body))), Header: h}, nil
}

// newTestAdapter returns an Adapter wired to ft with an administrative
// user already set (as Connect would), without any real network I/O. The
// DataNode leg of a redirect dance is also routed to ft itself by pointing
// Location at a second URL on the same fake host, since fakeTransport
// intercepts every request regardless of target host.
func newTestAdapter(ft *fakeTransport) *Adapter {
	return &Adapter{baseURL: "http://nn.invalid:9870", user: "admin", transport: ft}
}
