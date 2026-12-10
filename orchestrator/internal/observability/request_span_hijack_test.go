package observability

import (
	"bufio"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"go.opentelemetry.io/otel/trace/noop"
)

// A WebSocket upgrade needs the response to be hijackable. The span middleware must not hide that.
func TestRequestSpanKeepsHijack(t *testing.T) {
	var hijackOK bool
	h := RequestSpanMiddleware(noop.NewTracerProvider().Tracer("t"), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, ok := w.(http.Hijacker)
		hijackOK = ok
	}))
	srv := httptest.NewServer(h)
	defer srv.Close()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"))
	_, _ = bufio.NewReader(conn).ReadString('\n')
	if !hijackOK {
		t.Fatal("wrapped writer does not implement http.Hijacker")
	}
}

func TestStatusRecorderHijackRefusesWhenUnsupported(t *testing.T) {
	rec := &statusRecorder{ResponseWriter: httptest.NewRecorder(), status: 200}
	if _, _, err := rec.Hijack(); err == nil {
		t.Fatal("expected an error when the underlying writer cannot hijack")
	}
}
