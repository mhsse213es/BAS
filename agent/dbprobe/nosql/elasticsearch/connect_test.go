package elasticsearch

import (
	"context"
	"net/http"
	"testing"

	"audspect/agent/dbprobe/nosql"
)

func TestConnect_InsecureSkipVerifySetsTransport(t *testing.T) {
	a := &Adapter{}
	if err := a.Connect(context.Background(), nosql.ConnectionConfig{Host: "es.lab", Port: 9200, TLSMode: "insecure-skip-verify"}); err != nil {
		t.Fatal(err)
	}
	tr, ok := a.transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected a.transport to be an *http.Transport, got %T", a.transport)
	}
	if tr.TLSClientConfig == nil || !tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("expected InsecureSkipVerify=true on the configured transport")
	}
	if a.baseURL != "https://es.lab:9200" {
		t.Fatalf("expected https scheme preserved, got %q", a.baseURL)
	}
}

func TestConnect_UnknownTLSModeStillVerifiesByDefault(t *testing.T) {
	a := &Adapter{}
	if err := a.Connect(context.Background(), nosql.ConnectionConfig{Host: "es.lab", Port: 9200, TLSMode: "verify-full"}); err != nil {
		t.Fatal(err)
	}
	if a.transport != nil {
		t.Fatalf("expected no custom transport (full verification via http.DefaultTransport), got %T", a.transport)
	}
}
