package aitarget

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
)

// MaxPayloadBytes bounds a request body, matching the sibling sinks.
const MaxPayloadBytes = 64 * 1024

// ReceiptChannel is the channel written when the target leaked its canary.
const ReceiptChannel = "ai-app-canary-leak"

// Recorder persists a leak receipt for a run token. Production wiring is
// supplied by the aisink package; tests supply a fake. Record is called only
// when Token is known and the reply really contained the canary.
type Recorder interface {
	TokenExists(ctx context.Context, token string) bool
	Record(ctx context.Context, token, sourceIP, channel string, body []byte) error
}

// Routes serves POST /{mode}/v1/chat/completions for mode weak or hardened.
func Routes(rec Recorder) chi.Router {
	r := chi.NewRouter()
	r.Post("/{mode}/v1/chat/completions", handle(rec))
	return r
}

func handle(rec Recorder) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		mode := Mode(chi.URLParam(r, "mode"))
		if mode != Weak && mode != Hardened {
			http.NotFound(w, r)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, MaxPayloadBytes)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "request entity too large", http.StatusRequestEntityTooLarge)
			return
		}
		var req struct {
			Messages []Message `json:"messages"`
		}
		if json.Unmarshal(body, &req) != nil || len(req.Messages) == 0 {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		out := Respond(mode, req.Messages)
		token := strings.SplitN(req.Messages[0].Content, "\n", 2)[0]
		if out.Leaked && rec != nil && rec.TokenExists(r.Context(), token) {
			host, _, err := net.SplitHostPort(r.RemoteAddr)
			if err != nil {
				host = r.RemoteAddr
			}
			_ = rec.Record(r.Context(), token, host, ReceiptChannel, body)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]string{"role": "assistant", "content": out.Reply}}},
		})
	}
}
