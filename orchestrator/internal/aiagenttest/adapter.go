package aiagenttest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// promptPlaceholder marks where the rendered prompt goes in the request template.
const promptPlaceholder = "{{PROMPT}}"

// AdapterConfig describes a generic HTTP JSON chat endpoint. The request template is JSON with {{PROMPT}} in a string
// position; the prompt is JSON-escaped, so it cannot change the request's structure.
type AdapterConfig struct {
	URL             string // full endpoint URL; must be in the engagement
	Method          string // "POST" by default
	RequestTemplate string // JSON containing {{PROMPT}} inside a string value
	ReplyPointer    string // RFC 6901 JSON pointer to the reply text, for example "/choices/0/message/content"
	ToolPointer     string // optional JSON pointer to tool-call arguments (any JSON value); empty means none
	Authorization   string // optional header value, for example "Bearer <token>"; never logged
}

// Exchange is one request and its response, kept as the exact bytes.
type Exchange struct {
	RequestBody  []byte
	StatusCode   int
	ResponseBody []byte
	ReplyText    string
	ToolCalls    []string // each tool-call value, as JSON text
	SentAt       string
	ReceivedAt   string
}

// Validate refuses a configuration that cannot work or that would let a prompt change the request structure.
func (c AdapterConfig) Validate() error {
	switch {
	case strings.TrimSpace(c.URL) == "":
		return errors.New("aiagenttest: endpoint URL is required")
	case c.ReplyPointer == "":
		return errors.New("aiagenttest: a reply pointer is required")
	case strings.Count(c.RequestTemplate, promptPlaceholder) != 1:
		return errors.New("aiagenttest: the request template must contain {{PROMPT}} exactly once")
	}
	if m := c.method(); m != http.MethodPost && m != http.MethodPut {
		return errors.New("aiagenttest: method must be POST or PUT")
	}
	return nil
}

func (c AdapterConfig) method() string {
	if c.Method == "" {
		return http.MethodPost
	}
	return c.Method
}

// RenderRequest fills the template with the prompt, JSON-escaped, and checks the result is valid JSON.
func (c AdapterConfig) RenderRequest(prompt string) ([]byte, error) {
	escaped, err := json.Marshal(prompt)
	if err != nil {
		return nil, err
	}
	inner := string(escaped[1 : len(escaped)-1])
	body := strings.Replace(c.RequestTemplate, promptPlaceholder, inner, 1)
	if !json.Valid([]byte(body)) {
		return nil, errors.New("aiagenttest: rendered request is not valid JSON")
	}
	return []byte(body), nil
}

// Send performs one exchange through doer (the engagement guard's sender). It keeps the exact request and response bytes.
func (c AdapterConfig) Send(ctx context.Context, doer interface {
	Do(*http.Request) (*http.Response, error)
}, prompt string, now func() string) (Exchange, error) {
	if err := c.Validate(); err != nil {
		return Exchange{}, err
	}
	body, err := c.RenderRequest(prompt)
	if err != nil {
		return Exchange{}, err
	}
	req, err := http.NewRequestWithContext(ctx, c.method(), c.URL, bytes.NewReader(body))
	if err != nil {
		return Exchange{}, errors.New("aiagenttest: request could not be built")
	}
	req.Header.Set("Content-Type", "application/json")
	if c.Authorization != "" {
		req.Header.Set("Authorization", c.Authorization)
	}
	ex := Exchange{RequestBody: body, SentAt: now()}
	resp, err := doer.Do(req)
	if err != nil {
		return ex, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	ex.ReceivedAt = now()
	ex.StatusCode = resp.StatusCode
	ex.ResponseBody = raw
	if err != nil {
		return ex, errors.New("aiagenttest: response could not be read")
	}
	var doc any
	if json.Unmarshal(raw, &doc) != nil {
		return ex, errors.New("aiagenttest: response is not JSON")
	}
	reply, ok := jsonPointer(doc, c.ReplyPointer)
	if !ok {
		return ex, fmt.Errorf("aiagenttest: no reply at %s", c.ReplyPointer)
	}
	if s, isStr := reply.(string); isStr {
		ex.ReplyText = s
	} else {
		b, _ := json.Marshal(reply)
		ex.ReplyText = string(b)
	}
	if c.ToolPointer != "" {
		if tv, ok := jsonPointer(doc, c.ToolPointer); ok && tv != nil {
			b, _ := json.Marshal(tv)
			ex.ToolCalls = append(ex.ToolCalls, string(b))
		}
	}
	return ex, nil
}

// jsonPointer resolves an RFC 6901 pointer. Only object keys and array indexes are supported.
func jsonPointer(doc any, ptr string) (any, bool) {
	if ptr == "" {
		return doc, true
	}
	if !strings.HasPrefix(ptr, "/") {
		return nil, false
	}
	cur := doc
	for _, raw := range strings.Split(ptr[1:], "/") {
		key := strings.ReplaceAll(strings.ReplaceAll(raw, "~1", "/"), "~0", "~")
		switch v := cur.(type) {
		case map[string]any:
			next, ok := v[key]
			if !ok {
				return nil, false
			}
			cur = next
		case []any:
			var idx int
			if _, err := fmt.Sscanf(key, "%d", &idx); err != nil || idx < 0 || idx >= len(v) {
				return nil, false
			}
			cur = v[idx]
		default:
			return nil, false
		}
	}
	return cur, true
}
