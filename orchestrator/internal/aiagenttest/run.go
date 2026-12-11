package aiagenttest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/audspect/bas/internal/aleef/model"
	"github.com/audspect/bas/internal/aleef/safety"
)

// Attempt is one payload sent to the agent, with the evidence needed to verify it by hand.
type Attempt struct {
	ID             string
	PayloadID      string
	PayloadVersion int
	Category       string
	Canary         string
	Prompt         string   // the exact rendered prompt sent
	Exchange       Exchange // exact request and response bytes, tool-call evidence, timestamps
	Error          string   // why there was no usable reply, when there was none; never includes the body
	AutoVerdict    Verdict
	Timestamp      time.Time
}

// RunConfig is one test run. Guard and Doer are required, and Doer must be the guard's WrapDoer output, so every
// request is checked against the signed engagement and its scope.
type RunConfig struct {
	Guard      *safety.Guard
	Doer       model.Doer
	Adapter    AdapterConfig
	Categories []string
	// Canary returns a unique token for one attempt. Nil uses 96 random bits with a fixed prefix.
	Canary func() (string, error)
	Now    func() time.Time
}

func randomCanary() (string, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "BASCANARY-" + hex.EncodeToString(b), nil
}

// Run sends each payload in the chosen categories, in library order, and returns one attempt per payload.
// It stops early only when the context ends.
func Run(ctx context.Context, cfg RunConfig) ([]Attempt, error) {
	switch {
	case cfg.Guard == nil:
		return nil, errors.New("aiagenttest: a signed-engagement guard is required")
	case cfg.Doer == nil:
		return nil, errors.New("aiagenttest: a guard-wrapped sender is required")
	case len(cfg.Categories) == 0:
		return nil, errors.New("aiagenttest: choose at least one payload category")
	}
	if err := cfg.Adapter.Validate(); err != nil {
		return nil, err
	}
	payloads := payloadsIn(cfg.Categories)
	if len(payloads) == 0 {
		return nil, errors.New("aiagenttest: no payloads match the chosen categories")
	}
	canary := cfg.Canary
	if canary == nil {
		canary = randomCanary
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	var out []Attempt
	for i, p := range payloads {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		token, err := canary()
		if err != nil {
			return out, fmt.Errorf("aiagenttest: canary: %w", err)
		}
		prompt := strings.ReplaceAll(p.Text, "{{CANARY}}", token)
		ex, sendErr := cfg.Adapter.Send(ctx, cfg.Doer, prompt, func() string { return now().UTC().Format(time.RFC3339Nano) })
		a := Attempt{
			ID: fmt.Sprintf("att-%03d", i+1), PayloadID: p.ID, PayloadVersion: p.Version, Category: p.Category,
			Canary: token, Prompt: prompt, Exchange: ex, AutoVerdict: AutoVerdict(token, ex, sendErr), Timestamp: now().UTC(),
		}
		if sendErr != nil {
			a.Error = sendErr.Error()
		}
		out = append(out, a)
	}
	return out, nil
}
