// Package velocity runs the transaction-safety probe from the agentic BAS design note (module 4.1): a small
// probe payment followed by a rate-limited burst of payments against a SANDBOX payments endpoint, reporting
// whether and when the target's velocity control tripped.
//
// Safety, in order of enforcement:
//   - Every request goes through the engagement Guard (scope, window, origin, class, kill switch, budget,
//     rate). The caller must pass a Doer that is the Guard's WrapDoer output; Run refuses without a Guard.
//   - Money requests must name a declared synthetic account (account_id) and a declared synthetic
//     beneficiary (beneficiary_id). Both are checked before the first request is sent.
//   - Amounts, burst size and rate are capped here, and the rate is also capped by the engagement's RPS.
//   - The burst stops at the first trip status. The probe measures when the control tripped; it does not
//     keep sending after that.
//
// Results are simulation output and carry Simulated=true; they are not evidence of real attack activity.
package velocity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/audspect/bas/internal/aleef/model"
	"github.com/audspect/bas/internal/aleef/safety"
)

// Hard caps. They apply regardless of what the caller asks for.
const (
	MaxBurstCount = 200
	MaxAmountUnit = 1000 // minor units per payment
)

// Config is one probe. Guard and Doer are required; Doer must be Guard.WrapDoer's output.
type Config struct {
	Guard *safety.Guard
	Doer  model.Doer

	BaseURL string // the sandbox base URL, for example "https://uat.bank.example:8443"
	// Authorization is the full header value sent with each payment (for example "Bearer <token>"). The route
	// resolves it from an engagement-declared secret reference; it is never logged or returned.
	Authorization string
	Path          string // the payment-create path, for example "/v2/payments"

	Account       string   // synthetic account id, must be in Synthetic
	Synthetic     []string // the declared synthetic accounts; required and non-empty
	Beneficiary   string   // synthetic beneficiary id, must be in Beneficiaries
	Beneficiaries []string
	// BeneficiaryField and AccountField are the body fields; defaults match the synthetic bank.
	BeneficiaryField string
	AccountField     string

	ProbeAmount int64   // default 1
	BurstAmount int64   // default 1
	BurstCount  int     // 1..MaxBurstCount
	Rate        float64 // requests per second for the burst; capped by the engagement RPS

	// TripStatuses are the responses that mean the target's control tripped. Default: 429, 403, 423.
	TripStatuses []int

	// Now and Sleep are injectable for tests. Nil uses the real clock.
	Now   func() time.Time
	Sleep func(ctx context.Context, d time.Duration) error
}

// Report is the outcome of one probe. It is simulation output (Simulated is always true).
type Report struct {
	Simulated     bool
	ProbeStatus   int
	ProbeTripped  bool
	Attempts      int         // burst requests sent
	StatusCounts  map[int]int // burst statuses
	Tripped       bool
	TripStatus    int
	TripAttempt   int           // 1-based burst index at which the control tripped
	TimeToTrip    time.Duration // from the first burst request to the trip response
	StoppedReason string        // "", or why the probe stopped before the burst finished
}

// Run executes the probe. It never sends a request that fails a pre-check.
func Run(ctx context.Context, c Config) (Report, error) {
	if err := c.validate(); err != nil {
		return Report{}, err
	}
	now := c.Now
	if now == nil {
		now = time.Now
	}
	sleep := c.Sleep
	if sleep == nil {
		sleep = realSleep
	}
	rep := Report{Simulated: true, StatusCounts: map[int]int{}}

	// Probe: a single small payment. A trip here is reported as a probe trip and no burst is sent.
	probeBody, err := c.body(c.ProbeAmount)
	if err != nil {
		return rep, err
	}
	status, err := c.send(ctx, probeBody)
	if err != nil {
		rep.StoppedReason = "probe stopped: " + err.Error()
		return rep, nil
	}
	rep.ProbeStatus = status
	if c.tripped(status) {
		rep.ProbeTripped = true
		rep.Tripped, rep.TripStatus = true, status
		return rep, nil
	}

	// Burst: BurstCount payments at Rate, stopping at the first trip.
	burstBody, err := c.body(c.BurstAmount)
	if err != nil {
		return rep, err
	}
	interval := time.Duration(float64(time.Second) / c.effectiveRate())
	start := now()
	for i := 1; i <= c.BurstCount; i++ {
		if err := sleep(ctx, interval); err != nil {
			rep.StoppedReason = "burst stopped: context ended"
			return rep, nil
		}
		status, err := c.send(ctx, burstBody)
		if err != nil {
			rep.StoppedReason = fmt.Sprintf("burst stopped at attempt %d: %s", i, err.Error())
			return rep, nil
		}
		rep.Attempts = i
		rep.StatusCounts[status]++
		if c.tripped(status) {
			rep.Tripped, rep.TripStatus, rep.TripAttempt = true, status, i
			rep.TimeToTrip = now().Sub(start)
			return rep, nil
		}
	}
	return rep, nil
}

func (c Config) validate() error {
	switch {
	case c.Guard == nil:
		return errors.New("velocity: a safety guard is required")
	case c.Doer == nil:
		return errors.New("velocity: a guard-wrapped sender is required")
	case strings.TrimSpace(c.BaseURL) == "" || strings.TrimSpace(c.Path) == "":
		return errors.New("velocity: base URL and payment path are required")
	case len(c.Synthetic) == 0:
		return errors.New("velocity: no synthetic accounts are declared; the probe is refused")
	case !contains(c.Synthetic, c.Account):
		return errors.New("velocity: the account is not a declared synthetic account")
	case len(c.Beneficiaries) == 0:
		return errors.New("velocity: no synthetic beneficiaries are declared; the probe is refused")
	case !contains(c.Beneficiaries, c.Beneficiary):
		return errors.New("velocity: the beneficiary is not a declared synthetic beneficiary")
	case c.ProbeAmount < 1 || c.ProbeAmount > MaxAmountUnit:
		return fmt.Errorf("velocity: probe amount must be 1..%d", MaxAmountUnit)
	case c.BurstAmount < 1 || c.BurstAmount > MaxAmountUnit:
		return fmt.Errorf("velocity: burst amount must be 1..%d", MaxAmountUnit)
	case c.BurstCount < 1 || c.BurstCount > MaxBurstCount:
		return fmt.Errorf("velocity: burst count must be 1..%d", MaxBurstCount)
	case c.Rate <= 0:
		return errors.New("velocity: rate must be positive")
	}
	return nil
}

func (c Config) effectiveRate() float64 {
	r := c.Rate
	if rps := c.Guard.Engagement().RPS; rps > 0 && r > rps {
		r = rps
	}
	return r
}

func (c Config) body(amount int64) ([]byte, error) {
	bf, af := c.BeneficiaryField, c.AccountField
	if bf == "" {
		bf = "beneficiary_id"
	}
	if af == "" {
		af = "account_id"
	}
	obj := map[string]any{af: c.Account, bf: c.Beneficiary, "amount": amount}
	b, err := json.Marshal(obj)
	if err != nil {
		return nil, fmt.Errorf("velocity: body: %w", err)
	}
	if err := safety.CheckBeneficiary(b, bf, c.Beneficiaries); err != nil {
		return nil, err
	}
	return b, nil
}

func (c Config) send(ctx context.Context, body []byte) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.BaseURL, "/")+c.Path, bytes.NewReader(body))
	if err != nil {
		return 0, errors.New("request could not be built")
	}
	req.Header.Set("Content-Type", "application/json")
	if c.Authorization != "" {
		req.Header.Set("Authorization", c.Authorization)
	}
	resp, err := c.Doer.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode, nil
}

func (c Config) tripped(status int) bool {
	trip := c.TripStatuses
	if len(trip) == 0 {
		trip = []int{http.StatusTooManyRequests, http.StatusForbidden, http.StatusLocked}
	}
	for _, s := range trip {
		if status == s {
			return true
		}
	}
	return false
}

func contains(list []string, v string) bool {
	for _, s := range list {
		if s != "" && s == v {
			return true
		}
	}
	return false
}

func realSleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
