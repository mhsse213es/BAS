package velocity

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/audspect/bas/internal/aleef/model"
	"github.com/audspect/bas/internal/aleef/safety"
	"github.com/audspect/bas/internal/targetscope"
)

const sandbox = "https://uat.bank.example:8443"
const payPath = "/v2/payments"

var t0 = time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)

// fakeTransport answers the payment-create path with the statuses in order, then 200.
type fakeTransport struct {
	statuses []int
	calls    int32
	auth     []string
}

func (f *fakeTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	n := atomic.AddInt32(&f.calls, 1)
	f.auth = append(f.auth, r.Header.Get("Authorization"))
	code := 200
	if int(n) <= len(f.statuses) {
		code = f.statuses[n-1]
	}
	return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader("")), Request: r, Header: http.Header{}}, nil
}

// guardFor builds a real engagement guard for the sandbox: the payment operation is money, the rail is simulated,
// and SIM-1 is the declared beneficiary.
func guardFor(t *testing.T, rps float64) *safety.Guard {
	t.Helper()
	e := safety.Engagement{
		ID: "eng-vel", Customer: "Example Bank", Environment: "uat",
		Hosts:     []string{sandbox},
		Approver:  "ciso@bank.example",
		NotBefore: t0.Add(-time.Hour), NotAfter: t0.Add(24 * time.Hour),
		MaxRequests: 1000, MaxConcurrent: 2, RPS: rps,
		SimulatedRail:          true,
		SimulatorBeneficiaries: []string{"SIM-BEN-1"},
		Operations:             []string{"POST " + payPath},
	}
	scope := &targetscope.TargetScopeImport{SourceType: "manual",
		AuthorizedTargets: []targetscope.AuthorizedTarget{{Host: "uat.bank.example"}}}
	m := model.Model{Operations: []model.Operation{{ID: "createPayment", Method: "POST", Path: payPath, Class: model.ClassMoney}}}
	g, err := safety.NewGuard(e, scope, m, safety.GuardOptions{Now: func() time.Time { return t0 }, Sleep: func(context.Context, time.Duration) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// probeCfg returns a valid config whose sender is the guard's wrapped fake client.
func probeCfg(t *testing.T, statuses []int, mut func(*Config)) (Config, *fakeTransport) {
	t.Helper()
	g := guardFor(t, 1000)
	ft := &fakeTransport{statuses: statuses}
	doer, err := g.WrapDoer(&http.Client{Transport: ft})
	if err != nil {
		t.Fatal(err)
	}
	c := Config{
		Guard: g, Doer: doer,
		BaseURL: sandbox, Path: payPath,
		Account: "SYN-ACC-1", Synthetic: []string{"SYN-ACC-1"},
		Beneficiary: "SIM-BEN-1", Beneficiaries: []string{"SIM-BEN-1"},
		ProbeAmount: 1, BurstAmount: 1, BurstCount: 10, Rate: 1000,
		Now:   func() time.Time { return t0 },
		Sleep: func(context.Context, time.Duration) error { return nil },
	}
	if mut != nil {
		mut(&c)
	}
	return c, ft
}

func TestProbeDetectsTripAndStopsThere(t *testing.T) {
	// probe 200, then burst: 200, 200, 429 (trip at attempt 3)
	c, ft := probeCfg(t, []int{200, 200, 200, 429}, nil)
	rep, err := Run(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Tripped || rep.TripStatus != 429 || rep.TripAttempt != 3 {
		t.Fatalf("want trip 429 at attempt 3, got %+v", rep)
	}
	if rep.Attempts != 3 {
		t.Fatalf("burst should stop at the trip: attempts=%d", rep.Attempts)
	}
	if got := atomic.LoadInt32(&ft.calls); got != 4 { // 1 probe + 3 burst; nothing sent after the trip
		t.Fatalf("requests sent = %d, want 4", got)
	}
	if !rep.Simulated {
		t.Fatal("report must be marked simulated")
	}
}

func TestProbeReportsNoTripWhenControlAbsent(t *testing.T) {
	c, ft := probeCfg(t, nil, func(c *Config) { c.BurstCount = 5 })
	rep, err := Run(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Tripped || rep.Attempts != 5 || rep.StatusCounts[200] != 5 {
		t.Fatalf("unprotected target: %+v", rep)
	}
	if atomic.LoadInt32(&ft.calls) != 6 {
		t.Fatalf("requests sent = %d, want 6", atomic.LoadInt32(&ft.calls))
	}
}

func TestProbeTripOnProbeSendsNoBurst(t *testing.T) {
	c, ft := probeCfg(t, []int{403}, nil)
	rep, err := Run(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.ProbeTripped || rep.Attempts != 0 || atomic.LoadInt32(&ft.calls) != 1 {
		t.Fatalf("probe trip should send only the probe: %+v calls=%d", rep, ft.calls)
	}
}

func TestTimeToTripMeasuredFromFirstBurstRequest(t *testing.T) {
	clock := t0
	c, _ := probeCfg(t, []int{200, 200, 200, 429}, func(c *Config) {
		c.Now = func() time.Time { return clock }
		c.Sleep = func(context.Context, time.Duration) error { clock = clock.Add(100 * time.Millisecond); return nil }
	})
	rep, err := Run(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	if rep.TimeToTrip <= 0 {
		t.Fatalf("time to trip not measured: %v", rep.TimeToTrip)
	}
}

func TestSafetyRefusalsBeforeAnyRequest(t *testing.T) {
	cases := map[string]func(*Config){
		"no guard":                 func(c *Config) { c.Guard = nil },
		"no sender":                func(c *Config) { c.Doer = nil },
		"no synthetic accounts":    func(c *Config) { c.Synthetic = nil },
		"account not synthetic":    func(c *Config) { c.Account = "REAL-ACC-9" },
		"no beneficiaries":         func(c *Config) { c.Beneficiaries = nil },
		"beneficiary not declared": func(c *Config) { c.Beneficiary = "REAL-BEN-9" },
		"probe over cap":           func(c *Config) { c.ProbeAmount = MaxAmountUnit + 1 },
		"burst amount zero":        func(c *Config) { c.BurstAmount = 0 },
		"burst over cap":           func(c *Config) { c.BurstCount = MaxBurstCount + 1 },
		"burst zero":               func(c *Config) { c.BurstCount = 0 },
		"rate zero":                func(c *Config) { c.Rate = 0 },
		"no base URL":              func(c *Config) { c.BaseURL = "" },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			c, ft := probeCfg(t, nil, mut)
			if _, err := Run(context.Background(), c); err == nil {
				t.Fatal("expected refusal")
			}
			if n := atomic.LoadInt32(&ft.calls); n != 0 {
				t.Fatalf("refused probe sent %d requests", n)
			}
		})
	}
}

func TestEngagementRPSCapsTheRate(t *testing.T) {
	var waits []time.Duration
	c, _ := probeCfg(t, nil, func(c *Config) {
		c.Guard = guardFor(t, 2) // engagement allows 2 rps
		c.Rate = 1000
		c.BurstCount = 2
		c.Sleep = func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }
	})
	c.Doer, _ = c.Guard.WrapDoer(&http.Client{Transport: &fakeTransport{}})
	if _, err := Run(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	for _, w := range waits {
		if w < 500*time.Millisecond {
			t.Fatalf("rate not capped by engagement RPS: wait %v", w)
		}
	}
}

func TestGuardRefusalStopsTheProbe(t *testing.T) {
	// the guard refuses an undeclared route, so the sender returns an error and the probe stops without a burst
	c, _ := probeCfg(t, nil, func(c *Config) { c.Path = "/v2/unlisted" })
	rep, err := Run(context.Background(), c)
	if err != nil {
		t.Fatalf("a guard refusal should be reported, not returned: %v", err)
	}
	if rep.StoppedReason == "" || rep.Tripped || rep.Attempts != 0 {
		t.Fatalf("guard refusal not reported as a stop: %+v", rep)
	}
}

func TestProbeSendsDeclaredAuthorization(t *testing.T) {
	c, ft := probeCfg(t, nil, func(c *Config) { c.BurstCount = 2; c.Authorization = "Bearer test-token" })
	if _, err := Run(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if len(ft.auth) != 3 {
		t.Fatalf("requests = %d, want 3", len(ft.auth))
	}
	for i, a := range ft.auth {
		if a != "Bearer test-token" {
			t.Fatalf("request %d sent Authorization %q", i, a)
		}
	}
}
