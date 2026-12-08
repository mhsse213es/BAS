package safety

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

// moneyReq builds a request with a body, which money requests must carry (the beneficiary is read from it).
func moneyReq(t *testing.T, method, url, body string) *http.Request {
	t.Helper()
	r, err := http.NewRequestWithContext(context.Background(), method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestGuardMoneyBeneficiaryEnforced(t *testing.T) {
	g, _ := newTestGuard(t, func(e *Engagement) {
		e.SimulatedRail = true
		e.SimulatorBeneficiaries = []string{"SIM"}
		e.Operations = []string{"POST /api/pay"}
	}, GuardOptions{})
	var calls int32
	rt := g.Transport(okTransport(&calls))

	r, err := rt.RoundTrip(moneyReq(t, "POST", uatOrigin+"/api/pay", `{"beneficiary_id":"SIM","amount":1}`))
	if err != nil {
		t.Fatalf("declared beneficiary refused: %v", err)
	}
	r.Body.Close()
	if n := atomic.LoadInt32(&calls); n != 1 {
		t.Fatalf("declared request did not reach the target once: %d", n)
	}

	for _, body := range []string{`{"beneficiary_id":"REAL-1"}`, `{"amount":1}`, `{"beneficiary_id":""}`} {
		if _, err := rt.RoundTrip(moneyReq(t, "POST", uatOrigin+"/api/pay", body)); !errors.Is(err, ErrClassRefused) {
			t.Fatalf("body %s: want class refusal, got %v", body, err)
		}
	}
	if n := atomic.LoadInt32(&calls); n != 1 {
		t.Fatalf("refused money requests reached the target: %d calls", n)
	}
}

func TestGuardMoneyBeneficiaryNoBodyRefused(t *testing.T) {
	g, _ := newTestGuard(t, func(e *Engagement) {
		e.SimulatedRail = true
		e.SimulatorBeneficiaries = []string{"SIM"}
		e.Operations = []string{"POST /api/pay"}
	}, GuardOptions{})
	var calls int32
	rt := g.Transport(okTransport(&calls))
	if _, err := rt.RoundTrip(moneyReq(t, "POST", uatOrigin+"/api/pay", "")); !errors.Is(err, ErrClassRefused) {
		t.Fatalf("money request with no body: want refusal, got %v", err)
	}
	if n := atomic.LoadInt32(&calls); n != 0 {
		t.Fatalf("bodiless money request reached the target: %d", n)
	}
}
