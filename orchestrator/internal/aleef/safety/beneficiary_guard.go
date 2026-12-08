package safety

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/audspect/bas/internal/aleef/model"
)

// beneficiaryField is the top-level body field that names the beneficiary of a money request. It is the
// field of the synthetic bank's POST /v2/payments (and PATCH /v2/payments/{id}), per
// orchestrator/internal/aleef/bank/bank.go. A money request that does not carry it is refused (S3).
const beneficiaryField = "beneficiary_id"

// maxBeneficiaryBody bounds how much of a money request body is read for the beneficiary check.
const maxBeneficiaryBody = 1 << 20

// requiresBeneficiary reports whether any operation matching the request is classified as money.
func (g *Guard) requiresBeneficiary(r *http.Request) bool {
	for _, method := range effectiveMethods(r) {
		for _, op := range g.m.Match(method, r.URL.Path) {
			if FromOpClass(op.Class) == ClassMoney {
				return true
			}
		}
		for _, op := range g.extra {
			if !strings.EqualFold(op.Method, method) {
				continue
			}
			if model.PathMatches(op.Path, r.URL.Path) && FromOpClass(op.Class) == ClassMoney {
				return true
			}
		}
	}
	return false
}

// checkBeneficiary reads the request body, checks the beneficiary against the engagement's declared synthetic
// accounts, and restores the body so the request can still be sent. Any read failure is a refusal.
func (g *Guard) checkBeneficiary(r *http.Request) error {
	if r.Body == nil || r.Body == http.NoBody {
		return fmt.Errorf("%w: money request has no body to name a beneficiary", ErrClassRefused)
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBeneficiaryBody+1))
	_ = r.Body.Close()
	if err != nil {
		return fmt.Errorf("%w: money request body could not be read", ErrClassRefused)
	}
	if len(body) > maxBeneficiaryBody {
		return fmt.Errorf("%w: money request body is too large to check", ErrClassRefused)
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	return CheckBeneficiary(body, beneficiaryField, g.e.SimulatorBeneficiaries)
}
