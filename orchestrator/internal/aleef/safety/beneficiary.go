package safety

import (
	"encoding/json"
	"strings"
)

// CheckBeneficiary enforces the synthetic-account rule (agentic BAS design note, S3) on one
// money request body: the beneficiary named in body[field] must be one of the engagement's
// SimulatorBeneficiaries. It fails closed: a body that is not a JSON object, a missing or
// non-string field, an empty field, or an empty allow-list is a refusal, never a pass.
//
// Only top-level fields are read. The field name is supplied by the caller and must be
// declared per operation by the administrator; this function does not guess it.
// Errors never echo the beneficiary value or the body.
func CheckBeneficiary(body []byte, field string, allowed []string) error {
	if strings.TrimSpace(field) == "" {
		return refuse("beneficiary field name is required")
	}
	if len(allowed) == 0 {
		return refuse("no simulator beneficiaries are declared; money operations are refused")
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(body, &obj); err != nil || obj == nil {
		return refuse("money request body is not a JSON object")
	}
	raw, ok := obj[field]
	if !ok {
		return refuse("money request names no beneficiary in field %q", field)
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return refuse("beneficiary field %q is not a string", field)
	}
	if value == "" {
		return refuse("beneficiary field %q is empty", field)
	}
	for _, a := range allowed {
		if value == a {
			return nil
		}
	}
	return refuse("beneficiary field %q is not a declared synthetic account", field)
}
