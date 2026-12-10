package safety

import "testing"

func TestCheckBeneficiary(t *testing.T) {
	allowed := []string{"SYN-0001", "SYN-0002"}
	cases := []struct {
		name    string
		body    string
		field   string
		allowed []string
		wantErr bool
	}{
		{"declared synthetic account passes", `{"beneficiary":"SYN-0001","amount":1}`, "beneficiary", allowed, false},
		{"second declared account passes", `{"beneficiary":"SYN-0002"}`, "beneficiary", allowed, false},
		{"undeclared account refused", `{"beneficiary":"REAL-99999"}`, "beneficiary", allowed, true},
		{"match is exact, not prefix", `{"beneficiary":"SYN-0001X"}`, "beneficiary", allowed, true},
		{"match is case-sensitive", `{"beneficiary":"syn-0001"}`, "beneficiary", allowed, true},
		{"missing field refused", `{"amount":1}`, "beneficiary", allowed, true},
		{"non-string field refused", `{"beneficiary":12345}`, "beneficiary", allowed, true},
		{"empty field refused", `{"beneficiary":""}`, "beneficiary", allowed, true},
		{"body not an object refused", `["SYN-0001"]`, "beneficiary", allowed, true},
		{"body not JSON refused", `beneficiary=SYN-0001`, "beneficiary", allowed, true},
		{"null body refused", `null`, "beneficiary", allowed, true},
		{"empty allow-list refuses everything", `{"beneficiary":"SYN-0001"}`, "beneficiary", nil, true},
		{"blank field name refused", `{"beneficiary":"SYN-0001"}`, "  ", allowed, true},
		{"nested field is not read (top-level only)", `{"payee":{"beneficiary":"SYN-0001"}}`, "beneficiary", allowed, true},
	}
	for _, c := range cases {
		err := CheckBeneficiary([]byte(c.body), c.field, c.allowed)
		if (err != nil) != c.wantErr {
			t.Errorf("%s: err=%v, wantErr=%v", c.name, err, c.wantErr)
		}
	}
}

func TestCheckBeneficiaryErrorsDoNotEchoValues(t *testing.T) {
	err := CheckBeneficiary([]byte(`{"beneficiary":"REAL-SECRET-ACCT"}`), "beneficiary", []string{"SYN-0001"})
	if err == nil {
		t.Fatal("expected refusal")
	}
	if containsSubstring(err.Error(), "REAL-SECRET-ACCT") {
		t.Errorf("error echoes the rejected beneficiary value: %q", err.Error())
	}
}

func containsSubstring(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
