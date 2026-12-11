package main

import (
	"testing"

	"github.com/audspect/bas/internal/apibas/lab"
)

func TestConfigFromEnvNeedsTheThreeBaseTokens(t *testing.T) {
	t.Setenv("APIBAS_CUSTOMER_A_TOKEN", "BAS-SIM-A")
	t.Setenv("APIBAS_CUSTOMER_B_TOKEN", "")
	t.Setenv("APIBAS_LAB_ADMIN_TOKEN", "BAS-SIM-ADMIN")
	if _, err := configFromEnv(lab.Mode("vulnerable"), fixtures()["orders-two-tenant"]); err == nil {
		t.Fatal("a missing customer token must be refused")
	}
}

func TestConfigFromEnvNamesEachCallerAndKeepsTheRevokedTokenKnown(t *testing.T) {
	t.Setenv("APIBAS_CUSTOMER_A_TOKEN", "BAS-SIM-A")
	t.Setenv("APIBAS_CUSTOMER_B_TOKEN", "BAS-SIM-B")
	t.Setenv("APIBAS_LAB_ADMIN_TOKEN", "BAS-SIM-ADMIN")
	t.Setenv("APIBAS_CUSTOMER_A_REVOKED_TOKEN", "BAS-SIM-OLD")
	t.Setenv("APIBAS_NBFC_OFFICER_TOKEN", "BAS-SIM-OFFICER")
	cfg, err := configFromEnv(lab.Mode("fixed"), fixtures()["nbfc-two-borrower"])
	if err != nil {
		t.Fatal(err)
	}
	for token, caller := range map[string]string{"BAS-SIM-A": "cust-a", "BAS-SIM-B": "cust-b", "BAS-SIM-OFFICER": "loan-officer", "BAS-SIM-OLD": "cust-a"} {
		if cfg.Tokens[token] != caller {
			t.Errorf("token for %s mapped to %q", caller, cfg.Tokens[token])
		}
	}
	if len(cfg.Revoked) != 1 || cfg.Revoked[0] != "BAS-SIM-OLD" {
		t.Errorf("revoked = %v", cfg.Revoked)
	}
}

func TestEveryFixtureIsListedUnderItsOwnName(t *testing.T) {
	for name, fx := range fixtures() {
		if fx.Name != name {
			t.Errorf("fixture %q is registered as %q", fx.Name, name)
		}
	}
}
