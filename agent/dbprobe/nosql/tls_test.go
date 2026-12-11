package nosql

import "testing"

func TestTLSConfig_VerifiesByDefault(t *testing.T) {
	for _, mode := range []string{"", "verify-full"} {
		cfg, err := TLSConfig(mode)
		if err != nil {
			t.Fatalf("mode %q: %v", mode, err)
		}
		if cfg.InsecureSkipVerify {
			t.Fatalf("mode %q: expected full verification, got InsecureSkipVerify=true", mode)
		}
	}
}

func TestTLSConfig_InsecureSkipVerifyIsExplicitOptOut(t *testing.T) {
	cfg, err := TLSConfig("insecure-skip-verify")
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.InsecureSkipVerify {
		t.Fatal("expected InsecureSkipVerify=true for the explicit opt-out mode")
	}
}

func TestTLSConfig_UnknownModeIsRejectedNotDowngraded(t *testing.T) {
	if _, err := TLSConfig("verify-ca"); err == nil {
		t.Fatal("expected an unrecognized tlsMode to be rejected, not silently treated as insecure")
	}
	if _, err := TLSConfig("typo-full"); err == nil {
		t.Fatal("expected an unrecognized tlsMode to be rejected, not silently treated as insecure")
	}
}
