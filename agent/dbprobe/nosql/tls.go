package nosql

import (
	"crypto/tls"
	"fmt"
)

// TLSConfig maps a ConnectionConfig.TLSMode value to a *tls.Config, using
// the same convention as agent/dbprobe/postgres and agent/dbprobe/mysql's
// own tlsFor: "" and "verify-full" verify fully, "insecure-skip-verify" is
// an explicit, deliberate opt-out, and anything else is rejected rather
// than silently downgraded to insecure. Callers gate on TLSMode == "disable"
// before calling this (TLS off entirely is a separate, engine-specific
// path, e.g. http vs https or a driver's own no-TLS option).
func TLSConfig(tlsMode string) (*tls.Config, error) {
	switch tlsMode {
	case "", "verify-full":
		return &tls.Config{}, nil
	case "insecure-skip-verify":
		return &tls.Config{InsecureSkipVerify: true}, nil
	default:
		return nil, fmt.Errorf("nosql: unknown tlsMode %q", tlsMode)
	}
}
