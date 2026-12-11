package memprovider

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/audspect/bas/internal/kms"
)

func TestWrapUnwrapRoundTripAndKeyLifecycle(t *testing.T) {
	ctx, p, ref, dek := context.Background(), New(), kms.KeyRef("k1"), []byte("0123456789abcdef0123456789abcdef")
	if _, err := p.WrapDEK(ctx, ref, dek); !errors.Is(err, kms.ErrKeyNotFound) {
		t.Fatalf("wrap under a missing key: %v, want ErrKeyNotFound", err)
	}
	if err := p.CreateKey(ref); err != nil {
		t.Fatal(err)
	}
	if err := p.CreateKey(ref); err == nil {
		t.Fatal("creating the same key twice must fail")
	}
	wrapped, err := p.WrapDEK(ctx, ref, dek)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(wrapped, dek) {
		t.Fatal("wrapped form contains the plain data key")
	}
	got, err := p.UnwrapDEK(ctx, ref, wrapped)
	if err != nil || !bytes.Equal(got, dek) {
		t.Fatalf("unwrap = %x, %v; want the original key", got, err)
	}

	p.Disable(ref)
	if _, err := p.UnwrapDEK(ctx, ref, wrapped); !errors.Is(err, kms.ErrKeyDisabled) {
		t.Fatalf("unwrap under a disabled key: %v", err)
	}
	p.Enable(ref)
	if s, err := p.Status(ctx, ref); err != nil || s != kms.StatusActive {
		t.Fatalf("status after enable = %q, %v", s, err)
	}

	p.Revoke(ref)
	p.Enable(ref) // a revoked key cannot come back
	if _, err := p.UnwrapDEK(ctx, ref, wrapped); !errors.Is(err, kms.ErrKeyRevoked) {
		t.Fatalf("unwrap under a revoked key: %v, want ErrKeyRevoked", err)
	}
}

func TestStatusFailsClosedAndShortInputIsRefused(t *testing.T) {
	ctx, p := context.Background(), New()
	if err := p.CreateKey("k"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.UnwrapDEK(ctx, "k", []byte("short")); err == nil {
		t.Fatal("a wrapped key shorter than the nonce must be refused")
	}
	p.Failing = true
	if _, err := p.Status(ctx, "k"); !errors.Is(err, kms.ErrStatusUnknown) {
		t.Fatalf("status while failing = %v, want ErrStatusUnknown", err)
	}
}
