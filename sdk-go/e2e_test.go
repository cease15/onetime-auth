package onetimeauth

import (
	"bytes"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

// TestE2E exercises the SDK end-to-end against a live Broker. The orchestrator
// (scripts/run-e2e.sh or CI) sets OTEX_E2E_URL before running this test.
func TestE2E(t *testing.T) {
	url := os.Getenv("OTEX_E2E_URL")
	if url == "" {
		t.Skip("OTEX_E2E_URL not set; skipping live-broker E2E")
	}

	t.Run("auth_round_trip", func(t *testing.T) {
		issuer := NewBrokerClient(url, "svc-issuer", nil)
		audience := NewBrokerClient(url, "svc-audience", nil)

		r, err := issuer.Exchange("https://test.example", ExchangeOptions{
			PayloadKind: PayloadKindAuth,
		})
		if err != nil {
			t.Fatalf("Exchange: %v", err)
		}
		if !strings.HasPrefix(r.Credential, "otex_v1_") {
			t.Fatalf("unexpected credential prefix: %s", r.Credential)
		}
		if r.Audience != "https://test.example" {
			t.Errorf("audience echo mismatch: %s", r.Audience)
		}

		opened, err := audience.Open(r.Credential)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if opened.PayloadKind != PayloadKindAuth {
			t.Errorf("payload_kind = %s, want auth", opened.PayloadKind)
		}
		if opened.Payload != nil {
			t.Errorf("payload should be nil for auth mode, got %q", opened.Payload)
		}
		if opened.IssuerIdentity != "svc-issuer" {
			t.Errorf("issuer_identity = %s, want svc-issuer", opened.IssuerIdentity)
		}
	})

	t.Run("secret_round_trip", func(t *testing.T) {
		issuer := NewBrokerClient(url, "svc-issuer", nil)
		audience := NewBrokerClient(url, "svc-audience", nil)
		want := []byte("database-password-shh")

		r, err := issuer.Exchange("https://recipient.example", ExchangeOptions{
			Payload:     want,
			PayloadKind: PayloadKindSecret,
		})
		if err != nil {
			t.Fatalf("Exchange: %v", err)
		}
		opened, err := audience.Open(r.Credential)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if !bytes.Equal(opened.Payload, want) {
			t.Errorf("payload mismatch: got %q, want %q", opened.Payload, want)
		}
	})

	t.Run("double_open_fails", func(t *testing.T) {
		issuer := NewBrokerClient(url, "svc-issuer", nil)
		audience := NewBrokerClient(url, "svc-audience", nil)
		r, err := issuer.Exchange("https://x", ExchangeOptions{
			PayloadKind: PayloadKindAuth,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := audience.Open(r.Credential); err != nil {
			t.Fatalf("first Open should succeed: %v", err)
		}
		_, err = audience.Open(r.Credential)
		if err == nil {
			t.Fatal("second Open should fail (credential already consumed)")
		}
		brokerErr, ok := err.(*BrokerError)
		if !ok {
			t.Fatalf("expected *BrokerError, got %T: %v", err, err)
		}
		if brokerErr.Status != 404 && brokerErr.Status != 410 {
			t.Errorf("expected 404 or 410 on double open, got %d", brokerErr.Status)
		}
	})

	t.Run("parse_credential_accepts_live_format", func(t *testing.T) {
		issuer := NewBrokerClient(url, "svc-issuer", nil)
		r, err := issuer.Exchange("https://x", ExchangeOptions{
			PayloadKind: PayloadKindAuth,
		})
		if err != nil {
			t.Fatal(err)
		}
		id, secret, err := ParseCredential(r.Credential)
		if err != nil {
			t.Fatalf("ParseCredential: %v", err)
		}
		if len(id) != 16 {
			t.Errorf("id length = %d, want 16", len(id))
		}
		if len(secret) != 32 {
			t.Errorf("secret length = %d, want 32", len(secret))
		}
		if hex.EncodeToString(id) == strings.Repeat("0", 32) {
			t.Errorf("id should be CSPRNG output, not zeros")
		}
	})
}
