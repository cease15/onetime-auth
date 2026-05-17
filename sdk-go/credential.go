package onetimeauth

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// credentialPrefix is the fixed prefix for otex_v1 credentials (§6.1).
const credentialPrefix = "otex_v1_"

// Expected raw byte lengths for the credential's id and secret components.
const (
	credentialIDLen     = 16
	credentialSecretLen = 32
)

// ParseCredential decodes an otex_v1 credential string into its raw id (16 bytes)
// and secret (32 bytes) components. The wire format is:
//
//	otex_v1_<base64url(id)>.<base64url(secret)>
//
// where both halves use base64url encoding without padding. ParseCredential
// returns a non-nil error if the prefix is wrong, the dot separator is missing,
// either half fails to decode, or the decoded lengths do not match the spec.
func ParseCredential(s string) (id, secret []byte, err error) {
	if !strings.HasPrefix(s, credentialPrefix) {
		return nil, nil, fmt.Errorf("onetimeauth: credential missing %q prefix", credentialPrefix)
	}
	body := s[len(credentialPrefix):]

	idPart, secretPart, ok := strings.Cut(body, ".")
	if !ok {
		return nil, nil, errors.New("onetimeauth: credential missing '.' separator")
	}
	if strings.Contains(secretPart, ".") {
		return nil, nil, errors.New("onetimeauth: credential has more than one '.' separator")
	}

	id, err = base64.RawURLEncoding.DecodeString(idPart)
	if err != nil {
		return nil, nil, fmt.Errorf("onetimeauth: decode id: %w", err)
	}
	if len(id) != credentialIDLen {
		return nil, nil, fmt.Errorf("onetimeauth: id length = %d, want %d", len(id), credentialIDLen)
	}

	secret, err = base64.RawURLEncoding.DecodeString(secretPart)
	if err != nil {
		return nil, nil, fmt.Errorf("onetimeauth: decode secret: %w", err)
	}
	if len(secret) != credentialSecretLen {
		return nil, nil, fmt.Errorf("onetimeauth: secret length = %d, want %d", len(secret), credentialSecretLen)
	}

	return id, secret, nil
}
