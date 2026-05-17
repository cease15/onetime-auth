package onetimeauth

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// vectorFile is the path to the cross-SDK conformance vectors, resolved
// relative to the sdk-go package directory.
const vectorFile = "../tests/vectors/credential_format.json"

type credentialVector struct {
	Name              string `json:"name"`
	Credential        string `json:"credential"`
	ExpectedIDHex     string `json:"expected_id_hex"`
	ExpectedSecretHex string `json:"expected_secret_hex"`
	MustFail          bool   `json:"must_fail"`
}

type credentialVectorFile struct {
	Version     string             `json:"version"`
	Description string             `json:"description"`
	Tests       []credentialVector `json:"tests"`
}

func loadCredentialVectors(t *testing.T) credentialVectorFile {
	t.Helper()
	path, err := filepath.Abs(vectorFile)
	if err != nil {
		t.Fatalf("resolve vector path: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read vectors %s: %v", path, err)
	}
	var vf credentialVectorFile
	if err := json.Unmarshal(data, &vf); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	if len(vf.Tests) == 0 {
		t.Fatalf("no test vectors found in %s", path)
	}
	return vf
}

func TestParseCredential_Vectors(t *testing.T) {
	vf := loadCredentialVectors(t)

	for _, vec := range vf.Tests {
		vec := vec
		t.Run(vec.Name, func(t *testing.T) {
			id, secret, err := ParseCredential(vec.Credential)

			if vec.MustFail {
				if err == nil {
					t.Fatalf("expected error for vector %q, got id=%x secret=%x", vec.Name, id, secret)
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error for vector %q: %v", vec.Name, err)
			}
			if got := hex.EncodeToString(id); got != vec.ExpectedIDHex {
				t.Errorf("id hex mismatch for %q: got %s, want %s", vec.Name, got, vec.ExpectedIDHex)
			}
			if got := hex.EncodeToString(secret); got != vec.ExpectedSecretHex {
				t.Errorf("secret hex mismatch for %q: got %s, want %s", vec.Name, got, vec.ExpectedSecretHex)
			}
		})
	}
}
