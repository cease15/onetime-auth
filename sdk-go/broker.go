// Package onetimeauth is the Go client SDK for onetime-auth (skeleton).
//
// Identity is conveyed via the X-Dev-Identity header for now (dev mode).
// Real deployments will plug in mTLS or a JWT bearer.
package onetimeauth

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

type PayloadKind string

const (
	PayloadKindAuth   PayloadKind = "auth"
	PayloadKindSecret PayloadKind = "secret"
	PayloadKindData   PayloadKind = "data"
)

type ExchangeResult struct {
	Credential   string `json:"credential"`
	CredentialID string `json:"credential_id"`
	ExpiresAt    string `json:"expires_at"`
	Audience     string `json:"audience"`
}

type OpenResult struct {
	CredentialID   string      `json:"credential_id"`
	Audience       string      `json:"audience"`
	Payload        []byte      `json:"-"`
	PayloadKind    PayloadKind `json:"payload_kind"`
	IssuerIdentity string      `json:"issuer_identity"`
	Purpose        string      `json:"purpose"`
}

type ExchangeOptions struct {
	Payload     []byte
	PayloadKind PayloadKind
	TTLSeconds  int
	Purpose     string
}

// BrokerError carries the HTTP status and the parsed Problem Details body.
type BrokerError struct {
	Status  int
	Problem map[string]any
}

func (e *BrokerError) Error() string {
	if title, ok := e.Problem["title"].(string); ok && title != "" {
		return fmt.Sprintf("broker error: %d %s", e.Status, title)
	}
	return fmt.Sprintf("broker error: %d (body: %v)", e.Status, e.Problem)
}

type BrokerClient struct {
	baseURL string
	headers map[string]string
	http    *http.Client
}

// NewBrokerClient constructs a client. If httpClient is nil, a 10s default is used.
func NewBrokerClient(baseURL, identity string, httpClient *http.Client) *BrokerClient {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}
	return &BrokerClient{
		baseURL: strings.TrimRight(baseURL, "/"),
		headers: map[string]string{
			"Content-Type":    "application/json",
			"X-Dev-Identity": identity,
		},
		http: httpClient,
	}
}

func freshNonce() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(buf), nil
}

func nowISO() string {
	// Microsecond precision — matches what Python's datetime.fromisoformat
	// accepts on stdlib (pre-3.11). Nanosecond precision (RFC3339Nano) trips
	// older brokers that haven't normalized the fractional component.
	return time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")
}

func (c *BrokerClient) Exchange(audience string, opts ExchangeOptions) (*ExchangeResult, error) {
	kind := opts.PayloadKind
	if kind == "" {
		kind = PayloadKindAuth
	}
	ttl := opts.TTLSeconds
	if ttl == 0 {
		ttl = 300
	}
	nonce, err := freshNonce()
	if err != nil {
		return nil, err
	}
	body := map[string]any{
		"audience":     audience,
		"payload":      nil,
		"payload_kind": string(kind),
		"ttl_seconds":  ttl,
		"purpose":      opts.Purpose,
		"nonce":        nonce,
		"issued_at":    nowISO(),
	}
	if opts.Payload != nil {
		body["payload"] = base64.StdEncoding.EncodeToString(opts.Payload)
	}
	resp, err := c.post("/v1/exchange", body)
	if err != nil {
		return nil, err
	}
	out := &ExchangeResult{}
	if err := json.Unmarshal(resp, out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *BrokerClient) Open(credential string) (*OpenResult, error) {
	nonce, err := freshNonce()
	if err != nil {
		return nil, err
	}
	body := map[string]any{
		"credential":    credential,
		"nonce":         nonce,
		"presented_at":  nowISO(),
	}
	resp, err := c.post("/v1/open", body)
	if err != nil {
		return nil, err
	}
	raw := struct {
		CredentialID   string      `json:"credential_id"`
		Audience       string      `json:"audience"`
		Payload        *string     `json:"payload"`
		PayloadKind    PayloadKind `json:"payload_kind"`
		IssuerIdentity string      `json:"issuer_identity"`
		Purpose        string      `json:"purpose"`
	}{}
	if err := json.Unmarshal(resp, &raw); err != nil {
		return nil, err
	}
	var payload []byte
	if raw.Payload != nil {
		payload, err = base64.StdEncoding.DecodeString(*raw.Payload)
		if err != nil {
			return nil, err
		}
	}
	return &OpenResult{
		CredentialID:   raw.CredentialID,
		Audience:       raw.Audience,
		Payload:        payload,
		PayloadKind:    raw.PayloadKind,
		IssuerIdentity: raw.IssuerIdentity,
		Purpose:        raw.Purpose,
	}, nil
}

func (c *BrokerClient) post(path string, body map[string]any) ([]byte, error) {
	buf, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest("POST", c.baseURL+path, bytes.NewReader(buf))
	if err != nil {
		return nil, err
	}
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		problem := map[string]any{}
		_ = json.Unmarshal(raw, &problem)
		return nil, &BrokerError{Status: resp.StatusCode, Problem: problem}
	}
	return raw, nil
}
