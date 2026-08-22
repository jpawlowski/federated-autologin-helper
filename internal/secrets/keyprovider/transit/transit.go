// Package transit wraps data keys using Vault's or OpenBao's transit engine.
//
// This is the combination worth having: ciphertext stays in the local database, while the
// key that protects it never leaves the KMS. No round trip per read once a data key is
// cached, and revoking the key at the KMS renders the entire database unreadable at once.
// See ADR 0002.
package transit

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Config describes the transit engine to use.
type Config struct {
	// Address is the Vault or OpenBao base URL.
	Address string

	// Mount is the transit mount point, usually "transit".
	Mount string

	// KeyName is the encryption key within it.
	KeyName string

	// Token authenticates. From AppRole, Kubernetes auth or a JWT exchange — never from
	// the FALH database, which would be circular.
	Token string

	Namespace  string
	HTTPClient *http.Client
}

func (c Config) withDefaults() Config {
	if c.Mount == "" {
		c.Mount = "transit"
	}
	if c.HTTPClient == nil {
		c.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	return c
}

// Provider wraps and unwraps data keys through the transit engine.
type Provider struct {
	cfg Config
	mu  sync.RWMutex
}

// New builds a Provider.
func New(cfg Config) (*Provider, error) {
	cfg = cfg.withDefaults()
	switch {
	case cfg.Address == "":
		return nil, errors.New("transit: no address configured")
	case cfg.KeyName == "":
		return nil, errors.New("transit: no key name configured")
	case cfg.Token == "":
		return nil, errors.New("transit: no token configured")
	}
	return &Provider{cfg: cfg}, nil
}

// WrapDEK encrypts a data key.
//
// The returned value is Vault's own ciphertext, which carries the key version in its
// prefix — so a rotated key can still unwrap what an earlier version wrapped, without
// FALH tracking versions itself.
func (p *Provider) WrapDEK(ctx context.Context, dek []byte) ([]byte, string, error) {
	response, err := p.call(ctx, "encrypt", map[string]any{
		"plaintext": base64.StdEncoding.EncodeToString(dek),
	})
	if err != nil {
		return nil, "", err
	}

	var body struct {
		Data struct {
			Ciphertext string `json:"ciphertext"`
			KeyVersion int    `json:"key_version"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response, &body); err != nil {
		return nil, "", fmt.Errorf("transit: reading the response: %w", err)
	}
	if body.Data.Ciphertext == "" {
		return nil, "", errors.New("transit: the response carried no ciphertext")
	}

	keyID := fmt.Sprintf("transit:%s:v%d", p.cfg.KeyName, body.Data.KeyVersion)
	return []byte(body.Data.Ciphertext), keyID, nil
}

// UnwrapDEK recovers a data key.
//
// The transit engine authenticates the ciphertext itself, so an altered wrapped key is
// refused there rather than unwrapping to something silently wrong — which is what the
// KeyProvider contract requires.
func (p *Provider) UnwrapDEK(ctx context.Context, wrapped []byte, keyID string) ([]byte, error) {
	response, err := p.call(ctx, "decrypt", map[string]any{
		"ciphertext": string(wrapped),
	})
	if err != nil {
		if strings.Contains(err.Error(), "400") {
			return nil, fmt.Errorf("transit: the wrapped key failed authentication (recorded against %s): %w", keyID, err)
		}
		return nil, err
	}

	var body struct {
		Data struct {
			Plaintext string `json:"plaintext"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response, &body); err != nil {
		return nil, fmt.Errorf("transit: reading the response: %w", err)
	}

	dek, err := base64.StdEncoding.DecodeString(body.Data.Plaintext)
	if err != nil {
		return nil, fmt.Errorf("transit: decoding the data key: %w", err)
	}
	return dek, nil
}

// Health reports whether the transit engine is usable.
//
// It checks the key exists rather than only that the server answers: a reachable Vault
// with the wrong mount or a missing key would otherwise look healthy right up until the
// first sign-in.
func (p *Provider) Health(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		p.cfg.Address+"/v1/"+p.cfg.Mount+"/keys/"+p.cfg.KeyName, nil)
	if err != nil {
		return fmt.Errorf("transit: building the health request: %w", err)
	}
	p.setHeaders(req)

	resp, err := p.cfg.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("transit: unreachable: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	switch resp.StatusCode {
	case http.StatusOK:
		return nil
	case http.StatusNotFound:
		return fmt.Errorf("transit: key %q does not exist under mount %q", p.cfg.KeyName, p.cfg.Mount)
	case http.StatusForbidden:
		return fmt.Errorf("transit: the token may not read key %q; check its policy", p.cfg.KeyName)
	default:
		return fmt.Errorf("transit: health reported %s", resp.Status)
	}
}

// SetToken replaces the token, for a renewal loop.
func (p *Provider) SetToken(token string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cfg.Token = token
}

func (p *Provider) call(ctx context.Context, operation string, body map[string]any) ([]byte, error) {
	encoded, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("transit: encoding the request: %w", err)
	}

	path := fmt.Sprintf("%s/v1/%s/%s/%s", p.cfg.Address, p.cfg.Mount, operation, p.cfg.KeyName)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, path, bytes.NewReader(encoded))
	if err != nil {
		return nil, fmt.Errorf("transit: building the request: %w", err)
	}
	p.setHeaders(req)
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("transit: %s: %w", operation, err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("transit: reading the response: %w", err)
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("transit: %s returned %d: %s", operation, resp.StatusCode, summarise(raw))
	}
	return raw, nil
}

func (p *Provider) setHeaders(req *http.Request) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	req.Header.Set("X-Vault-Token", p.cfg.Token)
	if p.cfg.Namespace != "" {
		req.Header.Set("X-Vault-Namespace", p.cfg.Namespace)
	}
}

func summarise(raw []byte) string {
	const limit = 200
	text := strings.TrimSpace(string(raw))
	if len(text) > limit {
		return text[:limit] + "…"
	}
	if text == "" {
		return "(no body)"
	}
	return text
}
