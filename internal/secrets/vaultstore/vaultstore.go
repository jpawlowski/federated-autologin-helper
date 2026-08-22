// Package vaultstore keeps secrets in HashiCorp Vault or OpenBao.
//
// One driver serves both: OpenBao is an API-compatible fork, so the only difference is
// the address. That also means the free one can be the integration test target, which is
// how the Vault path gets exercised in CI without a licence.
//
// Deliberately written against the HTTP API rather than the official client. The KV v2
// surface FALH needs is four calls; the client would add a large dependency for no
// behaviour the conformance suite would notice.
package vaultstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/secrets"
)

// Config describes how to reach Vault or OpenBao.
type Config struct {
	// Address is the base URL, for example https://vault.example.com:8200.
	Address string

	// Mount is the KV v2 mount point. Usually "secret".
	Mount string

	// Prefix namespaces FALH's entries within the mount.
	Prefix string

	// Token authenticates. In production it comes from AppRole, Kubernetes auth or a
	// JWT exchange, never from the FALH database — a secret store's own credential
	// living in the thing it protects would be circular.
	Token string

	// Namespace is Vault Enterprise's tenant header. Ignored by OpenBao.
	Namespace string

	HTTPClient *http.Client
}

func (c Config) withDefaults() Config {
	if c.Mount == "" {
		c.Mount = "secret"
	}
	if c.Prefix == "" {
		c.Prefix = "falh"
	}
	if c.HTTPClient == nil {
		c.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	return c
}

// Store implements secrets.SecretStore over KV v2.
type Store struct {
	cfg Config

	// tokenMu guards renewal, so a token refresh does not race a request.
	tokenMu sync.RWMutex
}

// New builds a Store.
func New(cfg Config) (*Store, error) {
	cfg = cfg.withDefaults()
	if cfg.Address == "" {
		return nil, errors.New("vaultstore: no address configured")
	}
	if cfg.Token == "" {
		return nil, errors.New("vaultstore: no token configured; supply one through AppRole, Kubernetes auth or a JWT exchange")
	}
	return &Store{cfg: cfg}, nil
}

// Put writes one field of a secret.
//
// KV v2 stores a map per path, so the whole map is read, the field replaced and the map
// written back. A check-and-set is used so two concurrent writers cannot silently discard
// one another's field.
func (s *Store) Put(ctx context.Context, ref secrets.Ref, plaintext []byte) (secrets.Ref, error) {
	if err := s.checkRef(ref); err != nil {
		return secrets.Ref{}, err
	}

	current, version, err := s.readData(ctx, ref.Path)
	if err != nil && !errors.Is(err, secrets.ErrNotFound) {
		return secrets.Ref{}, err
	}
	if current == nil {
		current = map[string]any{}
	}
	current[fieldOf(ref)] = string(plaintext)

	body := map[string]any{
		"data":    current,
		"options": map[string]any{"cas": version},
	}
	if _, err := s.do(ctx, http.MethodPost, s.dataPath(ref.Path), body); err != nil {
		return secrets.Ref{}, err
	}

	// The version is left unpinned so that rotating the secret in Vault takes effect
	// without touching FALH.
	return secrets.Ref{Backend: ref.Backend, Path: ref.Path, Field: ref.Field}, nil
}

// Get reads one field.
func (s *Store) Get(ctx context.Context, ref secrets.Ref) ([]byte, error) {
	if err := s.checkRef(ref); err != nil {
		return nil, err
	}

	path := s.dataPath(ref.Path)
	if !ref.IsLatest() {
		path += "?version=" + url.QueryEscape(ref.Version)
	}

	raw, err := s.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}

	var response struct {
		Data struct {
			Data map[string]any `json:"data"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &response); err != nil {
		return nil, fmt.Errorf("vaultstore: reading the response: %w", err)
	}

	value, ok := response.Data.Data[fieldOf(ref)]
	if !ok {
		return nil, fmt.Errorf("%w: %s", secrets.ErrNotFound, ref)
	}
	text, ok := value.(string)
	if !ok {
		return nil, fmt.Errorf("vaultstore: %s holds a %T, not a string", ref, value)
	}
	return []byte(text), nil
}

// Delete removes one field, and the whole entry once no field remains.
func (s *Store) Delete(ctx context.Context, ref secrets.Ref) error {
	if err := s.checkRef(ref); err != nil {
		return err
	}

	current, version, err := s.readData(ctx, ref.Path)
	if errors.Is(err, secrets.ErrNotFound) {
		// Deleting something already gone is not an error: cleanup runs repeatedly and
		// after partial failures.
		return nil
	}
	if err != nil {
		return err
	}

	delete(current, fieldOf(ref))

	if len(current) == 0 {
		_, err := s.do(ctx, http.MethodDelete, s.metadataPath(ref.Path), nil)
		return err
	}

	_, err = s.do(ctx, http.MethodPost, s.dataPath(ref.Path), map[string]any{
		"data":    current,
		"options": map[string]any{"cas": version},
	})
	return err
}

// Health reports whether Vault is reachable, unsealed and willing to talk to us.
func (s *Store) Health(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.cfg.Address+"/v1/sys/health", nil)
	if err != nil {
		return fmt.Errorf("vaultstore: building the health request: %w", err)
	}

	resp, err := s.cfg.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("vaultstore: unreachable: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	switch resp.StatusCode {
	case http.StatusOK, http.StatusUnavailableForLegalReasons:
		return nil
	case http.StatusServiceUnavailable:
		// Distinct from unreachable: an operator needs to know it is sealed, not that
		// the network is broken.
		return errors.New("vaultstore: sealed")
	case http.StatusTooManyRequests:
		return errors.New("vaultstore: standby node")
	default:
		return fmt.Errorf("vaultstore: health reported %s", resp.Status)
	}
}

func (s *Store) readData(ctx context.Context, path string) (map[string]any, int, error) {
	raw, err := s.do(ctx, http.MethodGet, s.dataPath(path), nil)
	if err != nil {
		return nil, 0, err
	}

	var response struct {
		Data struct {
			Data     map[string]any `json:"data"`
			Metadata struct {
				Version int `json:"version"`
			} `json:"metadata"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &response); err != nil {
		return nil, 0, fmt.Errorf("vaultstore: reading the response: %w", err)
	}
	return response.Data.Data, response.Data.Metadata.Version, nil
}

func (s *Store) do(ctx context.Context, method, path string, body any) ([]byte, error) {
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("vaultstore: encoding the request: %w", err)
		}
		reader = bytes.NewReader(encoded)
	}

	req, err := http.NewRequestWithContext(ctx, method, s.cfg.Address+path, reader)
	if err != nil {
		return nil, fmt.Errorf("vaultstore: building the request: %w", err)
	}

	s.tokenMu.RLock()
	req.Header.Set("X-Vault-Token", s.cfg.Token)
	s.tokenMu.RUnlock()

	if s.cfg.Namespace != "" {
		req.Header.Set("X-Vault-Namespace", s.cfg.Namespace)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := s.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("vaultstore: %s %s: %w", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("vaultstore: reading the response: %w", err)
	}

	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, secrets.ErrNotFound
	case resp.StatusCode == http.StatusNoContent:
		return nil, nil
	case resp.StatusCode == http.StatusForbidden:
		// Told apart from a missing secret on purpose: a permission problem and a
		// configuration problem send an administrator to different places.
		return nil, fmt.Errorf("vaultstore: permission denied for %s; check the token's policy", path)
	case resp.StatusCode >= 400:
		return nil, fmt.Errorf("vaultstore: %s %s returned %s: %s", method, path, resp.Status, summarise(raw))
	}

	return raw, nil
}

// SetToken replaces the token, for a renewal loop.
func (s *Store) SetToken(token string) {
	s.tokenMu.Lock()
	defer s.tokenMu.Unlock()
	s.cfg.Token = token
}

func (s *Store) dataPath(path string) string {
	return "/v1/" + s.cfg.Mount + "/data/" + s.cfg.Prefix + "/" + strings.TrimPrefix(path, "/")
}

func (s *Store) metadataPath(path string) string {
	return "/v1/" + s.cfg.Mount + "/metadata/" + s.cfg.Prefix + "/" + strings.TrimPrefix(path, "/")
}

func (s *Store) checkRef(ref secrets.Ref) error {
	if ref.Backend != secrets.BackendVault && ref.Backend != secrets.BackendOpenBao {
		return fmt.Errorf("vaultstore: reference names backend %q, not %s or %s",
			ref.Backend, secrets.BackendVault, secrets.BackendOpenBao)
	}
	if ref.Path == "" {
		return errors.New("vaultstore: reference has no path")
	}
	return nil
}

func fieldOf(ref secrets.Ref) string {
	if ref.Field == "" {
		return "value"
	}
	return ref.Field
}

// summarise trims an error body to something loggable without risking a secret in a log.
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
