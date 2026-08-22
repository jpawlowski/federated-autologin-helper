// Package onepasswordstore reads and writes entries in 1Password through Connect or a
// service account.
//
// Technically the cleanest of the password manager integrations: a documented REST API,
// no sidecar, and read and write both supported. It needs a 1Password Business
// subscription, which is the reason it is not the recommended default for a project whose
// premise is that it costs nothing to run.
//
// Written against the REST API rather than the SDK for the same reason as the Vault
// driver: the surface FALH needs is small, and the dependency would be larger than the
// code.
package onepasswordstore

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
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/secrets"
)

// Config describes the Connect server or service account endpoint.
type Config struct {
	// Address is the Connect server, for example https://connect.example.com.
	Address string

	// Token authenticates. From a Connect token or a service account token, supplied
	// through the environment — never from the FALH database.
	Token string

	// VaultID limits FALH to one vault. A vault of its own, shared with the
	// administrators, rather than the company-wide one: a compromised token should not
	// reach everything the organisation keeps.
	VaultID string

	HTTPClient *http.Client
}

func (c Config) withDefaults() Config {
	if c.HTTPClient == nil {
		c.HTTPClient = &http.Client{Timeout: 20 * time.Second}
	}
	return c
}

// Store implements secrets.SecretStore and secrets.DiscoverableStore.
type Store struct {
	cfg Config
}

// New builds a Store.
func New(cfg Config) (*Store, error) {
	cfg = cfg.withDefaults()
	switch {
	case cfg.Address == "":
		return nil, errors.New("onepasswordstore: no Connect address configured")
	case cfg.Token == "":
		return nil, errors.New("onepasswordstore: no token configured")
	case cfg.VaultID == "":
		return nil, errors.New("onepasswordstore: no vault configured; give FALH a vault of its own rather than the company-wide one")
	}
	return &Store{cfg: cfg}, nil
}

type onePasswordItem struct {
	ID        string   `json:"id"`
	Title     string   `json:"title"`
	Category  string   `json:"category"`
	Tags      []string `json:"tags"`
	UpdatedAt string   `json:"updatedAt"`

	Fields []onePasswordField `json:"fields"`
}

type onePasswordField struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	Type    string `json:"type"`
	Purpose string `json:"purpose"`
	Value   string `json:"value"`
	TOTP    string `json:"totp,omitempty"`
}

// Get reads one field.
func (s *Store) Get(ctx context.Context, ref secrets.Ref) ([]byte, error) {
	if err := s.checkRef(ref); err != nil {
		return nil, err
	}

	item, err := s.item(ctx, ref.Path)
	if err != nil {
		return nil, err
	}

	wanted := fieldOf(ref)
	for _, field := range item.Fields {
		if matches(field, wanted) {
			if wanted == "totp_seed" {
				// The stored secret, not the generated code. FALH computes the code
				// itself so that the seed stays server-side and no request carrying a
				// live code crosses the network per sign-in.
				if field.Value != "" {
					return []byte(field.Value), nil
				}
				return []byte(field.TOTP), nil
			}
			return []byte(field.Value), nil
		}
	}
	return nil, fmt.Errorf("%w: %s has no %s", secrets.ErrNotFound, ref, wanted)
}

// Put writes one field back.
func (s *Store) Put(ctx context.Context, ref secrets.Ref, plaintext []byte) (secrets.Ref, error) {
	if err := s.checkRef(ref); err != nil {
		return secrets.Ref{}, err
	}

	item, err := s.item(ctx, ref.Path)
	if err != nil {
		return secrets.Ref{}, err
	}

	wanted := fieldOf(ref)
	replaced := false
	for i, field := range item.Fields {
		if matches(field, wanted) {
			item.Fields[i].Value = string(plaintext)
			replaced = true
			break
		}
	}
	if !replaced {
		item.Fields = append(item.Fields, onePasswordField{
			Label: wanted, Type: "CONCEALED", Value: string(plaintext),
		})
	}

	body, err := json.Marshal(item)
	if err != nil {
		return secrets.Ref{}, fmt.Errorf("onepasswordstore: encoding the entry: %w", err)
	}
	if _, err := s.call(ctx, http.MethodPut, s.itemPath(item.ID), body); err != nil {
		return secrets.Ref{}, err
	}
	return ref, nil
}

// Delete clears one field. The entry itself belongs to the administrators and is left
// alone.
func (s *Store) Delete(ctx context.Context, ref secrets.Ref) error {
	_, err := s.Put(ctx, ref, nil)
	if errors.Is(err, secrets.ErrNotFound) {
		return nil
	}
	return err
}

// Health reports whether the Connect server answers and the vault is reachable.
func (s *Store) Health(ctx context.Context) error {
	if _, err := s.call(ctx, http.MethodGet, "/v1/vaults/"+url.PathEscape(s.cfg.VaultID), nil); err != nil {
		return fmt.Errorf("onepasswordstore: %w", err)
	}
	return nil
}

// List enumerates the tagged entries, without reading any secret value.
func (s *Store) List(ctx context.Context) ([]secrets.DiscoveredItem, error) {
	raw, err := s.call(ctx, http.MethodGet, "/v1/vaults/"+url.PathEscape(s.cfg.VaultID)+"/items", nil)
	if err != nil {
		return nil, err
	}

	var items []onePasswordItem
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, fmt.Errorf("onepasswordstore: reading the listing: %w", err)
	}

	var found []secrets.DiscoveredItem
	for _, summary := range items {
		if !taggedForFALH(summary.Tags) {
			continue
		}

		// The listing omits field values, so the entry is fetched to read the FALH
		// fields. Only those are read; the secrets are left alone.
		item, err := s.item(ctx, summary.ID)
		if err != nil {
			continue
		}

		proposals := proposalsFrom(item.Fields, item.Tags)
		found = append(found, secrets.DiscoveredItem{
			ExternalID:      item.ID,
			Title:           item.Title,
			Tags:            item.Tags,
			ProposedHost:    proposals["host"],
			ProposedGroup:   proposals["group"],
			ProposedProfile: proposals["profile"],
			HasTOTP:         hasTOTP(item.Fields),
			ModifiedAt:      parseTime(item.UpdatedAt),
		})
	}
	return found, nil
}

func taggedForFALH(tags []string) bool {
	for _, tag := range tags {
		if tag == "falh" || strings.HasPrefix(tag, "falh:") {
			return true
		}
	}
	return false
}

func proposalsFrom(fields []onePasswordField, tags []string) map[string]string {
	proposals := map[string]string{}

	for _, field := range fields {
		key, found := strings.CutPrefix(strings.ToLower(field.Label), "falh-")
		if found {
			proposals[key] = field.Value
		}
	}
	for _, tag := range tags {
		value, found := strings.CutPrefix(tag, "falh:")
		if !found {
			continue
		}
		if key, rest, ok := strings.Cut(value, "="); ok {
			if _, taken := proposals[key]; !taken {
				proposals[key] = rest
			}
		}
	}
	return proposals
}

func hasTOTP(fields []onePasswordField) bool {
	for _, field := range fields {
		if field.Type == "OTP" || field.TOTP != "" {
			return true
		}
	}
	return false
}

// matches maps FALH's field names onto 1Password's, which uses a purpose for the two
// standard ones and a label for everything else.
func matches(field onePasswordField, wanted string) bool {
	switch wanted {
	case "username":
		return field.Purpose == "USERNAME" || strings.EqualFold(field.Label, "username")
	case "password":
		return field.Purpose == "PASSWORD" || strings.EqualFold(field.Label, "password")
	case "totp_seed":
		return field.Type == "OTP" || strings.EqualFold(field.Label, "one-time password")
	default:
		return strings.EqualFold(field.Label, wanted)
	}
}

func (s *Store) item(ctx context.Context, id string) (*onePasswordItem, error) {
	raw, err := s.call(ctx, http.MethodGet, s.itemPath(id), nil)
	if err != nil {
		return nil, err
	}

	var item onePasswordItem
	if err := json.Unmarshal(raw, &item); err != nil {
		return nil, fmt.Errorf("onepasswordstore: reading the entry: %w", err)
	}
	return &item, nil
}

func (s *Store) itemPath(id string) string {
	return "/v1/vaults/" + url.PathEscape(s.cfg.VaultID) + "/items/" + url.PathEscape(id)
}

func (s *Store) call(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}

	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(s.cfg.Address, "/")+path, reader)
	if err != nil {
		return nil, fmt.Errorf("onepasswordstore: building the request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+s.cfg.Token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := s.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("onepasswordstore: %s %s: %w", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, fmt.Errorf("onepasswordstore: reading the response: %w", err)
	}

	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, secrets.ErrNotFound
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		// Told apart from a missing entry: a token problem and a configuration problem
		// send an administrator to different places.
		return nil, fmt.Errorf("onepasswordstore: the token was refused for %s; check it reaches vault %s", path, s.cfg.VaultID)
	case resp.StatusCode >= 400:
		return nil, fmt.Errorf("onepasswordstore: %s %s returned %s", method, path, resp.Status)
	}
	return raw, nil
}

func (s *Store) checkRef(ref secrets.Ref) error {
	if ref.Backend != secrets.Backend1Password {
		return fmt.Errorf("onepasswordstore: reference names backend %q, not %s", ref.Backend, secrets.Backend1Password)
	}
	if ref.Path == "" {
		return errors.New("onepasswordstore: reference has no entry identifier")
	}
	return nil
}

func fieldOf(ref secrets.Ref) string {
	if ref.Field == "" {
		return "password"
	}
	return ref.Field
}

func parseTime(raw string) time.Time {
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}
	}
	return t
}
