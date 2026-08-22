// Package bitwardenstore reads and writes entries in a Bitwarden or Vaultwarden vault
// through the `bw serve` sidecar.
//
// Vaultwarden is the only combination that satisfies both "free" and "the shared vault
// the administrators already use", which is why this driver exists despite the sidecar
// being awkward.
//
// Two things are worth knowing before touching this.
//
// The *Bitwarden Secrets Manager* is a different, paid product with a key-value data
// model, no TOTP fields, and no relationship to the vault people actually use. Confusing
// the two loses the entire benefit of the integration.
//
// The `bw serve` port is an open vault door: it authenticates nothing, so whoever reaches
// it has everything. It belongs on loopback or inside a shared network namespace and must
// never be published.
package bitwardenstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/secrets"
)

// Config describes the sidecar.
type Config struct {
	// Address is where `bw serve` listens. Loopback or a container-internal name only.
	Address string

	// Organisation limits the search to one organisation's collections.
	Organisation string

	// Collection limits it further, which is how FALH's own vault is kept separate from
	// everything else the administrators keep.
	Collection string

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

// New builds a Store, refusing an address that is not local.
func New(cfg Config) (*Store, error) {
	cfg = cfg.withDefaults()
	if cfg.Address == "" {
		return nil, errors.New("bitwardenstore: no sidecar address configured")
	}
	if err := checkLocal(cfg.Address); err != nil {
		return nil, err
	}
	return &Store{cfg: cfg}, nil
}

// checkLocal refuses an address that looks routable.
//
// The sidecar authenticates nothing, so a published port is an unauthenticated copy of
// the whole vault. Refusing here is cheap and catches the mistake at startup rather than
// during an incident.
func checkLocal(address string) error {
	parsed, err := url.Parse(address)
	if err != nil {
		return fmt.Errorf("bitwardenstore: %q is not a URL: %w", address, err)
	}

	host := parsed.Hostname()
	if host == "localhost" || host == "" {
		return nil
	}

	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
			return nil
		}
		return notLocal(host)
	}

	// Not an address, so a name. A single label is a container or service name,
	// resolvable only inside the network it belongs to, which is the intended
	// arrangement. A dotted name is a real DNS name unless it carries one of the
	// suffixes reserved for internal resolution — and pointing this at a public name is
	// precisely the mistake worth catching.
	if !strings.Contains(host, ".") {
		return nil
	}
	for _, suffix := range []string{".local", ".internal", ".localdomain", ".cluster.local", ".svc"} {
		if strings.HasSuffix(host, suffix) {
			return nil
		}
	}
	return notLocal(host)
}

func notLocal(host string) error {
	return fmt.Errorf(
		"bitwardenstore: %q looks publicly reachable. The bw serve API authenticates nothing, "+
			"so whoever reaches it has the entire vault; bind it to loopback, a private address, "+
			"or a name resolvable only on the container network", host)
}

type bitwardenItem struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	CollectionIDs  []string `json:"collectionIds"`
	OrganizationID string   `json:"organizationId"`
	RevisionDate   string   `json:"revisionDate"`

	Login struct {
		Username string `json:"username"`
		Password string `json:"password"`
		TOTP     string `json:"totp"`
	} `json:"login"`

	Fields []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"fields"`
}

// Get reads one field of an entry.
func (s *Store) Get(ctx context.Context, ref secrets.Ref) ([]byte, error) {
	if err := s.checkRef(ref); err != nil {
		return nil, err
	}

	item, err := s.item(ctx, ref.Path)
	if err != nil {
		return nil, err
	}

	switch fieldOf(ref) {
	case "username":
		return []byte(item.Login.Username), nil
	case "password":
		return []byte(item.Login.Password), nil
	case "totp_seed":
		if item.Login.TOTP == "" {
			return nil, fmt.Errorf("%w: %s has no one-time-code secret", secrets.ErrNotFound, ref)
		}
		// Returned as stored, which may be a bare secret or a whole otpauth URI. The
		// TOTP code is still computed in FALH: the seed is what must not reach a
		// browser, and letting the vault generate the code would mean sending the
		// request that carries it over the network per sign-in.
		return []byte(item.Login.TOTP), nil
	default:
		for _, field := range item.Fields {
			if field.Name == fieldOf(ref) {
				return []byte(field.Value), nil
			}
		}
		return nil, fmt.Errorf("%w: %s", secrets.ErrNotFound, ref)
	}
}

// Put writes one field back.
//
// Supported so that a credential created in FALH can live in the vault, but the expected
// direction is the other one: an administrator edits the entry in the tool they already
// use and FALH picks the change up.
func (s *Store) Put(ctx context.Context, ref secrets.Ref, plaintext []byte) (secrets.Ref, error) {
	if err := s.checkRef(ref); err != nil {
		return secrets.Ref{}, err
	}

	item, err := s.item(ctx, ref.Path)
	if err != nil {
		return secrets.Ref{}, err
	}

	switch fieldOf(ref) {
	case "username":
		item.Login.Username = string(plaintext)
	case "password":
		item.Login.Password = string(plaintext)
	case "totp_seed":
		item.Login.TOTP = string(plaintext)
	default:
		return secrets.Ref{}, fmt.Errorf("bitwardenstore: cannot write the custom field %q", fieldOf(ref))
	}

	body, err := json.Marshal(item)
	if err != nil {
		return secrets.Ref{}, fmt.Errorf("bitwardenstore: encoding the entry: %w", err)
	}
	if _, err := s.call(ctx, http.MethodPut, "/object/item/"+url.PathEscape(item.ID), body); err != nil {
		return secrets.Ref{}, err
	}
	return ref, nil
}

// Delete clears one field.
//
// The entry itself is never removed: it belongs to the administrators, not to FALH, and
// deleting somebody else's vault entry because a credential was removed here would be
// well outside what this integration is for.
func (s *Store) Delete(ctx context.Context, ref secrets.Ref) error {
	if err := s.checkRef(ref); err != nil {
		return err
	}
	_, err := s.Put(ctx, ref, nil)
	if errors.Is(err, secrets.ErrNotFound) {
		return nil
	}
	return err
}

// Health reports whether the sidecar is reachable and its vault unlocked.
func (s *Store) Health(ctx context.Context) error {
	raw, err := s.call(ctx, http.MethodGet, "/status", nil)
	if err != nil {
		return fmt.Errorf("bitwardenstore: sidecar unreachable: %w", err)
	}

	var status struct {
		Data struct {
			Template struct {
				Status string `json:"status"`
			} `json:"template"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &status); err != nil {
		return fmt.Errorf("bitwardenstore: reading the status: %w", err)
	}

	// A locked vault is reachable and useless, and looks like a working deployment
	// until the first sign-in.
	if status.Data.Template.Status != "unlocked" {
		return fmt.Errorf("bitwardenstore: the vault is %q, not unlocked", status.Data.Template.Status)
	}
	return nil
}

// List enumerates the entries carrying the FALH tag, without reading any secret.
//
// Discovery runs periodically and in bulk; pulling secrets during it would multiply the
// exposure for no benefit.
func (s *Store) List(ctx context.Context) ([]secrets.DiscoveredItem, error) {
	path := "/list/object/items"
	if s.cfg.Organisation != "" {
		path += "?organizationId=" + url.QueryEscape(s.cfg.Organisation)
	}

	raw, err := s.call(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}

	var response struct {
		Data struct {
			Data []bitwardenItem `json:"data"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &response); err != nil {
		return nil, fmt.Errorf("bitwardenstore: reading the listing: %w", err)
	}

	var found []secrets.DiscoveredItem
	for _, item := range response.Data.Data {
		if s.cfg.Collection != "" && !contains(item.CollectionIDs, s.cfg.Collection) {
			continue
		}

		proposals, tagged := proposalsFrom(item)
		if !tagged {
			continue
		}

		found = append(found, secrets.DiscoveredItem{
			ExternalID:      item.ID,
			Title:           item.Name,
			Tags:            tagsOf(item),
			ProposedHost:    proposals["host"],
			ProposedGroup:   proposals["group"],
			ProposedProfile: proposals["profile"],
			HasTOTP:         item.Login.TOTP != "",
			ModifiedAt:      parseTime(item.RevisionDate),
		})
	}
	return found, nil
}

// proposalsFrom reads the FALH custom fields, and reports whether the entry is marked for
// FALH at all.
func proposalsFrom(item bitwardenItem) (map[string]string, bool) {
	proposals := map[string]string{}
	tagged := false

	for _, field := range item.Fields {
		key, found := strings.CutPrefix(field.Name, "falh-")
		if !found {
			continue
		}
		tagged = true
		proposals[key] = field.Value
	}
	for _, field := range item.Fields {
		if field.Name == "falh" || strings.HasPrefix(field.Value, "falh:") {
			tagged = true
		}
	}
	return proposals, tagged
}

func tagsOf(item bitwardenItem) []string {
	var tags []string
	for _, field := range item.Fields {
		if strings.HasPrefix(field.Name, "falh-") {
			tags = append(tags, "falh:"+strings.TrimPrefix(field.Name, "falh-")+"="+field.Value)
		}
	}
	return tags
}

func (s *Store) item(ctx context.Context, id string) (*bitwardenItem, error) {
	raw, err := s.call(ctx, http.MethodGet, "/object/item/"+url.PathEscape(id), nil)
	if err != nil {
		return nil, err
	}

	var response struct {
		Data bitwardenItem `json:"data"`
	}
	if err := json.Unmarshal(raw, &response); err != nil {
		return nil, fmt.Errorf("bitwardenstore: reading the entry: %w", err)
	}
	return &response.Data, nil
}

func (s *Store) call(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}

	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(s.cfg.Address, "/")+path, reader)
	if err != nil {
		return nil, fmt.Errorf("bitwardenstore: building the request: %w", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := s.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("bitwardenstore: %s %s: %w", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, fmt.Errorf("bitwardenstore: reading the response: %w", err)
	}

	if resp.StatusCode == http.StatusNotFound {
		return nil, secrets.ErrNotFound
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("bitwardenstore: %s %s returned %s", method, path, resp.Status)
	}
	return raw, nil
}

func (s *Store) checkRef(ref secrets.Ref) error {
	if ref.Backend != secrets.BackendBitwarden {
		return fmt.Errorf("bitwardenstore: reference names backend %q, not %s", ref.Backend, secrets.BackendBitwarden)
	}
	if ref.Path == "" {
		return errors.New("bitwardenstore: reference has no entry identifier")
	}
	return nil
}

func fieldOf(ref secrets.Ref) string {
	if ref.Field == "" {
		return "password"
	}
	return ref.Field
}

func contains(haystack []string, needle string) bool {
	for _, v := range haystack {
		if v == needle {
			return true
		}
	}
	return false
}

func parseTime(raw string) time.Time {
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}
	}
	return t
}
