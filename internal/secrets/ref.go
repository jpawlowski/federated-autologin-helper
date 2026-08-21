package secrets

import (
	"errors"
	"fmt"
	"strings"
)

// Backend names. A reference carries its own backend so a database that has been only
// partially migrated stays readable: routing follows the reference, never a global
// setting.
const (
	BackendSQLite      = "falh+sqlite"
	BackendVault       = "vault+kv2"
	BackendOpenBao     = "openbao+kv2"
	BackendAzureKV     = "azurekv"
	BackendAWSSM       = "awssm"
	Backend1Password   = "onepassword"
	BackendBitwarden   = "bitwarden"
	backendSeparator   = "://"
	versionQueryPrefix = "?version="
)

var knownBackends = map[string]bool{
	BackendSQLite:    true,
	BackendVault:     true,
	BackendOpenBao:   true,
	BackendAzureKV:   true,
	BackendAWSSM:     true,
	Backend1Password: true,
	BackendBitwarden: true,
}

// VersionLatest means "whatever the backend currently holds". This is the default so
// that rotating a secret in an external vault takes effect without touching FALH.
const VersionLatest = ""

// Ref locates one secret. It is stored in the database instead of the secret itself, and
// is deliberately self-describing so that an operator reading a row, or an audit entry,
// can tell where the material lives.
//
// Textual form:
//
//	<backend>://<path>[#<field>][?version=<v>]
type Ref struct {
	Backend string
	Path    string
	Field   string
	Version string
}

// ParseRef reads the textual form. It is strict: a reference that cannot be understood
// is an error, never a best guess, because guessing would mean reaching for the wrong
// secret.
func ParseRef(raw string) (Ref, error) {
	if raw == "" {
		return Ref{}, errors.New("secrets: empty reference")
	}
	if strings.ContainsAny(raw, " \t\n") {
		return Ref{}, fmt.Errorf("secrets: reference contains whitespace: %q", raw)
	}

	scheme, rest, ok := strings.Cut(raw, backendSeparator)
	if !ok {
		return Ref{}, fmt.Errorf("secrets: reference has no backend: %q", raw)
	}
	if !knownBackends[scheme] {
		return Ref{}, fmt.Errorf("secrets: unknown backend %q", scheme)
	}

	ref := Ref{Backend: scheme}

	if body, version, found := strings.Cut(rest, versionQueryPrefix); found {
		if version == "" {
			return Ref{}, fmt.Errorf("secrets: empty version in %q", raw)
		}
		ref.Version, rest = version, body
	} else if i := strings.IndexByte(rest, '?'); i >= 0 {
		return Ref{}, fmt.Errorf("secrets: unsupported query in %q", raw)
	}

	if path, field, found := strings.Cut(rest, "#"); found {
		if field == "" {
			return Ref{}, fmt.Errorf("secrets: empty field in %q", raw)
		}
		if strings.Contains(field, "#") {
			return Ref{}, fmt.Errorf("secrets: more than one field separator in %q", raw)
		}
		ref.Path, ref.Field = path, field
	} else {
		ref.Path = rest
	}

	if ref.Path == "" {
		return Ref{}, fmt.Errorf("secrets: reference has no path: %q", raw)
	}
	return ref, nil
}

// String renders the textual form. ParseRef(r.String()) == r for every valid reference.
func (r Ref) String() string {
	var b strings.Builder
	b.WriteString(r.Backend)
	b.WriteString(backendSeparator)
	b.WriteString(r.Path)
	if r.Field != "" {
		b.WriteByte('#')
		b.WriteString(r.Field)
	}
	if r.Version != VersionLatest {
		b.WriteString(versionQueryPrefix)
		b.WriteString(r.Version)
	}
	return b.String()
}

// IsLatest reports whether the reference floats to the backend's current version.
func (r Ref) IsLatest() bool { return r.Version == VersionLatest }

// IsLocal reports whether the material lives in this deployment's own database.
func (r Ref) IsLocal() bool { return r.Backend == BackendSQLite }

// IsZero reports whether the reference is unset.
func (r Ref) IsZero() bool { return r.Backend == "" && r.Path == "" }
