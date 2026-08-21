package secrets_test

import (
	"testing"

	"github.com/jpawlowski/federated-autologin-helper/internal/secrets"
)

func TestParseRef_RoundTrip(t *testing.T) {
	t.Parallel()

	for _, raw := range []string{
		"falh+sqlite://0195f3c4-1a2b-7c3d-8e4f-000000000001",
		"vault+kv2://secret/data/falh/app-intern#password",
		"vault+kv2://secret/data/falh/app-intern#password?version=3",
		"openbao+kv2://secret/data/falh/app-intern#totp_seed",
		"azurekv://falh-vault/falh-app-intern-password",
		"awssm://arn:aws:secretsmanager:eu-central-1:123456789012:secret:falh/app-intern-AbCdEf#password",
		"onepassword://Engineering/app-intern#password",
		"bitwarden://falh/app-intern#password",
	} {
		t.Run(raw, func(t *testing.T) {
			t.Parallel()

			ref, err := secrets.ParseRef(raw)
			if err != nil {
				t.Fatalf("ParseRef(%q): %v", raw, err)
			}
			if got := ref.String(); got != raw {
				t.Errorf("round trip changed the reference:\n got %q\nwant %q", got, raw)
			}
		})
	}
}

func TestParseRef_ExtractsComponents(t *testing.T) {
	t.Parallel()

	ref, err := secrets.ParseRef("vault+kv2://secret/data/falh/app-intern#password?version=3")
	if err != nil {
		t.Fatalf("ParseRef: %v", err)
	}

	if ref.Backend != "vault+kv2" {
		t.Errorf("Backend = %q, want %q", ref.Backend, "vault+kv2")
	}
	if ref.Path != "secret/data/falh/app-intern" {
		t.Errorf("Path = %q, want %q", ref.Path, "secret/data/falh/app-intern")
	}
	if ref.Field != "password" {
		t.Errorf("Field = %q, want %q", ref.Field, "password")
	}
	if ref.Version != "3" {
		t.Errorf("Version = %q, want %q", ref.Version, "3")
	}
}

func TestParseRef_DefaultsVersionToLatest(t *testing.T) {
	t.Parallel()

	ref, err := secrets.ParseRef("vault+kv2://secret/data/falh/app#password")
	if err != nil {
		t.Fatalf("ParseRef: %v", err)
	}
	if !ref.IsLatest() {
		t.Error("a reference without an explicit version must resolve to the latest")
	}
}

func TestParseRef_MustNot_AcceptMalformedReferences(t *testing.T) {
	t.Parallel()

	for name, raw := range map[string]string{
		"empty":                "",
		"no scheme":            "secret/data/falh/app#password",
		"unknown backend":      "dropbox://secret/app#password",
		"no path":              "vault+kv2://",
		"scheme only":          "falh+sqlite:",
		"whitespace in path":   "vault+kv2://secret/data/falh app#password",
		"double fragment":      "vault+kv2://secret/app#password#extra",
		"unsupported query":    "vault+kv2://secret/app#password?unknown=1",
		"empty field fragment": "vault+kv2://secret/app#",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if ref, err := secrets.ParseRef(raw); err == nil {
				t.Errorf("ParseRef(%q) accepted a malformed reference as %+v", raw, ref)
			}
		})
	}
}

// A partially migrated database contains references from more than one backend. Routing
// must follow the reference, never a global setting, or a migration that stops halfway
// makes the remaining secrets unreadable.
func TestRef_IdentifiesItsOwnBackend(t *testing.T) {
	t.Parallel()

	local, err := secrets.ParseRef("falh+sqlite://blob-1")
	if err != nil {
		t.Fatalf("ParseRef: %v", err)
	}
	remote, err := secrets.ParseRef("vault+kv2://secret/app#password")
	if err != nil {
		t.Fatalf("ParseRef: %v", err)
	}

	if !local.IsLocal() {
		t.Error("a falh+sqlite reference must report as local")
	}
	if remote.IsLocal() {
		t.Error("a vault reference must not report as local")
	}
}
