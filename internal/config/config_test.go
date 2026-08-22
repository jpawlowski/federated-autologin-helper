package config_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jpawlowski/federated-autologin-helper/internal/config"
)

func TestLoad_AppliesDefaults(t *testing.T) {
	t.Parallel()

	cfg, err := config.Load(envOf(map[string]string{"FALH_MASTER_KEY": testKey}))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if cfg.Addr != "127.0.0.1:8080" {
		t.Errorf("Addr = %q, want the loopback default", cfg.Addr)
	}
	if cfg.DatabasePath != "/data/falh.db" {
		t.Errorf("DatabasePath = %q, want it derived from DATA_DIR", cfg.DatabasePath)
	}
	if cfg.SecretCacheTTL != 5*time.Minute {
		t.Errorf("SecretCacheTTL = %v, want 5m", cfg.SecretCacheTTL)
	}
	if cfg.AuditStoreIP != "truncated" {
		t.Errorf("AuditStoreIP = %q; the privacy-preserving option should be the default", cfg.AuditStoreIP)
	}
}

func TestLoad_ReportsEveryProblemAtOnce(t *testing.T) {
	t.Parallel()

	_, err := config.Load(envOf(map[string]string{
		"FALH_MASTER_KEY":      testKey,
		"FALH_SECRET_STORE":    "dropbox",
		"FALH_LOG_LEVEL":       "chatty",
		"FALH_AUDIT_STORE_IP":  "everything",
		"FALH_BUSY_TIMEOUT_MS": "soon",
	}))
	if err == nil {
		t.Fatal("Load accepted an invalid configuration")
	}

	// An operator should not have to rediscover mistakes one restart at a time.
	for _, want := range []string{"SECRET_STORE", "LOG_LEVEL", "AUDIT_STORE_IP", "BUSY_TIMEOUT_MS"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error does not mention %s:\n%v", want, err)
		}
	}
}

func TestLoad_MustNot_StartLocalStorageWithoutAKey(t *testing.T) {
	t.Parallel()

	// Starting without a key would create a database that cannot store anything, and
	// the failure would surface much later as an unexplained error during a sign-in.
	if _, err := config.Load(envOf(nil)); err == nil {
		t.Fatal("Load accepted local secret storage with no key configured")
	}

	if _, err := config.Load(envOf(map[string]string{
		"FALH_MASTER_KEY":      testKey,
		"FALH_MASTER_KEY_FILE": "/etc/falh/master.key",
	})); err == nil {
		t.Error("Load accepted two key sources at once")
	}
}

// A deployment keeping everything in Vault has no use for a local master key, and
// demanding one would be noise.
func TestLoad_DoesNotRequireAKeyForExternalStorage(t *testing.T) {
	t.Parallel()

	if _, err := config.Load(envOf(map[string]string{
		"FALH_SECRET_STORE": "vault",
		"FALH_VAULT_ADDR":   "https://vault.example.com:8200",
		"FALH_VAULT_TOKEN":  "s.example",
	})); err != nil {
		t.Errorf("Load rejected external storage without a local key: %v", err)
	}
}

// Starting without them would succeed and then fail on the first sign-in, which is the
// worst place to discover a missing setting.
func TestLoad_MustNot_StartAVaultBackendWithoutAddressOrToken(t *testing.T) {
	t.Parallel()

	for name, env := range map[string]map[string]string{
		"store, nothing configured": {"FALH_SECRET_STORE": "vault"},
		"store, no token":           {"FALH_SECRET_STORE": "openbao", "FALH_VAULT_ADDR": "https://vault"},
		"key provider, no address": {
			"FALH_MASTER_KEY":   testKey,
			"FALH_KEY_PROVIDER": "vault-transit",
			"FALH_VAULT_TOKEN":  "s.example",
		},
	} {
		if _, err := config.Load(envOf(env)); err == nil {
			t.Errorf("Load accepted a Vault backend with %s", name)
		}
	}
}

// Security events outliving access events is what keeps a break-glass sign-in visible
// after routine traffic has aged out.
func TestLoad_MustNot_AllowSecurityRetentionShorterThanAccess(t *testing.T) {
	t.Parallel()

	_, err := config.Load(envOf(map[string]string{
		"FALH_MASTER_KEY":              testKey,
		"FALH_RETENTION_SECURITY_DAYS": "30",
		"FALH_RETENTION_ACCESS_DAYS":   "90",
	}))
	if err == nil {
		t.Fatal("Load accepted a security retention shorter than the access retention")
	}
}

// Documentation that drifts from the code is worse than none: an operator sets a
// variable that no longer exists and believes it took effect.
func TestEveryVariableIsDocumented(t *testing.T) {
	t.Parallel()

	inCode := variablesReadByCode(t)
	if len(inCode) == 0 {
		t.Fatal("found no configuration variables in the source; the scan is broken")
	}

	reference := filepath.Join("..", "..", "docs", "en", "reference", "configuration.md")
	doc, err := os.ReadFile(reference)
	if err != nil {
		t.Fatalf("reading %s: %v", reference, err)
	}

	var missing []string
	for _, name := range inCode {
		if !strings.Contains(string(doc), config.Prefix+name) {
			missing = append(missing, config.Prefix+name)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		t.Errorf("read in code but absent from docs/en/reference/configuration.md:\n  %s",
			strings.Join(missing, "\n  "))
	}
}

// variablesReadByCode extracts the names passed to the env helpers in config.go.
func variablesReadByCode(t *testing.T) []string {
	t.Helper()

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "config.go", nil, 0)
	if err != nil {
		t.Fatalf("parsing config.go: %v", err)
	}

	readers := map[string]bool{"str": true, "intVal": true, "dur": true, "list": true}
	var names []string

	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || !readers[sel.Sel.Name] {
			return true
		}
		lit, ok := call.Args[0].(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		if name, err := strconv.Unquote(lit.Value); err == nil {
			names = append(names, name)
		}
		return true
	})

	sort.Strings(names)
	return names
}

const testKey = "bXktdGVzdC1rZXktMzItYnl0ZXMtbG9uZy0wMDAwMDA="

func envOf(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}
