// Package config loads and validates the runtime configuration.
//
// Every setting is an environment variable prefixed FALH_, and every one is documented in
// docs/en/reference/configuration.md — a test parses this file and fails the build when a
// variable is read here but missing there.
package config

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Prefix is the namespace for every environment variable FALH reads. A test checks that
// each one is documented in docs/en/reference/configuration.md; undocumented settings
// are a build failure, not an oversight to notice later.
const Prefix = "FALH_"

// Config is the complete runtime configuration.
type Config struct {
	// Server
	Addr           string
	PublicURL      string
	TrustedProxies []string

	// Storage
	DataDir       string
	DatabasePath  string
	BusyTimeoutMS int

	// Secret backend
	SecretStore string
	KeyProvider string

	// Local key provider
	MasterKey            string
	MasterKeyFile        string
	MasterPassphrase     string
	MasterPassphraseSalt string

	// Vault and OpenBao. One driver serves both; only the address differs.
	VaultAddress   string
	VaultToken     string
	VaultMount     string
	VaultPrefix    string
	VaultNamespace string
	TransitMount   string
	TransitKeyName string

	// Password managers. Discovery finds entries carrying the FALH tag and proposes a
	// mapping; nothing takes effect until an administrator approves it.
	BitwardenAddress      string
	BitwardenOrganisation string
	BitwardenCollection   string
	OnePasswordAddress    string
	OnePasswordToken      string
	OnePasswordVault      string
	DiscoveryInterval     time.Duration

	// Caching of externally held material. Zero disables it, which is the safest
	// setting and the slowest one.
	SecretCacheTTL time.Duration

	// Retention, staged by event class.
	RetentionSecurityDays    int
	RetentionAccessDays      int
	RetentionOperationalDays int
	RetentionRollupDays      int
	UserInactivityDays       int
	DatabaseMaxSizeMB        int
	AuditStoreIP             string

	// Extension
	ExtensionOrigins []string

	// ExtensionIDChrome lets the enrollment page link into the extension's own setup
	// page. Firefox needs no counterpart: its moz-extension:// UUID is random per
	// profile, so no page can construct it.
	ExtensionIDChrome string

	// OrganisationLabel names the organisation in the extension's confirmation, so
	// somebody being asked to add a server can see whose it is.
	OrganisationLabel string

	// Identity provider
	OIDCIssuer            string
	OIDCAdminClientID     string
	OIDCAdminClientSecret string
	OIDCExtClientID       string
	OIDCExtAudience       string
	OIDCAcceptIssuers     []string
	OIDCGroupsClaim       string
	OIDCGroupsShape       string
	IdPPreset             string

	// Roles, mapped from identity provider groups. There is no role column in the
	// database on purpose; see ADR 0005.
	RoleOwnerGroups   []string
	RoleAdminGroups   []string
	RoleCredMgrGroups []string
	RoleAuditorGroups []string

	// Administration access
	AdminACRValues   []string
	AdminRequireACR  []string
	AdminRequireAMR  []string
	AdminMaxAge      time.Duration
	AdminAllowReveal bool
	IdentityLinking  string

	// Break-glass
	BreakGlassEnabled        bool
	BreakGlassAllowedAAGUIDs []string
	BreakGlassAllowedCIDRs   []string
	BreakGlassRoleMaxAge     time.Duration
	BreakGlassFourEyes       bool

	// ProxyConfigPath points at the file describing reverse-proxied applications. Empty
	// means the mode is off, which is the default.
	ProxyConfigPath string

	// Logging
	LogLevel  string
	LogFormat string
}

// Load reads configuration from the environment and validates it. Failing at startup is
// deliberate: a misconfiguration discovered later shows up as unexplained decryption
// failures or as an authorization rule that quietly never matches.
func Load(getenv func(string) string) (*Config, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	e := env{get: getenv}

	cfg := &Config{
		Addr: e.str("ADDR", "127.0.0.1:8080"),
		// Normalised once. Four places used to trim this, and the one that forgot
		// produced a doubled slash.
		PublicURL:      strings.TrimRight(e.str("PUBLIC_URL", ""), "/"),
		TrustedProxies: e.list("TRUSTED_PROXIES"),

		DataDir:       e.str("DATA_DIR", "/data"),
		DatabasePath:  e.str("DATABASE_PATH", ""),
		BusyTimeoutMS: e.intVal("BUSY_TIMEOUT_MS", 5000),

		SecretStore: e.str("SECRET_STORE", "sqlite"),
		KeyProvider: e.str("KEY_PROVIDER", "local"),

		MasterKey:            e.str("MASTER_KEY", ""),
		MasterKeyFile:        e.str("MASTER_KEY_FILE", ""),
		MasterPassphrase:     e.str("MASTER_PASSPHRASE", ""),
		MasterPassphraseSalt: e.str("MASTER_PASSPHRASE_SALT", ""),

		VaultAddress:   e.str("VAULT_ADDR", ""),
		VaultToken:     e.str("VAULT_TOKEN", ""),
		VaultMount:     e.str("VAULT_MOUNT", "secret"),
		VaultPrefix:    e.str("VAULT_PREFIX", "falh"),
		VaultNamespace: e.str("VAULT_NAMESPACE", ""),
		TransitMount:   e.str("TRANSIT_MOUNT", "transit"),
		TransitKeyName: e.str("TRANSIT_KEY", "falh"),

		BitwardenAddress:      e.str("BITWARDEN_ADDR", ""),
		BitwardenOrganisation: e.str("BITWARDEN_ORGANISATION", ""),
		BitwardenCollection:   e.str("BITWARDEN_COLLECTION", ""),
		OnePasswordAddress:    e.str("ONEPASSWORD_ADDR", ""),
		OnePasswordToken:      e.str("ONEPASSWORD_TOKEN", ""),
		OnePasswordVault:      e.str("ONEPASSWORD_VAULT", ""),
		DiscoveryInterval:     e.dur("DISCOVERY_INTERVAL", 15*time.Minute),

		SecretCacheTTL: e.dur("SECRET_CACHE_TTL", 5*time.Minute),

		RetentionSecurityDays:    e.intVal("RETENTION_SECURITY_DAYS", 730),
		RetentionAccessDays:      e.intVal("RETENTION_ACCESS_DAYS", 90),
		RetentionOperationalDays: e.intVal("RETENTION_OPERATIONAL_DAYS", 14),
		RetentionRollupDays:      e.intVal("RETENTION_ROLLUP_DAYS", 760),
		UserInactivityDays:       e.intVal("USER_INACTIVITY_DAYS", 180),
		DatabaseMaxSizeMB:        e.intVal("DB_MAX_SIZE_MB", 0),
		AuditStoreIP:             e.str("AUDIT_STORE_IP", "truncated"),

		ExtensionOrigins:  e.list("EXTENSION_ORIGINS"),
		ExtensionIDChrome: e.str("EXTENSION_ID_CHROME", ""),
		OrganisationLabel: e.str("ORGANISATION_LABEL", ""),

		OIDCIssuer:            e.str("OIDC_ISSUER", ""),
		OIDCAdminClientID:     e.str("OIDC_ADMIN_CLIENT_ID", ""),
		OIDCAdminClientSecret: e.str("OIDC_ADMIN_CLIENT_SECRET", ""),
		OIDCExtClientID:       e.str("OIDC_EXT_CLIENT_ID", ""),
		OIDCExtAudience:       e.str("OIDC_EXT_AUDIENCE", ""),
		OIDCAcceptIssuers:     e.list("OIDC_ACCEPT_ISSUERS"),
		OIDCGroupsClaim:       e.str("OIDC_GROUPS_CLAIM", "groups"),
		OIDCGroupsShape:       e.str("OIDC_GROUPS_SHAPE", "string_array"),
		IdPPreset:             e.str("IDP_PRESET", ""),

		RoleOwnerGroups:   e.list("ROLE_OWNER_GROUPS"),
		RoleAdminGroups:   e.list("ROLE_ADMIN_GROUPS"),
		RoleCredMgrGroups: e.list("ROLE_CREDMGR_GROUPS"),
		RoleAuditorGroups: e.list("ROLE_AUDITOR_GROUPS"),

		AdminACRValues:   e.list("ADMIN_ACR_VALUES"),
		AdminRequireACR:  e.list("ADMIN_REQUIRE_ACR"),
		AdminRequireAMR:  e.list("ADMIN_REQUIRE_AMR"),
		AdminMaxAge:      e.dur("ADMIN_MAX_AGE", 0),
		AdminAllowReveal: e.boolVal("ADMIN_ALLOW_REVEAL", false),
		IdentityLinking:  e.str("IDENTITY_LINKING", "strict_separate"),

		BreakGlassEnabled:        e.boolVal("BREAKGLASS_ENABLED", false),
		BreakGlassAllowedAAGUIDs: e.list("BREAKGLASS_ALLOWED_AAGUIDS"),
		BreakGlassAllowedCIDRs:   e.list("BREAKGLASS_ALLOWED_CIDRS"),
		BreakGlassRoleMaxAge:     e.dur("BREAKGLASS_ROLE_MAX_AGE", 30*24*time.Hour),
		BreakGlassFourEyes:       e.boolVal("BREAKGLASS_FOUR_EYES", false),

		ProxyConfigPath: e.str("PROXY_CONFIG", ""),

		LogLevel:  e.str("LOG_LEVEL", "info"),
		LogFormat: e.str("LOG_FORMAT", "json"),
	}

	if cfg.DatabasePath == "" {
		cfg.DatabasePath = strings.TrimRight(cfg.DataDir, "/") + "/falh.db"
	}

	// Parse failures and validation failures are reported together. Surfacing them in
	// two rounds would make an operator restart, fix, and restart again to discover the
	// rest, which is exactly the experience this is meant to avoid.
	problems := make([]string, 0, len(e.problems))
	problems = append(problems, e.problems...)
	problems = append(problems, cfg.validate()...)
	if len(problems) > 0 {
		return nil, fmt.Errorf("config:\n  - %s", strings.Join(problems, "\n  - "))
	}
	return cfg, nil
}

// ParseLinking validates the identity linking mode.
func ParseLinking(s string) (string, error) {
	switch s {
	case "strict_separate", "manual_link", "link_by_verified_email":
		return s, nil
	default:
		return "", fmt.Errorf("%sIDENTITY_LINKING=%q must be strict_separate, manual_link or link_by_verified_email", Prefix, s)
	}
}

var (
	validStores    = map[string]bool{"sqlite": true, "vault": true, "openbao": true, "azure-keyvault": true, "aws-secretsmanager": true, "onepassword": true, "bitwarden": true}
	validProviders = map[string]bool{"local": true, "vault-transit": true, "openbao-transit": true, "aws-kms": true, "azure-keyvault": true}
	validIPModes   = map[string]bool{"full": true, "truncated": true, "none": true}
	validLevels    = map[string]bool{"debug": true, "info": true, "warn": true, "error": true}
	validFormats   = map[string]bool{"json": true, "text": true}
)

// validate returns every problem it finds rather than the first, for the same reason.
func (c *Config) validate() []string {
	var problems []string

	if !validStores[c.SecretStore] {
		problems = append(problems, fmt.Sprintf("%sSECRET_STORE=%q is not a known backend", Prefix, c.SecretStore))
	}
	if !validProviders[c.KeyProvider] {
		problems = append(problems, fmt.Sprintf("%sKEY_PROVIDER=%q is not a known provider", Prefix, c.KeyProvider))
	}
	if !validIPModes[c.AuditStoreIP] {
		problems = append(problems, fmt.Sprintf("%sAUDIT_STORE_IP=%q must be full, truncated or none", Prefix, c.AuditStoreIP))
	}
	if !validLevels[c.LogLevel] {
		problems = append(problems, fmt.Sprintf("%sLOG_LEVEL=%q must be debug, info, warn or error", Prefix, c.LogLevel))
	}
	if !validFormats[c.LogFormat] {
		problems = append(problems, fmt.Sprintf("%sLOG_FORMAT=%q must be json or text", Prefix, c.LogFormat))
	}

	// The key provider is only consulted when secrets are stored locally. Demanding a
	// master key from a deployment that keeps everything in Vault would be noise.
	if c.SecretStore == "sqlite" && c.KeyProvider == "local" {
		sources := 0
		for _, s := range []string{c.MasterKey, c.MasterKeyFile, c.MasterPassphrase} {
			if s != "" {
				sources++
			}
		}
		switch {
		case sources == 0:
			problems = append(problems, fmt.Sprintf(
				"no key configured: set %sMASTER_KEY, %sMASTER_KEY_FILE or %sMASTER_PASSPHRASE", Prefix, Prefix, Prefix))
		case sources > 1:
			problems = append(problems, "more than one key source configured; choose exactly one")
		}
	}

	if _, err := ParseLinking(c.IdentityLinking); err != nil {
		problems = append(problems, err.Error())
	}

	// Break-glass binds passkeys to the public host name. Enabling it without one would
	// enrol keys against an empty relying party and make them unusable later.
	if c.BreakGlassEnabled && c.PublicURL == "" {
		problems = append(problems, fmt.Sprintf(
			"%sBREAKGLASS_ENABLED requires %sPUBLIC_URL: passkeys are bound to that host name", Prefix, Prefix))
	}

	// A backend that needs an address and token is refused at startup without them,
	// rather than failing on the first sign-in.
	needsVault := c.SecretStore == "vault" || c.SecretStore == "openbao" ||
		c.KeyProvider == "vault-transit" || c.KeyProvider == "openbao-transit"
	if needsVault {
		if c.VaultAddress == "" {
			problems = append(problems, fmt.Sprintf("%sVAULT_ADDR is required for this backend", Prefix))
		}
		if c.VaultToken == "" {
			problems = append(problems, fmt.Sprintf(
				"%sVAULT_TOKEN is required for this backend; supply it through AppRole, Kubernetes auth or a JWT exchange", Prefix))
		}
	}

	if c.SecretCacheTTL < 0 {
		problems = append(problems, fmt.Sprintf("%sSECRET_CACHE_TTL must not be negative", Prefix))
	}
	for name, days := range map[string]int{
		"RETENTION_SECURITY_DAYS":    c.RetentionSecurityDays,
		"RETENTION_ACCESS_DAYS":      c.RetentionAccessDays,
		"RETENTION_OPERATIONAL_DAYS": c.RetentionOperationalDays,
		"RETENTION_ROLLUP_DAYS":      c.RetentionRollupDays,
		"USER_INACTIVITY_DAYS":       c.UserInactivityDays,
	} {
		if days < 1 {
			problems = append(problems, fmt.Sprintf("%s%s must be at least 1", Prefix, name))
		}
	}

	// Security events outliving access events is what keeps a break-glass sign-in
	// visible after routine traffic has aged out.
	if c.RetentionSecurityDays < c.RetentionAccessDays {
		problems = append(problems, fmt.Sprintf(
			"%sRETENTION_SECURITY_DAYS (%d) must not be shorter than %sRETENTION_ACCESS_DAYS (%d)",
			Prefix, c.RetentionSecurityDays, Prefix, c.RetentionAccessDays))
	}

	sort.Strings(problems)
	return problems
}

// env collects parse failures so that a single startup reports every problem at once,
// rather than making an operator rediscover them one restart at a time.
type env struct {
	get      func(string) string
	problems []string
}

func (e *env) str(key, fallback string) string {
	if v := e.get(Prefix + key); v != "" {
		return v
	}
	return fallback
}

func (e *env) list(key string) []string {
	raw := e.get(Prefix + key)
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func (e *env) intVal(key string, fallback int) int {
	raw := e.get(Prefix + key)
	if raw == "" {
		return fallback
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		e.problems = append(e.problems, fmt.Sprintf("%s%s=%q is not a number", Prefix, key, raw))
		return fallback
	}
	return v
}

func (e *env) boolVal(key string, fallback bool) bool {
	raw := e.get(Prefix + key)
	if raw == "" {
		return fallback
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		e.problems = append(e.problems, fmt.Sprintf("%s%s=%q is not true or false", Prefix, key, raw))
		return fallback
	}
	return v
}

func (e *env) dur(key string, fallback time.Duration) time.Duration {
	raw := e.get(Prefix + key)
	if raw == "" {
		return fallback
	}
	v, err := time.ParseDuration(raw)
	if err != nil {
		e.problems = append(e.problems, fmt.Sprintf("%s%s=%q is not a duration such as 5m or 30s", Prefix, key, raw))
		return fallback
	}
	return v
}
