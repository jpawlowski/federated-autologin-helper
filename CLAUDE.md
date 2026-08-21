# FALH — working notes for agents

Password-vaulting SSO for legacy web apps. Go backend (single static binary + SQLite),
MV3 browser extension. Self-hosted by each organisation; no service is operated by us.

Read [`docs/en/development/architecture.md`](docs/en/development/architecture.md) before
substantial work, and the ADRs in `docs/en/development/adr/` before changing a design.

## Commands

```bash
make build        # build falh-server into ./bin
make test         # go test -race ./...
make lint         # golangci-lint + gosec + govulncheck
make check        # everything the CI gate runs
make dev          # docker compose up with Keycloak + demo apps
make ext          # bundle the extension (both manifest variants)
```

## Invariants — violating these is a security bug

- **English only.** Code, comments, identifiers, commits, docs. See CONTRIBUTING.md.
- **Never log a secret**, and never persist one outside a `SecretStore`. No secret in
  `storage.local`, `storage.sync`, `storage.session`, IndexedDB, cookies, or a URL.
- **Roles come from token claims, never from the database.** There is no role column to
  change, deliberately. Security switches live in env config, not in the DB.
- **The flow schema stays declarative.** Nothing the server sends is ever executed.
  Remote code would violate extension store policy and break the trust model.
- **Never use `form.submit()`** — it bypasses validation and submit handlers. Click the
  real button, then `requestSubmit()`, then synthetic Enter.
- **Clock and randomness are injected**, never called directly.
- **Admin UI never displays a stored secret back.** Fields are write-only.
- `page_matched` is not credential usage. Only server-side `credential_released` is.

## Layout

- `cmd/falh-server` — entry point
- `internal/secrets` — `SecretStore` (where secrets live) and `KeyProvider` (how the data
  key is protected). Two orthogonal interfaces; do not merge them.
- `internal/oidc` — discovery, JWKS, claim extraction, presets per IdP, logout
- `internal/extsession`, `internal/dpop` — FALH-issued sessions, sender-constrained
- `internal/vault` — entitlement resolution and TOTP (not a secret store, despite the name)
- `extension/src/background` — flow state machine lives here
- `extension/src/content` — thin, re-injectable executor only

## Testing

Tiered — see CONTRIBUTING.md. Tier A (pure logic, security decisions) is test-first,
no exceptions. Name negative tests `..._MustNot_...` so they are auditable as a set.

## Skills

Task-specific guidance lives in `.claude/skills/`. Consult the matching one before
working on secrets, adding a secret backend, or adding an identity provider.
