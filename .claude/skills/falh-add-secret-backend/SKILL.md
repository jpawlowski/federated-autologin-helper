---
name: falh-add-secret-backend
description: Step-by-step procedure for adding a new SecretStore or KeyProvider driver to FALH (Vault, OpenBao, Azure Key Vault, AWS Secrets Manager, 1Password, Bitwarden/Vaultwarden, KMS wrapping). Use when implementing, fixing, or reviewing any driver under internal/secrets.
---

# Adding a secret backend

FALH separates two concerns. Do not merge them — see ADR 0002.

- **`SecretStore`** — where secret material lives.
- **`KeyProvider`** — how a data key is wrapped. Used only by the SQLite store.

A driver implements one of them, not both. `onepassword` and `bitwarden` additionally
implement the optional `DiscoverableStore`.

## Procedure

1. **Implement the interface** in `internal/secrets/<name>store/` or
   `internal/secrets/keyprovider/<name>/`. Keep the package free of FALH domain types —
   it takes a `SecretRef` and bytes.

2. **Run the conformance suite.** It exists in `internal/secrets` before your driver does.
   Wire your driver into it; do not write a parallel test suite. It covers put/get/delete,
   non-existence, idempotency and concurrency.

3. **Register the `SecretRef` URI scheme** in the parser, and add a round-trip test.
   Schemes are self-describing so a partially migrated database stays readable.
   Watch provider-specific naming limits — Azure Key Vault secret names allow only
   letters, digits and hyphens, so the prefix there is `falh-`, not `falh/`.

4. **Authentication comes from the environment, never the database.** Workload identity,
   IRSA, AppRole, Kubernetes auth or an OIDC-based method where available; static
   credentials only as a fallback.

5. **Implement `Health`** honestly. It feeds `/readyz` and the metrics.

6. **Wire it into the factory** and add its values to the `FALH_SECRET_STORE` /
   `FALH_KEY_PROVIDER` enums.

7. **Add a compose profile** in `deploy/` so integration tests can run it. Prefer a
   free, self-hostable target — OpenBao stands in for Vault, Vaultwarden for Bitwarden.

8. **Write `docs/en/admin/secret-backends.md` section and the configuration reference
   entry.** A CI test fails the build when an `FALH_*` variable is undocumented.

9. **Verify migration works**: `secrets migrate --from … --to <yours>` followed by
   `secrets verify`, then a successful sign-in. Without this, "switchable later" is not
   true.

## Availability

External backends sit in the sign-in hot path. Respect the short-TTL in-memory cache and
its `0` setting. Never cache to disk. Failing closed with a clear error beats silently
serving stale material.
