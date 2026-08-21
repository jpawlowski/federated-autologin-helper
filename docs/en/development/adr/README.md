# Architecture Decision Records

Format: [MADR](https://adr.github.io/madr/), one decision per file, numbered in order of
acceptance. Use [`template.md`](template.md).

**A recorded decision is not edited when it changes.** Write a new ADR, and mark the old
one `superseded by NNNN`. The history is the point.

| # | Decision | Status |
|---|---|---|
| [0001](0001-password-vaulting-with-accepted-residual-risk.md) | Password vaulting with accepted residual risk | accepted |
| [0002](0002-separate-secret-store-and-key-provider.md) | Separate `SecretStore` and `KeyProvider` interfaces | accepted |
| [0003](0003-application-level-aead-instead-of-sqlcipher.md) | Application-level AEAD instead of SQLCipher | accepted |
| [0004](0004-single-instance-sqlite.md) | Single instance on SQLite, no HA | accepted |
| [0005](0005-roles-from-token-claims-only.md) | Roles come from token claims only | accepted |
| [0006](0006-break-glass-is-passkey-only.md) | Break-glass is passkey-only and owner-only | accepted |
| [0007](0007-no-scim.md) | No SCIM provisioning | accepted |
| [0008](0008-locator-bundles-instead-of-selectors.md) | Locator bundles instead of single selectors | accepted |
| [0009](0009-flow-runner-in-background.md) | Flow runner in the background, content script as executor | accepted |
| [0010](0010-banner-instead-of-in-field-ui.md) | Banner instead of in-field UI | accepted |
| [0011](0011-declarative-flow-schema.md) | The flow schema stays declarative | accepted |
| [0012](0012-aggregate-telemetry-on-write.md) | Aggregate telemetry on write | accepted |
| [0013](0013-discovery-with-approval-for-password-managers.md) | Discovery with approval for password manager vaults | accepted |
| [0014](0014-falh-issued-sessions-with-dpop.md) | FALH-issued sessions, sender-constrained with DPoP | accepted |
| [0015](0015-api-versioning-and-capability-negotiation.md) | API versioning and capability negotiation | accepted |
