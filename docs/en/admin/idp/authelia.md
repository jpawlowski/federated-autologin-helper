# Authelia

Authelia is configured in YAML rather than through an interface, which makes this the most
copy-and-pasteable of the five.

## Clients

```yaml
identity_providers:
  oidc:
    clients:
      - client_id: falh-admin
        client_name: FALH administration
        # Hashed, not plaintext. Generate with:
        #   authelia crypto hash generate pbkdf2 --variant sha512
        client_secret: '$pbkdf2-sha512$...'
        public: false
        authorization_policy: two_factor
        redirect_uris:
          - https://falh.example.com/admin/callback
        scopes: [openid, profile, email, groups]
        audience: [falh-api]

      - client_id: falh-extension
        client_name: FALH browser extension
        public: true
        require_pkce: true
        pkce_challenge_method: S256
        authorization_policy: two_factor
        redirect_uris:
          - https://<chrome-extension-id>.chromiumapp.org/
          - https://<firefox-uuid>.extensions.allizom.org/
        scopes: [openid, profile, email, groups]
        audience: [falh-api]
```

## The groups scope is not optional

Without `groups` in the scopes, the claim is simply absent and nobody is entitled to
anything. This is the most common cause of a working sign-in that grants no access.

## Configuration

```
FALH_IDP_PRESET=authelia
FALH_OIDC_ISSUER=https://auth.example.com
FALH_OIDC_ADMIN_CLIENT_ID=falh-admin
FALH_OIDC_ADMIN_CLIENT_SECRET=<the plaintext behind the hash above>
FALH_OIDC_EXT_CLIENT_ID=falh-extension
FALH_OIDC_EXT_AUDIENCE=falh-api
FALH_OIDC_GROUPS_CLAIM=groups
```

## Authentication strength

Authelia emits `amr` values following RFC 8176 — `pwd`, `otp`, `hwk`, `mfa`, `user` — and
ACR values distinguishing one-factor from two-factor.

To require a security key:

```
FALH_ADMIN_REQUIRE_AMR=hwk
```

Confirm the exact value from the claims inspector before relying on it: FALH fails closed,
so a value that never arrives means nobody reaches the administration interface.
