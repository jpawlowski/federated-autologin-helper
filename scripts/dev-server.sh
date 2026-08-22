#!/usr/bin/env bash
# Runs falh-server against the local stack, with the settings the browser expects.
#
# Every secret here is fixed on purpose so a fresh checkout works without setup, and every
# one of them would be a serious mistake to carry over. See docs/en/operations/deployment.md.
set -euo pipefail

cd "$(dirname "$0")/.."

export FALH_ADDR="${FALH_ADDR:-127.0.0.1:8080}"
export FALH_PUBLIC_URL="${FALH_PUBLIC_URL:-http://localhost:8080}"
export FALH_DATA_DIR="${FALH_DATA_DIR:-./tmp/dev-data}"
export FALH_LOG_FORMAT="${FALH_LOG_FORMAT:-text}"
export FALH_LOG_LEVEL="${FALH_LOG_LEVEL:-debug}"
export FALH_MASTER_KEY="${FALH_MASTER_KEY:-ZGV2ZWxvcG1lbnQtb25seS1rZXktMzItYnl0ZXMtMDA=}"

# The browser and the server must agree on where Keycloak is, down to the port, or the
# issuer in the token will not match the one that was configured.
# Note the single dash: an explicitly empty value is honoured, because "deliberately no
# identity provider" is a state the server supports and one worth being able to reach.
export FALH_OIDC_ISSUER="${FALH_OIDC_ISSUER-http://localhost:8180/realms/falh}"
export FALH_IDP_PRESET="${FALH_IDP_PRESET-keycloak}"
export FALH_OIDC_ADMIN_CLIENT_ID="${FALH_OIDC_ADMIN_CLIENT_ID:-falh-admin}"
export FALH_OIDC_ADMIN_CLIENT_SECRET="${FALH_OIDC_ADMIN_CLIENT_SECRET:-falh-admin-secret}"
export FALH_OIDC_EXT_CLIENT_ID="${FALH_OIDC_EXT_CLIENT_ID:-falh-extension}"
export FALH_OIDC_EXT_AUDIENCE="${FALH_OIDC_EXT_AUDIENCE:-falh-api}"

export FALH_ROLE_OWNER_GROUPS="${FALH_ROLE_OWNER_GROUPS:-falh-owners}"
export FALH_ROLE_ADMIN_GROUPS="${FALH_ROLE_ADMIN_GROUPS:-falh-admins}"
export FALH_ROLE_AUDITOR_GROUPS="${FALH_ROLE_AUDITOR_GROUPS:-falh-auditors}"

export FALH_ORGANISATION_LABEL="${FALH_ORGANISATION_LABEL:-FALH development}"
# Pinned by the development bundle's manifest key, and registered in the imported realm.
export FALH_EXTENSION_ID_CHROME="${FALH_EXTENSION_ID_CHROME:-iclmaeignbocnggidccllnhdibpojnnb}"
export FALH_EXTENSION_ORIGINS="${FALH_EXTENSION_ORIGINS:-chrome-extension://$FALH_EXTENSION_ID_CHROME}"

mkdir -p "$FALH_DATA_DIR"
go run ./cmd/falh-server migrate
exec go run ./cmd/falh-server serve
