# FALH — build and quality gates
# All recipes assume a Go toolchain on PATH. See docs/en/development/local-development.md

BINARY      := falh-server
BIN_DIR     := bin
PKG         := ./...
GO          ?= go
VERSION     ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS     := -s -w -X main.version=$(VERSION)

# Packages held to the raised coverage threshold. Security-relevant logic only;
# a global number invites padding with meaningless tests.
SECURE_PKGS := ./internal/crypto/... ./internal/secrets/... ./internal/oidc/... \
               ./internal/principal/... ./internal/vault/... ./internal/dpop/... \
               ./internal/extsession/...
SECURE_MIN  := 90
# NOTE: `cover` is deliberately not part of `check`. covercheck treats a pattern that
# matches nothing as a failure — a typo must not read as "threshold met" — so the gate
# only becomes runnable once these packages contain statements. Add it to `check` then.

.PHONY: help
help: ## Show this help
	@grep -hE '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | \
		awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}'

.PHONY: build
build: ## Build the server binary
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $(BIN_DIR)/$(BINARY) ./cmd/$(BINARY)

.PHONY: test
test: ## Run all tests with the race detector
	$(GO) test -race -shuffle=on $(PKG)

.PHONY: cover
cover: ## Run tests with coverage and enforce per-package thresholds
	$(GO) test -race -coverprofile=coverage.out -covermode=atomic $(PKG)
	@$(GO) run ./internal/tools/covercheck -profile coverage.out -min $(SECURE_MIN) $(SECURE_PKGS)

.PHONY: fmt
fmt: ## Format the code
	$(GO) fmt $(PKG)
	$(GO) run golang.org/x/tools/cmd/goimports@latest -w .

.PHONY: vet
vet: ## Run go vet
	$(GO) vet $(PKG)

.PHONY: lint
lint: ## Static analysis and vulnerability scanning
	$(GO) run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest run
	$(GO) run golang.org/x/vuln/cmd/govulncheck@latest $(PKG)

.PHONY: secrets-scan
secrets-scan: ## Scan the tree and history for committed credentials
	@command -v gitleaks >/dev/null 2>&1 || { echo "gitleaks not installed: brew install gitleaks"; exit 1; }
	gitleaks detect --no-banner --redact

.PHONY: check
check: fmt vet lint secrets-scan test ## Everything the CI gate runs

.PHONY: ext
ext: ## Bundle the extension, both manifest variants
	cd extension && npm ci && npm run build

.PHONY: dev
dev: ## Start the local stack (demo apps only, no identity provider)
	docker compose -f deploy/docker-compose.yml up --build

.PHONY: dev-keycloak
dev-keycloak: ## Keycloak and the demo apps in Docker, FALH on the host, ready to sign in
	./scripts/dev-stack.sh run

.PHONY: e2e
e2e: ## Drive the whole flow in a real browser (starts and stops everything itself)
	cd e2e && npm install --silent && npx playwright install chromium && npm test

.PHONY: clean
clean: ## Remove build output
	rm -rf $(BIN_DIR) coverage.out coverage.html
