IMG ?= plugin:latest

CONTAINER_TOOL ?= docker

SHELL = /usr/bin/env bash -o pipefail
.SHELLFLAGS = -ec

##@ General

.PHONY: help
help: ## Display this help.
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} /^[a-zA-Z_0-9-]+:.*?##/ { printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2 } /^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) } ' $(MAKEFILE_LIST)

##@ Development

.PHONY: fmt
fmt: ## Run go fmt against code.
	go fmt ./...

.PHONY: vet
vet: ## Run go vet against code.
	GOOS=wasip1 GOARCH=wasm go vet ./...

.PHONY: tidy
tidy: ## Run go mod tidy.
	go mod tidy -v

GOLANGCI_LINT = $(shell pwd)/bin/golangci-lint
GOLANGCI_LINT_VERSION ?= v1.59.2
golangci-lint:
	@[ -f $(GOLANGCI_LINT) ] || { \
	set -e ;\
	curl -sSfL https://raw.githubusercontent.com/golangci/golangci-lint/master/install.sh | sh -s -- -b $(shell dirname $(GOLANGCI_LINT)) $(GOLANGCI_LINT_VERSION) ;\
	}

.PHONY: lint
lint: golangci-lint ## Run golangci-lint linter.
	$(GOLANGCI_LINT) run

.PHONY: lint-fix
lint-fix: golangci-lint ## Run golangci-lint linter and perform fixes.
	$(GOLANGCI_LINT) run --fix

##@ Build

.PHONY: build
build: ## Build WASM binary into dist/main.wasm.
	@mkdir -p dist
	GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -o dist/main.wasm .

# Build docker image with the plugin following the Wasm Image Specification compat variant.
# Ref: https://github.com/solo-io/wasm/blob/master/spec/spec-compat.md
.PHONY: docker-build
docker-build: build ## Build OCI image with the plugin (compat Wasm Image Specification).
	$(CONTAINER_TOOL) build -t ${IMG} . -f Dockerfile --build-arg WASM_BINARY_PATH=dist/main.wasm --no-cache

.PHONY: docker-push
docker-push: ## Push previously built OCI image.
	$(CONTAINER_TOOL) push ${IMG}

PLATFORMS ?= linux/arm64,linux/amd64
.PHONY: docker-buildx
docker-buildx: ## Build and push multi-arch OCI image.
	sed -e '1 s/\(^FROM\)/FROM --platform=\$$\{BUILDPLATFORM\}/; t' -e ' 1,// s//FROM --platform=\$$\{BUILDPLATFORM\}/' Dockerfile > Dockerfile.cross
	- $(CONTAINER_TOOL) buildx create --name extauth-cookie-encryptor-builder
	$(CONTAINER_TOOL) buildx use extauth-cookie-encryptor-builder
	- $(CONTAINER_TOOL) buildx build \
		--build-arg WASM_BINARY_PATH=dist/main.wasm \
		--push --platform=$(PLATFORMS) \
		--tag ${IMG} -f Dockerfile.cross .
	- $(CONTAINER_TOOL) buildx rm extauth-cookie-encryptor-builder
	rm Dockerfile.cross

##@ Utilities

.PHONY: gen-key
gen-key: ## Generate a random AES-256 key (base64) to store in your secrets manager.
	@openssl rand -base64 32
