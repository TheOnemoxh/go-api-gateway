GO        ?= go
VERSION   ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS   := -s -w -X main.version=$(VERSION)
IMAGE     ?= go-api-gateway

.PHONY: build run test race cover fuzz bench lint vuln docker tidy

build: ## Build the gateway binary into bin/
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o bin/gateway ./cmd/gateway

run: build ## Run the gateway with the example config
	./bin/gateway -config configs/gateway.yaml -log-level debug

test: ## Unit and integration tests
	$(GO) test ./...

race: ## Tests with the race detector
	$(GO) test -race -count=1 ./...

cover: ## Coverage across all internal packages
	$(GO) test -race -count=1 -coverpkg=./internal/... -coverprofile=coverage.out ./...
	$(GO) tool cover -func=coverage.out | tail -1

fuzz: ## Short fuzzing pass on the route matcher
	$(GO) test -run='^$$' -fuzz=FuzzMatch -fuzztime=30s ./internal/router

bench: ## Benchmarks
	$(GO) test -run='^$$' -bench=. -benchmem ./...

lint: ## golangci-lint
	golangci-lint run

vuln: ## Known-vulnerability scan
	govulncheck ./...

docker: ## Build the container image
	docker build --build-arg VERSION=$(VERSION) -t $(IMAGE):$(VERSION) .

tidy:
	$(GO) mod tidy
