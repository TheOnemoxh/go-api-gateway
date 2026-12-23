GO        ?= go
VERSION   ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS   := -s -w -X main.version=$(VERSION)
IMAGE     ?= go-api-gateway
FUZZTIME  ?= 30s

.PHONY: build run test race cover fuzz bench lint vuln docker tidy demo-up demo-down demo-smoke demo-ratelimit demo-load demo-chaos

build: ## Build the gateway binary into bin/
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o bin/gateway ./cmd/gateway

run: build ## Run the gateway with the example config
	./bin/gateway -config configs/gateway.yaml -log-level debug

test: ## Unit and integration tests
	$(GO) test ./...

race: ## Tests with the race detector
	$(GO) test -race -count=1 ./...

cover: ## Coverage across all internal packages and the gateway command
	$(GO) test -race -count=1 -coverpkg=./internal/...,./cmd/gateway -coverprofile=coverage.out ./...
	$(GO) tool cover -func=coverage.out | tail -1

fuzz: ## Short fuzzing pass on every parser of untrusted input (FUZZTIME=30s)
	$(GO) test -run='^$$' -fuzz='^FuzzMatch$$' -fuzztime=$(FUZZTIME) ./internal/router
	$(GO) test -run='^$$' -fuzz='^FuzzParse$$' -fuzztime=$(FUZZTIME) ./internal/config
	$(GO) test -run='^$$' -fuzz='^FuzzParseJWKS$$' -fuzztime=$(FUZZTIME) ./internal/auth
	$(GO) test -run='^$$' -fuzz='^FuzzClientIP$$' -fuzztime=$(FUZZTIME) ./internal/clientip

bench: ## Benchmarks (set REDIS_ADDR to include the Redis limiter)
	$(GO) test -run='^$$' -bench=. -benchmem ./...

lint: ## golangci-lint
	golangci-lint run

vuln: ## Known-vulnerability scan
	govulncheck ./...

docker: ## Build the container image
	docker build --build-arg VERSION=$(VERSION) --build-arg REVISION=$(shell git rev-parse HEAD) -t $(IMAGE):$(VERSION) .

tidy:
	$(GO) mod tidy

demo-up: ## Start the docker-compose demo
	docker compose up -d --build --wait

demo-down: ## Stop the demo and remove its volumes
	docker compose down -v

demo-smoke: ## k6 smoke test against the demo
	docker compose run --rm k6 run /scripts/smoke.js

demo-ratelimit: ## k6: distributed rate limit across both instances
	docker compose run --rm k6 run /scripts/ratelimit.js

demo-load: ## k6: steady mixed load (RATE, DURATION, SUBJECTS)
	docker compose run --rm -e RATE=$(or $(RATE),150) -e DURATION=$(or $(DURATION),2m) k6 run /scripts/load.js

demo-chaos: ## k6: fault injection while traffic flows
	docker compose run --rm k6 run /scripts/chaos.js
