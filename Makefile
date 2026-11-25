BINARY  ?= keyclohack
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 1.0.0)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w \
	-X github.com/hakanyavuz/keyclohack/internal/build.Version=$(VERSION) \
	-X github.com/hakanyavuz/keyclohack/internal/build.Commit=$(COMMIT) \
	-X github.com/hakanyavuz/keyclohack/internal/build.Date=$(DATE)

.PHONY: all build test race vet fmt fmtcheck clean install demo help

all: build

build: ## build the binary into bin/
	@mkdir -p bin
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY) .

test: ## run unit and integration tests
	go test ./...

race: ## run tests with the race detector
	go test -race ./...

vet: ## run go vet
	go vet ./...

fmt: ## format all Go files
	gofmt -w $(shell find . -name '*.go' -not -path './vendor/*')

fmtcheck: ## fail if files are not gofmt formatted
	@out=$$(gofmt -l $(shell find . -name '*.go' -not -path './vendor/*')); \
	if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

clean: ## remove build artefacts
	rm -rf bin dist reports coverage.out

install: ## install into GOBIN
	go install -trimpath -ldflags "$(LDFLAGS)" .

demo: ## scan the local demo Keycloak (docker compose up first)
	go run . scan -u http://127.0.0.1:8090 --brute --show-evidence --format console,json,markdown,html,sarif

help: ## show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-12s %s\n", $$1, $$2}'
