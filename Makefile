VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
LDFLAGS := -s -w -X github.com/stamp/hafleet/internal/version.Version=$(VERSION) -X github.com/stamp/hafleet/internal/version.Commit=$(COMMIT)

.PHONY: build test vet lint tidy images run-server dump

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/ ./cmd/...

test:
	go test -race ./...

vet:
	go vet ./...

lint:
	golangci-lint run

tidy:
	go mod tidy

images:
	docker build -f build/server.Dockerfile -t hafleet-server:dev .
	docker build -f build/agent.Dockerfile  -t hafleet-agent:dev .
	docker build -f apps/haos/Dockerfile    -t hafleet-agent-haos:dev .

# Local server with a database in ./tmp
run-server: build
	mkdir -p tmp
	HAFLEET_ADMIN_TOKEN=dev HAFLEET_INSECURE_COOKIES=true HAFLEET_DATABASE_PATH=tmp/hafleet.db HAFLEET_LOG_LEVEL=debug bin/hafleet-server

# Print what the agent collects on this machine
dump: build
	HAFLEET_HOST_ROOT=/ bin/hafleet-agent -dump
