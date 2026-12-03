VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test lint golden clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/pqcaudit ./cmd/pqcaudit

test:
	go test -race ./...

lint:
	gofmt -l . | (! grep .)
	go vet ./...

# Regenerate report golden files after an intentional output change.
golden:
	go test ./internal/report -update

clean:
	rm -rf bin dist pqcaudit-cbom.json
