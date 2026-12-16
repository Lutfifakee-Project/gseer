GO ?= go
COMMIT := $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
VERSION := 0.4.0
LDFLAGS := -s -w -X github.com/Lutfifakee-Project/gseer/internal/version.Commit=$(COMMIT)
TARGETS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64

.ONESHELL:
.PHONY: build test vet fmt staticcheck cross clean

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o build/gseer ./cmd/gseer

test:
	$(GO) test ./... -count=1

vet:
	$(GO) vet ./...

fmt:
	$(GO) fmt ./...

staticcheck:
	$(GO) install honnef.co/go/tools/cmd/staticcheck@2026.2.2
	$$(go env GOPATH)/bin/staticcheck ./...

# Cross-platform release builds. Works from a clean checkout: the output
# directory is created explicitly before any build runs. One commit-stamped
# binary per target. linux/amd64 is the runtime-tested target; the other
# four are build-verified cross-compiles.
cross:
	mkdir -p build
	set -e
	for t in $(TARGETS); do
		os="$${t%/*}"; arch="$${t#*/}"; ext=""
		[ "$$os" = "windows" ] && ext=".exe"
		CGO_ENABLED=0 GOOS="$$os" GOARCH="$$arch" $(GO) build -trimpath -ldflags "$(LDFLAGS)" \
			-o "build/gseer-$(VERSION)-$$os-$$arch$$ext" ./cmd/gseer
	done
	ls -la build

clean:
	rm -rf build
