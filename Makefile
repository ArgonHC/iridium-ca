VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo v0.1.0-dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
LDFLAGS := -s -w -X github.com/ArgonHC/iridium-ca/internal/buildinfo.Version=$(VERSION) -X github.com/ArgonHC/iridium-ca/internal/buildinfo.Commit=$(COMMIT)
GOFLAGS := -trimpath
export CGO_ENABLED=0

.PHONY: build test vet fmt check release clean

build:
	go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o iridium ./cmd/iridium

test:
	go test -race -count=1 ./...

vet:
	go vet ./...

fmt:
	gofmt -w cmd internal

check: vet
	@test -z "$$(gofmt -l cmd internal)" || (echo "gofmt needed:"; gofmt -l cmd internal; exit 1)
	go test -count=1 ./...

# Builds release archives for amd64 and arm64 into dist/.
release: clean
	@mkdir -p dist
	@for arch in amd64 arm64; do \
	  d=dist/iridium-$(VERSION)-linux-$$arch; mkdir -p $$d; \
	  GOOS=linux GOARCH=$$arch go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $$d/iridium ./cmd/iridium; \
	  cp deploy/systemd/iridium.service deploy/systemd/iridium-host-check.service deploy/systemd/iridium-host-check.timer deploy/config/iridium.example.toml scripts/*.sh LICENSE README.md $$d/; \
	  cp docs/INSTALL.md docs/API.md docs/HARDENING.md docs/ENTERPRISE.md docs/SSH.md $$d/; \
	  tar -C dist -czf dist/iridium-$(VERSION)-linux-$$arch.tar.gz iridium-$(VERSION)-linux-$$arch; \
	  rm -rf $$d; \
	done
	@cd dist && sha256sum *.tar.gz > SHA256SUMS && cat SHA256SUMS

clean:
	rm -rf dist iridium
