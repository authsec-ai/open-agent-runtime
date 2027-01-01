VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
LDFLAGS := -s -w -X github.com/authsec-ai/open-agent-runtime/internal/cli.Version=$(VERSION) -X github.com/authsec-ai/open-agent-runtime/internal/cli.Commit=$(COMMIT)

.PHONY: build test vet lint golden cross release collector-image clean bpf ebpf-test execguard-test fileguard-test tlstap-test

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/open-agent-runtime ./cmd/open-agent-runtime

test:
	go test ./...

vet:
	go vet ./...

lint: vet
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed:"; gofmt -l .; exit 1)

# Rewrite the golden report after an intended change; review the diff.
golden:
	go test ./internal/scan -run Golden -update

# Rebuild the eBPF objects (clang in Docker; the objects are committed).
BPF_CFLAGS := -O2 -g -Wall -Werror -target bpf
bpf:
	docker build -q -t open-agent-runtime-bpf -f build/bpf.Dockerfile build/ >/dev/null
	docker run --rm -u $(shell id -u):$(shell id -g) -v $(CURDIR):/src open-agent-runtime-bpf \
	  sh -c 'for o in internal/sensor/bpf/sensor internal/execguard/bpf/execguard internal/fileguard/bpf/fileguard; do \
	    clang $(BPF_CFLAGS) -I/usr/include/x86_64-linux-gnu -I/usr/include/aarch64-linux-gnu -c $$o.c -o $$o.o && llvm-strip -g $$o.o || exit 1; done && \
	  for a in x86:amd64 arm64:arm64; do o=internal/tlstap/bpf/tls_$${a#*:}.o; \
	    clang $(BPF_CFLAGS) -D__TARGET_ARCH_$${a%:*} -I/usr/include/x86_64-linux-gnu -I/usr/include/aarch64-linux-gnu -c internal/tlstap/bpf/tls.c -o $$o && llvm-strip -g $$o || exit 1; done'

# Load the sensor for real (root in a privileged container) and check it.
ebpf-test:
	bash scripts/ebpf-smoke.sh

# Load the exec guard for real and check what it refuses.
execguard-test:
	bash scripts/execguard-smoke.sh

# Files of a running agent, for real: on a Linux test machine or VM, as root,
# with the BPF LSM and nftables.
fileguard-test: build
	sudo sh -c 'cd internal/fileguard && $(shell go env GOROOT)/bin/go test -run Kernel -v .'
	sudo scripts/fileguard-smoke.sh bin/open-agent-runtime

# Tool calls read from a real agent's TLS, on a Linux test machine or VM as root.
tlstap-test: build
	sudo scripts/tlstap-smoke.sh bin/open-agent-runtime

# The release targets build from any host (no cgo).
cross:
	GOOS=linux   GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/open-agent-runtime-linux-amd64 ./cmd/open-agent-runtime
	GOOS=linux   GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/open-agent-runtime-linux-arm64 ./cmd/open-agent-runtime
	GOOS=darwin  GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/open-agent-runtime-darwin-arm64 ./cmd/open-agent-runtime
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/open-agent-runtime-windows-amd64.exe ./cmd/open-agent-runtime

# The host collector image (authsec-local), from the linux/amd64 binary.
COLLECTOR_IMAGE ?= authsec/iga-host-collector
collector-image:
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o build/collector/open-agent-runtime ./cmd/open-agent-runtime
	cp build/collector.Dockerfile build/collector/Dockerfile
	docker build -t $(COLLECTOR_IMAGE):$(VERSION) -t $(COLLECTOR_IMAGE):latest build/collector

# Release files in dist/: the binaries, install.sh and SHA256SUMS, uploaded
# as they are to a release (install.sh downloads from the same place).
release: lint test cross
	mkdir -p dist
	cp bin/open-agent-runtime-linux-amd64 bin/open-agent-runtime-linux-arm64 bin/open-agent-runtime-darwin-arm64 bin/open-agent-runtime-windows-amd64.exe dist/
	cp scripts/install.sh dist/install.sh
	cd dist && sha256sum open-agent-runtime-* install.sh > SHA256SUMS
	@echo "dist/ ready for $(VERSION):"; ls -l dist

clean:
	go clean
	rm -f bin/open-agent-runtime bin/open-agent-runtime-*
	rm -rf dist
