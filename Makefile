test:
	go test -v ./...

# vet runs the standard Go static checks plus a gofmt check.
vet:
	go vet ./...
	@unformatted="$$(gofmt -l .)"; \
	if [ -n "$$unformatted" ]; then \
		echo "gofmt found unformatted files:"; echo "$$unformatted"; exit 1; \
	fi

# lint runs golangci-lint with the strict configuration in .golangci.yml.
lint:
	@command -v golangci-lint >/dev/null 2>&1 || { \
		echo "golangci-lint not found in PATH; install v2 from https://golangci-lint.run/welcome/install/"; \
		exit 1; \
	}
	golangci-lint config verify
	golangci-lint run ./...

# docs-check guards against documentation drift (PLAN.md item 33): broken
# relative links, missing migration up/down pairs, and Go version mismatches.
docs-check:
	bash scripts/check-docs.sh

# check is the full local gate: vet/gofmt, lint, docs and tests.
check: vet lint docs-check test

upgrade:
	go get -u ./...
	go mod tidy

clean:
	rm -rf vendor
	rm -f vboxadm vboxadm-autodiscovery vboxadm-cleanup vboxadm-vacation vboxadm-cli

release:
	goreleaser release --clean --skip publish

all:
	go build -o vboxadm cmd/vboxadm/main.go
	go build -o vboxadm-autodiscovery cmd/autodiscovery/main.go
	go build -o vboxadm-cleanup cmd/cleanup/main.go
	go build -o vboxadm-cli cmd/cli/main.go
	go build -o vboxadm-vacation cmd/vacation/main.go

.PHONY: test release all push vet lint docs-check check upgrade clean
