.PHONY: fmt fmt-check vet test deps-check build-all verify verify-ui

fmt:
	gofmt -w -s .

fmt-check:
	@unformatted="$$(gofmt -l .)"; \
	if [ -n "$$unformatted" ]; then \
		echo "The following Go files are not formatted with gofmt:"; \
		echo "$$unformatted"; \
		gofmt -d .; \
		exit 1; \
	fi

vet:
	go vet ./...
	GOOS=windows GOARCH=amd64 go vet ./...
	GOOS=darwin GOARCH=arm64 go vet ./...

test:
	go test -race -count=1 ./...

deps-check:
	@for goos in linux windows darwin; do \
		if GOOS=$$goos go list -deps . | grep -qE 'desktop|zenity|go-winio|golang\.org/x/term'; then \
			echo "error: root celo package has forbidden desktop/UI transitive dependencies on $$goos"; \
			GOOS=$$goos go list -deps . | grep -E 'desktop|zenity|go-winio|golang\.org/x/term'; \
			exit 1; \
		fi; \
	done

build-all:
	@for target in linux/amd64 linux/arm64 windows/amd64 windows/arm64 darwin/amd64 darwin/arm64; do \
		GOOS=$${target%/*} GOARCH=$${target#*/} CGO_ENABLED=0 go build -trimpath -o /dev/null ./cmd/celo || exit 1; \
	done
	@for target in linux/amd64 linux/arm64; do \
		GOOS=$${target%/*} GOARCH=$${target#*/} CGO_ENABLED=0 go build -trimpath -o /dev/null ./cmd/celo-menu || exit 1; \
	done
	@for target in windows/amd64 windows/arm64; do \
		GOOS=$${target%/*} GOARCH=$${target#*/} CGO_ENABLED=0 go build -trimpath -ldflags="-H=windowsgui" -o /dev/null ./cmd/celo-menu || exit 1; \
	done

verify: fmt-check vet test deps-check build-all

verify-ui:
	cargo fmt --manifest-path ui/Cargo.toml -- --check
	cargo clippy --locked --manifest-path ui/Cargo.toml --all-targets -- -D warnings
	cargo test --locked --manifest-path ui/Cargo.toml
