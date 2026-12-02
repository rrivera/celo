.PHONY: fmt fmt-check vet test deps-check build-all verify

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

test:
	go test -race -count=1 ./...

deps-check:
	@if go list -deps . | grep -qE 'desktop|zenity|go-winio|golang\.org/x/term'; then \
		echo "error: root celo package has forbidden desktop/UI transitive dependencies"; \
		go list -deps . | grep -E 'desktop|zenity|go-winio|golang\.org/x/term'; \
		exit 1; \
	fi

build-all:
	@for target in linux/amd64 linux/arm64 windows/amd64 windows/arm64 darwin/amd64 darwin/arm64; do \
		GOOS=$${target%/*} GOARCH=$${target#*/} CGO_ENABLED=0 go build -o /dev/null ./cmd/celo || exit 1; \
	done
	@for target in windows/amd64 windows/arm64; do \
		GOOS=$${target%/*} GOARCH=$${target#*/} CGO_ENABLED=0 go build -ldflags="-H=windowsgui" -o /dev/null ./cmd/celo-menu || exit 1; \
	done

verify: fmt-check vet test deps-check build-all
