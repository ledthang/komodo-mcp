.PHONY: build fmt test lint check
build:
	go build -trimpath -o komodo-mcp ./cmd/komodo-mcp
fmt:
	gofmt -w .
test:
	go test -race -count=1 ./...
lint:
	test -z "$$(gofmt -l .)"
	go vet ./...
check: lint test build
