# OCI indexes pinned for reproducibility across supported architectures.
FROM --platform=$BUILDPLATFORM golang:1.26.12-alpine@sha256:d8fb4fff81351d1107e8cf6e1e542e556dcb78bb55e70631c65813e4a4e685dd AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY VERSION ./
COPY cmd ./cmd
COPY internal ./internal
ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS="$TARGETOS" GOARCH="$TARGETARCH" go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w -X github.com/ledthang/komodo-mcp/internal/server.Version=$(cat VERSION)" -o /out/komodo-mcp ./cmd/komodo-mcp \
    && test -s /etc/ssl/certs/ca-certificates.crt

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
# Refresh security patches within the pinned stable branch; CI scans the result.
RUN apk upgrade --no-cache \
    && apk info -v busybox libcrypto3 libssl3
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/komodo-mcp /usr/local/bin/komodo-mcp
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/komodo-mcp"]
