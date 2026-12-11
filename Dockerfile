FROM golang:1.25.5-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY *.go ./
RUN CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w" -o /out/komodo-mcp .

FROM alpine:3.22
RUN apk add --no-cache ca-certificates
COPY --from=build /out/komodo-mcp /usr/local/bin/komodo-mcp
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/komodo-mcp"]
