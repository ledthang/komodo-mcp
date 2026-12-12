package server

import (
	"context"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/ledthang/komodo-mcp/internal/registry"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func Run() {
	address := strings.TrimRight(os.Getenv("KOMODO_ADDRESS"), "/")
	u, err := url.Parse(address)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		log.Fatal("invalid KOMODO_ADDRESS")
	}
	err = registry.Configure(os.Getenv("KOMODO_REGISTRY_CONFIG"))
	if err != nil {
		log.Fatal(err)
	}
	writes := os.Getenv("KOMODO_ENABLE_WRITES") == "true"
	if listen := os.Getenv("KOMODO_LISTEN"); listen != "" {
		srv := &http.Server{Addr: listen, Handler: httpHandler(address, writes), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 * 1024}
		log.Fatal(srv.ListenAndServe())
	}
	c := core{address: address, key: os.Getenv("KOMODO_API_KEY"), secret: os.Getenv("KOMODO_API_SECRET"), writes: writes}
	if !validCredential(c.key) || !validCredential(c.secret) {
		log.Fatal("Core credentials required")
	}
	if err := server(c).Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		log.Fatal("MCP transport stopped")
	}
}
