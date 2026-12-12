package server

import (
	"context"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/ledthang/komodo-mcp/internal/config"
	"github.com/ledthang/komodo-mcp/internal/core"
	"github.com/ledthang/komodo-mcp/internal/registry"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func Run() {
	settings, err := config.Load(os.Getenv)
	if err != nil {
		log.Fatal(err)
	}
	if err := registry.Configure(settings.RegistryPath); err != nil {
		log.Fatal(err)
	}
	if settings.Listen != "" {
		srv := &http.Server{Addr: settings.Listen, Handler: httpHandler(settings.Address, settings.Writes), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 * 1024}
		log.Fatal(srv.ListenAndServe())
	}
	c := core.Client{Address: settings.Address, Key: os.Getenv("KOMODO_API_KEY"), Secret: os.Getenv("KOMODO_API_SECRET"), Writes: settings.Writes}
	if !config.ValidCredential(c.Key) || !config.ValidCredential(c.Secret) {
		log.Fatal("Core credentials required")
	}
	if err := server(c).Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		log.Fatal("MCP transport stopped")
	}
}
