package server

import (
	"github.com/ledthang/komodo-mcp/internal/config"
	"github.com/ledthang/komodo-mcp/internal/core"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"net/http"
)

// The SDK sets no-cache for streaming; these per-caller responses must not
// be stored either, including by a shared cache in front of the adapter.
type noStoreWriter struct{ http.ResponseWriter }

func (w noStoreWriter) WriteHeader(status int) {
	w.Header().Set("Cache-Control", "no-store, no-transform")
	w.ResponseWriter.WriteHeader(status)
}
func (w noStoreWriter) Write(data []byte) (int, error) {
	w.Header().Set("Cache-Control", "no-store, no-transform")
	return w.ResponseWriter.Write(data)
}
func (w noStoreWriter) Flush() {
	w.Header().Set("Cache-Control", "no-store, no-transform")
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}
func httpHandler(address string, writes bool) http.Handler {
	h := mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		return server(core.Client{Address: address, Key: r.Header.Get("X-Api-Key"), Secret: r.Header.Get("X-Api-Secret"), Writes: writes})
	}, &mcp.StreamableHTTPOptions{Stateless: true})
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		w = noStoreWriter{w}
		if len(r.Header.Values("Origin")) != 0 {
			http.Error(w, "browser origins not supported", http.StatusForbidden)
			return
		}
		k, s := r.Header.Values("X-Api-Key"), r.Header.Values("X-Api-Secret")
		if len(k) != 1 || len(s) != 1 || !config.ValidCredential(k[0]) || !config.ValidCredential(s[0]) {
			http.Error(w, "credentials required", 401)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 128*1024)
		h.ServeHTTP(w, r)
	})
	return mux
}
