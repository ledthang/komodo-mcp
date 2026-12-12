package server

import (
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"net/http"
	"strings"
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
		return server(core{address: address, key: r.Header.Get("X-Api-Key"), secret: r.Header.Get("X-Api-Secret"), writes: writes})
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
		if len(k) != 1 || len(s) != 1 || !validCredential(k[0]) || !validCredential(s[0]) {
			http.Error(w, "credentials required", 401)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 128*1024)
		h.ServeHTTP(w, r)
	})
	return mux
}
func validCredential(s string) bool {
	return len(s) <= 1024 && s != "" && s == strings.TrimSpace(s) && !strings.ContainsAny(s, ",\r\n")
}
