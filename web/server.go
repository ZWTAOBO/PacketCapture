package web

import (
	"embed"
	"io/fs"
	"net/http"
	"strings"

	"packetcap/license"
	"packetcap/proxy"
	"packetcap/storage"
)

//go:embed static
var staticFS embed.FS

// Server holds the web server handler.
type Server struct {
	API *API
	mux *http.ServeMux
}

// NewServer creates a new web server with API routes and static file serving.
func NewServer(store *storage.RequestStore, lic *license.License, recorder *proxy.Recorder) *Server {
	mux := http.NewServeMux()

	// Register API routes
	api := NewAPI(store, lic, recorder)
	api.RegisterRoutes(mux)

	// SPA-aware static file server
	staticSub, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic("failed to get static sub filesystem: " + err.Error())
	}
	staticRoot := http.FS(staticSub)

	// Serve static files with SPA fallback
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// Try to serve the exact file
		path := r.URL.Path
		if path == "/" {
			path = "/index.html"
		}

		// Check if file exists
		f, err := staticRoot.Open(strings.TrimPrefix(path, "/"))
		if err == nil {
			f.Close()
			http.FileServer(staticRoot).ServeHTTP(w, r)
			return
		}

		// File not found — serve index.html for SPA routing
		index, err := staticRoot.Open("index.html")
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer index.Close()
		stat, _ := index.Stat()
		http.ServeContent(w, r, "index.html", stat.ModTime(), index)
	})

	return &Server{
		API: api,
		mux: mux,
	}
}

// Handler returns the HTTP handler for the web server.
func (s *Server) Handler() http.Handler {
	return s.mux
}
