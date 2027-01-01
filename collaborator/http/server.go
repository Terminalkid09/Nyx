package http

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Terminalkid09/nyx/collaborator/config"
	"github.com/Terminalkid09/nyx/collaborator/netutil"
	"github.com/Terminalkid09/nyx/collaborator/storage"
)

const maxInteractionBody = 1 << 20 // 1 MiB: callbacks are metadata, not uploads.

type rateBucket struct {
	tokens float64
	last   time.Time
}

type Server struct {
	config *config.Config
	store  *storage.Store
	domain string
	mux    *http.ServeMux
	port   int

	rateMu sync.Mutex
	rates  map[string]*rateBucket
}

func New(cfg *config.Config, store *storage.Store) *Server {
	s := &Server{
		config: cfg,
		store:  store,
		domain: strings.ToLower(strings.TrimSuffix(cfg.Domain, ".")),
		mux:    http.NewServeMux(),
		rates:  make(map[string]*rateBucket),
	}

	s.mux.HandleFunc("/api/v1/interactions", s.handlePoll)
	s.mux.HandleFunc("/health", s.handleHealth)
	s.mux.HandleFunc("/", s.handleInteraction)

	return s
}

func (s *Server) Start() error {
	ln, port, err := netutil.TCP(s.config.HTTPPort, 50)
	if err != nil {
		return fmt.Errorf("http listen: %w", err)
	}
	if port != s.config.HTTPPort {
		log.Printf("[http] port %d busy; using %d", s.config.HTTPPort, port)
	}
	s.port = port

	log.Printf("[http] listening on :%d (domain: %s)", port, s.domain)

	httpServer := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}

	return httpServer.Serve(ln)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) handleInteraction(w http.ResponseWriter, r *http.Request) {
	host := strings.ToLower(strings.Split(r.Host, ":")[0])

	var token string
	if strings.HasSuffix(host, "."+s.domain) && host != s.domain {
		token = storage.ParseToken(s.domain, host)
	}

	if token == "" {
		token = "unauthenticated"
	}

	remoteStr := s.splitHostPort(r.RemoteAddr)

	// Key the bucket by source address, not by the attacker-controlled
	// subdomain token: otherwise rotating tokens bypasses the limit entirely.
	if !s.allowInteraction(remoteStr) {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
		return
	}

	// The interaction endpoint is intentionally reachable from the LAN. A
	// single huge POST must not be able to grow the helper's heap without
	// bound; 1 MiB is far above a normal OAST callback.
	r.Body = http.MaxBytesReader(w, r.Body, maxInteractionBody)
	body, err := io.ReadAll(r.Body)
	r.Body.Close()
	if err != nil {
		http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
		return
	}

	headers := make(map[string]string)
	for k, v := range r.Header {
		headers[k] = strings.Join(v, ", ")
	}

	log.Printf("[http] %s %s from %s (token: %s, host: %s)", r.Method, r.URL.String(), remoteStr, token, host)

	isHTTPS := r.TLS != nil
	it := storage.InteractionHTTP
	if isHTTPS {
		it = storage.InteractionHTTPS
	}

	s.store.Record(token, it, remoteStr, map[string]string{
		"method":     r.Method,
		"url":        r.URL.String(),
		"headers":    formatHeaders(headers),
		"body":       string(body),
		"user_agent": r.UserAgent(),
	})

	w.WriteHeader(http.StatusOK)
	w.Write([]byte("OK"))
}

func (s *Server) handlePoll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	token := r.URL.Query().Get("token")
	secret := r.URL.Query().Get("secret")

	if secret != s.config.Secret {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	if token == "" {
		http.Error(w, "token is required", http.StatusBadRequest)
		return
	}

	since := time.Now().UTC().Add(-time.Duration(s.config.InteractionTTL) * time.Hour)
	if sinceStr := r.URL.Query().Get("since"); sinceStr != "" {
		if t, err := time.Parse(time.RFC3339, sinceStr); err == nil {
			since = t
		}
	}

	interactions := s.store.Poll(token, since)
	if interactions == nil {
		interactions = []storage.Interaction{}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"interactions": interactions,
		"count":        len(interactions),
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"status":    "ok",
		"http_port": s.port,
	})
}

// Port is the port the HTTP listener actually owns, after fallback.
func (s *Server) Port() int {
	return s.port
}

func (s *Server) allowInteraction(key string) bool {
	limit := s.config.RateLimit
	if limit <= 0 {
		return true
	}
	now := time.Now()
	capacity := float64(limit)

	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	bucket := s.rates[key]
	if bucket == nil {
		bucket = &rateBucket{tokens: capacity, last: now}
		s.rates[key] = bucket
	}
	bucket.tokens += now.Sub(bucket.last).Seconds() * float64(limit)
	if bucket.tokens > capacity {
		bucket.tokens = capacity
	}
	bucket.last = now
	if bucket.tokens < 1 {
		return false
	}
	bucket.tokens--
	return true
}

func (s *Server) splitHostPort(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}

func formatHeaders(h map[string]string) string {
	var parts []string
	for k, v := range h {
		parts = append(parts, fmt.Sprintf("%s: %s", k, v))
	}
	return strings.Join(parts, "\n")
}
