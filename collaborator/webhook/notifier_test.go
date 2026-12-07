package webhook

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Terminalkid09/nyx/collaborator/storage"
)

func TestNotifierSendsSessionToken(t *testing.T) {
	headers := make(chan http.Header, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers <- r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	n := New(srv.URL, "per-boot-token")
	n.InteractionReceived("tok", storage.Interaction{
		Type:       storage.InteractionDNS,
		RemoteAddr: "192.0.2.10",
		QueryType:  "A",
		QueryName:  "tok.localhost",
	})

	select {
	case h := <-headers:
		if got := h.Get("X-Nyx-Token"); got != "per-boot-token" {
			t.Fatalf("X-Nyx-Token = %q, want the session token", got)
		}
		if got := h.Get("Content-Type"); got != "application/json" {
			t.Fatalf("Content-Type = %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("webhook was not delivered")
	}
}

func TestNotifierWithoutTokenSendsNoHeader(t *testing.T) {
	headers := make(chan http.Header, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers <- r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	n := New(srv.URL, "")
	n.InteractionReceived("tok", storage.Interaction{
		Type:       storage.InteractionHTTP,
		RemoteAddr: "192.0.2.11",
		Method:     "GET",
		URL:        "http://tok.localhost/",
	})

	select {
	case h := <-headers:
		if got := h.Get("X-Nyx-Token"); got != "" {
			t.Fatalf("unexpected X-Nyx-Token %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("webhook was not delivered")
	}
}

func TestOnlyLoopbackWebhooksGetTheToken(t *testing.T) {
	for _, raw := range []string{
		"http://127.0.0.1:8000/api",
		"http://localhost:8000/api",
		"http://[::1]:8000/api",
	} {
		if !isLoopbackWebhook(raw) {
			t.Fatalf("%s should be treated as loopback", raw)
		}
	}
	for _, raw := range []string{
		"https://collector.example/api",
		"http://192.0.2.10:8000/api",
	} {
		if isLoopbackWebhook(raw) {
			t.Fatalf("%s must not receive the session token", raw)
		}
	}
}
