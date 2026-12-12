package http

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Terminalkid09/nyx/collaborator/config"
	"github.com/Terminalkid09/nyx/collaborator/storage"
)

func newTestServer(rateLimit int) *Server {
	return New(
		&config.Config{Domain: "oast.test", Secret: "test", RateLimit: rateLimit},
		storage.New(24),
	)
}

func TestInteractionRejectsBodyLargerThanOneMiB(t *testing.T) {
	server := newTestServer(10)
	request := httptest.NewRequest(
		http.MethodPost,
		"http://abc.oast.test/callback",
		strings.NewReader(strings.Repeat("x", maxInteractionBody+1)),
	)
	request.Host = "abc.oast.test"
	recorder := httptest.NewRecorder()

	server.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", recorder.Code)
	}
}

func TestInteractionRateLimitIsPerSourceAddress(t *testing.T) {
	server := newTestServer(1)
	send := func(host, remote string) int {
		request := httptest.NewRequest(http.MethodPost, "http://"+host+"/callback", strings.NewReader("ok"))
		request.Host = host
		request.RemoteAddr = remote
		recorder := httptest.NewRecorder()
		server.ServeHTTP(recorder, request)
		return recorder.Code
	}

	if code := send("abc.oast.test", "192.0.2.1:1234"); code != http.StatusOK {
		t.Fatalf("first request = %d, want 200", code)
	}
	if code := send("abc.oast.test", "192.0.2.1:1234"); code != http.StatusTooManyRequests {
		t.Fatalf("second request = %d, want 429", code)
	}
	if code := send("def.oast.test", "192.0.2.1:1234"); code != http.StatusTooManyRequests {
		t.Fatalf("rotated token from same source = %d, want 429", code)
	}
	if code := send("def.oast.test", "192.0.2.2:1234"); code != http.StatusOK {
		t.Fatalf("different source = %d, want 200", code)
	}
}
