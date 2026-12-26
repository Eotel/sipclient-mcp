package mcp

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sanntsu-corporation/sipclient-mcp/internal/testutil/fakeclock"
	"github.com/sanntsu-corporation/sipclient-mcp/internal/testutil/fakes"
)

func TestMCPEndpointServesOnlyTrustedOrigins(t *testing.T) {
	clk := fakeclock.New(time.Unix(1_700_000_000, 0))
	store, path := testPolicyStore(t, clk, testToken, "")
	srv, err := NewServer(Config{
		Sessions: fakes.NewSessions(clk, time.Hour), Tools: fakes.NewTools(),
		Policy: store, Log: discardLogger(), Clock: clk,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)

	check := func(name, method string, origins []string, want int) {
		t.Run(name, func(t *testing.T) {
			req, err := http.NewRequest(method, hs.URL+"/mcp", strings.NewReader(initBody))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+testToken)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			for _, origin := range origins {
				req.Header.Add("Origin", origin)
			}
			resp, err := hs.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != want {
				t.Errorf("status = %d, want %d", resp.StatusCode, want)
			}
		})
	}

	check("default policy, native client without Origin", http.MethodPost, nil, http.StatusOK)
	check("default policy, any origin", http.MethodPost, []string{"https://console.example"}, http.StatusForbidden)

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	withOrigin := strings.Replace(string(raw), "auth:\n", "auth:\n  allowed_origins: [\"https://console.example\"]\n", 1)
	if err := os.WriteFile(path, []byte(withOrigin), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	check("native client without Origin", http.MethodPost, nil, http.StatusOK)
	check("trusted origin", http.MethodPost, []string{"https://console.example"}, http.StatusOK)
	check("untrusted origin", http.MethodPost, []string{"https://other.example"}, http.StatusForbidden)
	check("trusted host on another scheme", http.MethodPost, []string{"http://console.example"}, http.StatusForbidden)
	check("opaque origin", http.MethodPost, []string{"null"}, http.StatusForbidden)
	check("empty origin", http.MethodPost, []string{""}, http.StatusForbidden)
	check("untrusted after trusted", http.MethodPost, []string{"https://console.example", "https://other.example"}, http.StatusForbidden)
	check("untrusted origin opening a stream", http.MethodGet, []string{"https://other.example"}, http.StatusForbidden)
}
