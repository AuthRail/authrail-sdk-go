package authrail

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDiscoverRejectsRedirectAndUntrustedURL(t *testing.T) {
	_, err := Discover(context.Background(), DiscoveryConfig{
		ControlPlaneURL: "http://example.com", SetupKey: "setup-key", AgentKey: "agent",
	})
	if err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("expected URL rejection, got %v", err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		http.Redirect(writer, request, "https://example.com", http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	_, err = Discover(context.Background(), DiscoveryConfig{
		ControlPlaneURL: server.URL, SetupKey: "setup-key", AgentKey: "agent",
	})
	if err == nil {
		t.Fatal("redirect must not succeed")
	}
}

func TestDiscoverRejectsRevokedKeyResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()
	_, err := Discover(context.Background(), DiscoveryConfig{
		ControlPlaneURL: server.URL, SetupKey: "revoked-key", AgentKey: "agent",
	})
	if err == nil || !strings.Contains(err.Error(), "not accepted") {
		t.Fatalf("expected rejected discovery, got %v", err)
	}
}
