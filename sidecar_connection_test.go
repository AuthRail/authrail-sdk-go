package authrail

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func connectionIdentity() map[string]any {
	return map[string]any{"formatVersion": 1, "organisationId": "00000000-0000-4000-8000-000000000002",
		"deploymentId": "00000000-0000-4000-8000-000000000003", "bundleId": "00000000-0000-4000-8000-000000000004",
		"sequence": 2, "mode": "enforce", "expiresAt": time.Now().Add(time.Minute).UTC().Format(time.RFC3339)}
}
func connectionConfig(url string) SidecarConfig {
	values := testConfig(url)
	return SidecarConfig{SidecarURL: url, AdapterToken: values.AdapterToken, ExecutorPrivateKey: values.ExecutorPrivateKey}
}
func TestConnectResolvesExactSidecarIdentity(t *testing.T) {
	var calls, evaluated int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		calls++

		if request.Header.Get("Authorization") != "Bearer "+strings.Repeat("a", 32) {
			t.Error("identity and checks must use the local adapter credential")
		}
		switch request.URL.Path {
		case "/integration-operations":
			_ = json.NewEncoder(w).Encode(connectionIdentity())
		case "/contextual-requirements":
			w.WriteHeader(404)
		case "/evaluate":
			var body struct {
				RequestID     string        `json:"requestId"`
				IdentityProof identityProof `json:"identityProof"`
			}
			if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256([]byte(`{"arguments":{"amount":101}}`))
			statement := fmt.Sprintf(`{"type":"authrail.observe.executor.v1","organisationId":"00000000-0000-4000-8000-000000000002","deploymentId":"00000000-0000-4000-8000-000000000003","requestId":%q,"actionKey":"invoice-123","operationVersionId":"00000000-0000-4000-8000-000000000004","phase":"tool_call","inputSha256":"%x","attribution":{"principalId":"staff-123","sessionId":"session-123","resourceId":null,"principalSource":"application_session","resourceSource":"not_applicable"},"issuedAt":%d,"expiresAt":%d}`, body.RequestID, digest, body.IdentityProof.IssuedAt, body.IdentityProof.ExpiresAt)
			signature, err := base64.RawURLEncoding.DecodeString(body.IdentityProof.Signature)
			if err != nil || !ed25519.Verify(connectionConfig("").ExecutorPrivateKey.Public().(ed25519.PublicKey), []byte(statement), signature) {
				t.Error("signed request was not bound to resolved identity")
			}
			evaluated++
			_ = json.NewEncoder(w).Encode(map[string]any{"requestId": body.RequestID, "mode": "observe", "enforced": false, "coverage": "uncovered", "outcome": "additional_context_required"})
		default:
			t.Errorf("unexpected request %s", request.URL.Path)
		}

	}))
	defer server.Close()
	config := connectionConfig(server.URL)
	config.AdapterToken = strings.Repeat("a", 32)
	client, err := Connect(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	if client.organisationID != "00000000-0000-4000-8000-000000000002" || client.deploymentID != "00000000-0000-4000-8000-000000000003" || calls != 1 {
		t.Fatal("client was not bound to returned identity")
	}
	call := Call{RequestID: "00000000-0000-4000-8000-000000000005", OperationVersionID: "00000000-0000-4000-8000-000000000004", ActionKey: "invoice-123", PrincipalID: "staff-123", SessionID: "session-123", PrincipalSource: "application_session", ResourceSource: "not_applicable", Arguments: json.RawMessage(`{"amount":101}`)}
	if _, err := client.evaluate(context.Background(), call, "tool_call", "observe", nil); err != nil {
		t.Fatal(err)
	}
	if evaluated != 1 {
		t.Fatal("client did not send a signed check")
	}

}
func TestConnectRejectsRedirectOrInvalidIdentity(t *testing.T) {
	for _, name := range []string{"redirect", "expired", "wrong identity", "suffix", "oversized"} {
		t.Run(name, func(t *testing.T) {
			targetCalled := false
			target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { targetCalled = true }))
			defer target.Close()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
				if name == "redirect" {
					http.Redirect(w, request, target.URL, http.StatusTemporaryRedirect)
					return
				}
				value := connectionIdentity()
				if name == "expired" {
					value["expiresAt"] = "2000-01-01T00:00:00Z"
				}
				if name == "wrong identity" {
					value["deploymentId"] = "wrong"
				}
				if name == "oversized" {
					_, _ = w.Write([]byte(strings.Repeat("x", 512*1024+1)))
					return
				}
				_ = json.NewEncoder(w).Encode(value)
				if name == "suffix" {
					_, _ = w.Write([]byte("{}"))
				}
			}))
			defer server.Close()
			if _, err := Connect(context.Background(), connectionConfig(server.URL)); err == nil {
				t.Fatal("unsafe identity accepted")
			}
			if targetCalled {
				t.Fatal("local credential followed redirect")
			}
		})
	}
}
