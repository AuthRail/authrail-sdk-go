package authrail

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestDecisionAndReceiptResponsesRejectUncheckedSuffix(t *testing.T) {
	server := legacySidecarServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/evaluate" {
			_, _ = fmt.Fprintf(w, `{"requestId":%q,"mode":"observe","enforced":false,"coverage":"evaluated","outcome":"allow"}`, sampleCall().RequestID)
		} else {
			_, _ = w.Write([]byte(`{"receiptId":"00000000-0000-4000-8000-000000000001"}`))
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer server.Close()
	client, err := NewClient(testConfig(server.URL))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.evaluate(context.Background(), sampleCall(), "tool_call", "observe", nil); err == nil {
		t.Fatal("decision accepted an unchecked response suffix")
	}
	var receipt struct {
		ReceiptID string `json:"receiptId"`
	}
	if _, err := client.postLocal(context.Background(), "/execution-receipts", "", map[string]string{}, &receipt, ""); err == nil {
		t.Fatal("receipt accepted an unchecked response suffix")
	}
}

func testConfig(url string) Config {
	return Config{SidecarURL: url, AdapterToken: "abcdefghijklmnopqrstuvwxyz012345",
		OrganisationID:     "00000000-0000-4000-8000-000000000002",
		DeploymentID:       "00000000-0000-4000-8000-000000000003",
		ExecutorPrivateKey: ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))}
}

func sampleCall() Call {
	return Call{RequestID: "00000000-0000-4000-8000-000000000009",
		OperationVersionID: "00000000-0000-4000-8000-000000000008",
		ActionKey:          "invoice-123", PrincipalID: "staff_123", SessionID: "task_123",
		PrincipalSource: "application_session", ResourceSource: "not_applicable",
		Arguments: json.RawMessage(`{"amount":101}`)}
}

// A delayed retention response must fit Enforce without extending Observe or a caller's limit.
func TestEvaluationRecordingWaitAndCallerDeadlines(t *testing.T) {
	server := legacySidecarServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(2500 * time.Millisecond):
		case <-r.Context().Done():
			return
		}
		var body struct {
			RequestID string `json:"requestId"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		_ = json.NewEncoder(w).Encode(map[string]any{"requestId": body.RequestID,
			"mode": "enforce", "enforced": false, "coverage": "evaluated", "outcome": "allow"})
	}))
	defer server.Close()
	client, err := NewClient(testConfig(server.URL))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.evaluate(context.Background(), sampleCall(), "tool_call", "enforce", nil); err != nil {
		t.Fatalf("Enforce cancelled before the retention window completed: %v", err)
	}
	if _, err := client.evaluate(context.Background(), sampleCall(), "tool_call", "observe", nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Observe no longer respects its short deadline: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := client.evaluate(ctx, sampleCall(), "tool_call", "enforce", nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("caller cancellation was extended: %v", err)
	}
	config := testConfig(server.URL)
	config.HTTPClient = &http.Client{Timeout: 30 * time.Millisecond}
	short, err := NewClient(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := short.evaluate(context.Background(), sampleCall(), "tool_call", "enforce", nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("caller HTTP deadline was extended: %v", err)
	}
}

func checkObserveChecksCallAndResultWithoutBlocking(t *testing.T) {
	var phases []string
	var phaseMu sync.Mutex
	server := legacySidecarServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/evaluate" ||
			r.Header.Get("Authorization") != "Bearer abcdefghijklmnopqrstuvwxyz012345" ||
			r.Header.Get("Idempotency-Key") != "invoice-123" {
			t.Errorf("incorrect adapter request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var body struct {
			Phase       string              `json:"phase"`
			Result      json.RawMessage     `json:"result"`
			Trajectory  *TrajectorySnapshot `json:"trajectory"`
			Attribution struct {
				PrincipalID     string  `json:"principalId"`
				SessionID       string  `json:"sessionId"`
				ResourceID      *string `json:"resourceId"`
				PrincipalSource string  `json:"principalSource"`
				ResourceSource  string  `json:"resourceSource"`
			} `json:"attribution"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		phaseMu.Lock()
		phases = append(phases, body.Phase)
		phaseMu.Unlock()
		if body.Phase == "tool_result" && string(body.Result) != `{"status":"done"}` {
			t.Errorf("result was not checked: %s", body.Result)
		}
		if body.Attribution.PrincipalID != "staff_123" ||
			body.Attribution.SessionID != "task_123" || body.Attribution.ResourceID != nil ||
			body.Attribution.PrincipalSource != "application_session" ||
			body.Attribution.ResourceSource != "not_applicable" {
			t.Errorf("adapter attribution was lost: %+v", body.Attribution)
		}
		if body.Trajectory == nil || body.Trajectory.SessionID != "task_123" ||
			!body.Trajectory.Complete || len(body.Trajectory.PriorReadOperationVersionIDs) != 1 ||
			body.Trajectory.Values["sensitiveDataSeen"] != true {
			t.Errorf("signed session snapshot was lost at %s: %+v", body.Phase, body.Trajectory)
		}
		outcome := "deny"
		if body.Phase == "tool_result" {
			outcome = "allow"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"requestId": sampleCall().RequestID,
			"mode": "observe", "enforced": false, "coverage": "evaluated", "outcome": outcome})
	}))
	defer server.Close()
	client, err := NewClient(testConfig(server.URL))
	if err != nil {
		t.Fatal(err)
	}
	executed := 0
	call := sampleCall()
	call.Trajectory = &TrajectorySnapshot{SessionID: call.SessionID, Complete: true,
		PriorReadOperationVersionIDs: []string{"00000000-0000-4000-8000-000000000070"},
		Values:                       map[string]any{"sensitiveDataSeen": true}}
	result, completed, err := client.observeRaw(context.Background(), call, func(context.Context) (json.RawMessage, error) {
		executed++
		return json.RawMessage(`{"status":"done"}`), nil
	})
	observed := <-completed
	if err != nil || executed != 1 || string(result) != `{"status":"done"}` ||
		observed.CallError != nil || observed.ResultError != nil ||
		observed.CallDecision.Outcome != "deny" || observed.ResultDecision.Outcome != "allow" ||
		len(phases) != 2 || phases[0] == phases[1] {
		t.Fatalf("Observe changed execution or missed a hook: result=%s observed=%+v err=%v phases=%v", result, observed, err, phases)
	}

	server.Close()
	result, completed, err = client.observeRaw(context.Background(), call, func(context.Context) (json.RawMessage, error) {
		executed++
		return json.RawMessage(`{"status":"offline"}`), nil
	})
	observed = <-completed
	if err != nil || executed != 2 || string(result) != `{"status":"offline"}` ||
		observed.CallError == nil || observed.CallDecision != nil {
		t.Fatalf("sidecar outage changed advisory execution: result=%s observed=%+v err=%v", result, observed, err)
	}
}

func checkObserveFreezesSignedContextBeforeAsyncChecks(t *testing.T) {
	call := sampleCall()
	call.Arguments = json.RawMessage(`{"amount":50}`)
	call.Trajectory = &TrajectorySnapshot{SessionID: call.SessionID, Complete: true,
		PriorReadOperationVersionIDs: []string{"00000000-0000-4000-8000-000000000070"},
		Values:                       map[string]any{"history": map[string]any{"sensitive": true}}}
	call.FactResolutions = []FactResolution{{SourceVersionID: "00000000-0000-4000-8000-000000000030",
		Value: map[string]any{"status": "paid"}}}
	frozen, err := freezeObserveCall(call)
	if err != nil {
		t.Fatal(err)
	}
	call.Arguments[10] = '9'
	call.Trajectory.PriorReadOperationVersionIDs[0] = "00000000-0000-4000-8000-000000000071"
	call.Trajectory.Values["history"].(map[string]any)["sensitive"] = false
	call.FactResolutions[0].Value["status"] = "void"
	if string(frozen.Arguments) != `{"amount":50}` ||
		frozen.Trajectory.PriorReadOperationVersionIDs[0] != "00000000-0000-4000-8000-000000000070" ||
		frozen.Trajectory.Values["history"].(map[string]any)["sensitive"] != true ||
		frozen.FactResolutions[0].Value["status"] != "paid" {
		t.Fatalf("asynchronous context was not frozen: %+v", frozen)
	}
}

// Legacy fixtures model released sidecars without the contextual discovery route.
func legacySidecarServer(handler http.Handler) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/contextual-requirements" {
			http.NotFound(w, r)
			return
		}
		handler.ServeHTTP(w, r)
	}))
}

func TestObserveCallAndResult(t *testing.T) {
	t.Run("ObserveChecksCallAndResultWithoutBlocking", checkObserveChecksCallAndResultWithoutBlocking)
	t.Run("ObserveFreezesSignedContextBeforeAsyncChecks", checkObserveFreezesSignedContextBeforeAsyncChecks)
}
