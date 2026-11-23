package authrail

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

func TestTrajectoryLifecycleUsesExactGenerationAndExplicitMigration(t *testing.T) {
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		var body map[string]json.RawMessage
		if json.NewDecoder(r.Body).Decode(&body) != nil {
			t.Error("invalid lifecycle input")
		}
		if r.Header.Get("Authorization") != "Bearer abcdefghijklmnopqrstuvwxyz012345" {
			t.Error("adapter auth missing")
		}
		switch r.URL.Path {
		case "/trajectory/sessions":
			if len(body) != 2 {
				t.Error("admission accepted caller generation")
			}
			_, _ = w.Write([]byte(`{"principalId":"staff_123","sessionId":"task_123","generation":7,"nextSequence":3}`))
		case "/trajectory/sessions/retire":
			if len(body) != 3 || string(body["generation"]) != "7" {
				t.Error("retirement changed exact generation")
			}
			w.WriteHeader(204)
		case "/trajectory/sessions/migrate-legacy":
			if len(body) != 1 || string(body["disableLegacy"]) != "true" {
				t.Error("migration not explicit")
			}
			_, _ = w.Write([]byte(`{"legacyDisabled":true,"retiredLegacySessions":2}`))
		default:
			t.Error("unexpected lifecycle path")
		}
	}))
	defer server.Close()
	client, err := NewClient(testConfig(server.URL))
	if err != nil {
		t.Fatal(err)
	}
	session, err := client.AdmitTrajectorySession(context.Background(), "staff_123", "task_123")
	if err != nil {
		t.Fatal(err)
	}
	if err := client.RetireTrajectorySession(context.Background(), session); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(paths, []string{"/trajectory/sessions", "/trajectory/sessions/retire"}) {
		t.Fatal("ordinary lifecycle migrated legacy implicitly")
	}
	migration, err := client.MigrateLegacyTrajectorySessions(context.Background())
	if err != nil || !migration.LegacyDisabled || migration.RetiredLegacySessions != 2 {
		t.Fatal("migration response invalid")
	}
	call := sampleCall()
	call.Arguments = json.RawMessage(`{"amount":50}`)
	call.Trajectory = &TrajectorySnapshot{SessionID: session.SessionID, Generation: session.Generation, Sequence: session.NextSequence, Complete: true, PriorReadOperationVersionIDs: []string{}}
	input, err := encodeIdentityInput(call, "tool_call", nil)
	if err != nil || string(input) != `{"arguments":{"amount":50},"trajectory":{"sessionId":"task_123","generation":7,"sequence":3,"complete":true,"priorReadOperationVersionIds":[]}}` {
		t.Fatalf("counter canonicalization failed: %s %v", input, err)
	}
	call.Trajectory.Sequence = 0
	if _, err := encodeIdentityInput(call, "tool_call", nil); err == nil {
		t.Fatal("unpaired counter signed")
	}
}
