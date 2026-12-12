package authrail

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testDataSourceID = "77777777-7777-4777-8777-777777777777"

func testDataContract() map[string]any {
	return map[string]any{"formatVersion": 4, "kind": "customer_api", "sourceIdentity": "billing.read", "accountBoundary": "account_1", "lookup": "invoice.read", "queryField": map[string]any{"root": "arguments", "path": []string{"invoiceId"}}, "factKey": "balance", "resultPath": []string{"balance"}, "valueType": "number", "maxAgeSeconds": 60, "timeoutMs": 100, "failure": "unavailable"}
}
func testDataBinding(reads *atomic.Int32) DataSourceBinding {
	return DataSourceBinding{SourceVersionID: testDataSourceID, Kind: "customer_api", SourceIdentity: "billing.read", AccountBoundary: "account_1", Lookup: "invoice.read", ResolveResource: func(_ context.Context, identity DataResourceContext) (string, error) {
		if identity.ResourceID != "invoice-123" {
			return "", errors.New("wrong identity")
		}
		return "invoice_123", nil
	}, Read: func(_ context.Context, key string) (CustomerReadResult, error) {
		reads.Add(1)
		return CustomerReadResult{SourceIdentity: "billing.read", AccountBoundary: "account_1", Lookup: "invoice.read", LookupKey: key, ObservedAt: time.Now(), Value: map[string]any{"balance": 80}}, nil
	}}
}

// Contextual latency exceeds the source's age budget. Only a final fresh read
// and newly bound server finding may reach evaluation and execution receipts.
func TestDataContextualFinalRefreshBindsReceiptsAndApproval(t *testing.T) {
	for _, approval := range []bool{false, true} {
		t.Run(map[bool]string{false: "allowed", true: "approval"}[approval], func(t *testing.T) {
			var reads atomic.Int32
			readings := map[string][]contextualRequest{}
			var callHash string
			var phases, events []string
			shared := map[string]any{"balance": 80}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/guard-requirements":
					responseJSON(w, 200, map[string]any{"formatVersion": 1, "operationVersionId": enforceOperation().VersionID, "phase": r.URL.Query().Get("phase"), "bundleId": testPermitID, "sequence": 1, "coverage": "evaluated", "requirements": []any{}})
				case "/data-requirements":
					contract := testDataContract()
					contract["maxAgeSeconds"] = 1
					responseJSON(w, 200, map[string]any{"formatVersion": 1, "operationVersionId": enforceOperation().VersionID, "phase": r.URL.Query().Get("phase"), "bundleId": testPermitID, "sequence": 1, "coverage": "evaluated", "requirements": []map[string]any{{"sourceVersionId": testDataSourceID, "contract": contract}}})
				case "/contextual-requirements":
					phase := r.URL.Query().Get("phase")
					if r.Method == http.MethodPost {
						var preflight struct{ Phase string }
						if json.NewDecoder(r.Body).Decode(&preflight) != nil {
							t.Error("invalid preflight")
						}
						phase = preflight.Phase
					}
					responseJSON(w, 200, contextualPlan{FormatVersion: 1, OperationVersionID: enforceOperation().VersionID, Phase: phase, BundleID: testPermitID, Sequence: 1, Coverage: "evaluated", Requirements: []contextualRequirement{{RailVersionID: testDataSourceID, Assessment: &contextualAssessment{ID: "review_invoice", Phase: phase, Fields: []GuardTarget{{Root: "arguments", Path: []string{"invoiceId"}}}}}}})
				case "/contextual-readings":
					var reading contextualRequest
					if json.NewDecoder(r.Body).Decode(&reading) != nil {
						t.Error("invalid contextual request")
					}
					readings[reading.Phase] = append(readings[reading.Phase], reading)
					index := len(readings[reading.Phase])
					if index == 1 {
						time.Sleep(1100 * time.Millisecond)
					}
					responseJSON(w, 200, contextualFinding{Payload: reading.InputSHA256, KeyID: map[bool]string{false: "initial", true: "rebound"}[index == 2], Algorithm: "ECDSA_SHA_256", Signature: "server-signed"})
				case "/evaluate":
					var body struct {
						RequestID, Phase  string
						Arguments, Result json.RawMessage
						FactResolutions   []FactResolution
						Findings          []contextualFinding `json:"contextualFindings"`
					}
					if json.NewDecoder(r.Body).Decode(&body) != nil {
						t.Error("invalid evaluation")
					}
					input, err := encodeIdentityInput(Call{Arguments: body.Arguments, FactResolutions: body.FactResolutions}, body.Phase, body.Result)
					if err != nil {
						t.Error(err)
					}
					hash := sha256.Sum256(input)
					digest := hex.EncodeToString(hash[:])
					if len(body.Findings) != 1 || body.Findings[0].Payload != digest || body.Findings[0].KeyID != "rebound" {
						t.Error("evaluation reused an old finding")
					}
					if len(body.FactResolutions) != 1 {
						t.Error("final facts missing")
					} else {
						observed, err := time.Parse(time.RFC3339Nano, body.FactResolutions[0].ObservedAt)
						if err != nil || time.Since(observed) >= time.Second {
							t.Error("facts expired during interpretation")
						}
					}
					phases = append(phases, body.Phase)
					if body.Phase == "tool_call" {
						callHash = digest
					}
					outcome := "allow"
					if approval && body.Phase == "tool_call" {
						outcome = "approval_required"
					}
					responseJSON(w, 200, map[string]any{"requestId": body.RequestID, "mode": "enforce", "enforced": false, "coverage": "evaluated", "outcome": outcome, "recordingStatus": "retained", "reportReplayed": false, "actionId": testActionID, "approvalRequestId": testApprovalID})
				case "/approval-permits/claim":
					var claim struct{ InputSHA256 string }
					if json.NewDecoder(r.Body).Decode(&claim) != nil || claim.InputSHA256 != callHash {
						t.Error("claim did not bind final checked facts")
					}
					events = append(events, "claim")
					responseJSON(w, 201, map[string]any{"permitId": testPermitID, "actionId": testActionID, "expiresAt": time.Now().Add(time.Minute).UTC().Format(time.RFC3339)})
				case "/execution-receipts":
					var receipt struct{ Event, InputSHA256 string }
					if json.NewDecoder(r.Body).Decode(&receipt) != nil {
						t.Error("invalid receipt")
					}
					if receipt.InputSHA256 != callHash {
						t.Error("receipt did not bind final checked facts")
					}
					events = append(events, receipt.Event)
					state := "succeeded"
					if receipt.Event == "started" {
						state = "executing"
					}
					responseJSON(w, 201, map[string]any{"receiptId": testActionID, "state": state, "replayed": false})
				default:
					t.Errorf("unexpected route %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			client, err := NewClient(testConfig(server.URL))
			if err != nil {
				t.Fatal(err)
			}
			binding := testDataBinding(&reads)
			binding.Read = func(_ context.Context, key string) (CustomerReadResult, error) {
				index := reads.Add(1)
				shared["balance"] = 100 - int(index)*20
				return CustomerReadResult{SourceIdentity: "billing.read", AccountBoundary: "account_1", Lookup: "invoice.read", LookupKey: key, ObservedAt: time.Now(), Value: shared}, nil
			}
			client.dataSources = []DataSourceBinding{binding}
			effects := 0
			execute := func(_ context.Context, _ map[string]any, recovery ExecutionContext) (map[string]any, error) {
				effects++
				if recovery.InputSHA256 != callHash {
					t.Error("callback recovery used old facts")
				}
				shared["balance"] = 999
				return map[string]any{"done": true}, nil
			}
			_, _, _, err = Enforce(context.Background(), client, enforceOperation(), map[string]any{"invoiceId": "invoice_123"}, execute)
			if approval {
				var pending *ApprovalRequired
				if !errors.As(err, &pending) {
					t.Fatalf("expected approval: %v", err)
				}
				saved, saveErr := pending.Continuation()
				if saveErr != nil {
					t.Fatal(saveErr)
				}
				input, encodeErr := encodeIdentityInput(saved.Call, "tool_call", nil)
				if encodeErr != nil {
					t.Fatal(encodeErr)
				}
				sum := sha256.Sum256(input)
				if hex.EncodeToString(sum[:]) != callHash {
					t.Fatal("approval continuation kept old facts")
				}
				if effects != 0 || reads.Load() != 2 {
					t.Fatal("approval executed or refreshed more than once")
				}
				shared["balance"] = 777
				_, _, err = ResumeApproval(context.Background(), pending, execute)
				if err != nil || effects != 1 || reads.Load() != 4 || !reflect.DeepEqual(events, []string{"claim", "started", "succeeded"}) {
					t.Fatalf("approval final preparation failed: effects=%d reads=%d events=%v err=%v", effects, reads.Load(), events, err)
				}
			} else if err != nil || effects != 1 || reads.Load() != 4 || !reflect.DeepEqual(events, []string{"started", "succeeded"}) {
				t.Fatalf("final preparation failed: effects=%d reads=%d events=%v err=%v", effects, reads.Load(), events, err)
			}
			for _, phase := range phases {
				items := readings[phase]
				if len(items) != 2 || items[0].InputSHA256 == items[1].InputSHA256 || items[0].RequestID != items[1].RequestID || items[0].Material != items[1].Material || items[0].AttributionSHA256 != items[1].AttributionSHA256 || items[0].BundleID != items[1].BundleID {
					t.Fatal("finding was not rebound to the same exact context and changed input")
				}
			}
		})
	}
}

// A pinned requirements mismatch must stop before application-owned lookups.
func TestDataRefreshPreservesUnmanagedFactsAndPinsBeforeLookup(t *testing.T) {
	var reads atomic.Int32
	sequence := int64(1)
	requirements := true
	client, closeServer := enforceFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/data-requirements" {
			t.Errorf("unexpected route %s", r.URL.Path)
			return
		}
		rows := []map[string]any{}
		if requirements {
			rows = append(rows, map[string]any{"sourceVersionId": testDataSourceID, "contract": testDataContract()})
		}
		responseJSON(w, 200, map[string]any{"formatVersion": 1, "operationVersionId": enforceOperation().VersionID, "phase": "tool_call", "bundleId": testPermitID, "sequence": sequence, "coverage": "evaluated", "requirements": rows})
	})
	defer closeServer()
	client.dataSources = []DataSourceBinding{}
	manual := FactResolution{SourceVersionID: testDataSourceID, Status: "unavailable", Lookup: "invoice.read", LookupKey: "invoice_123", AuthenticatedExecutor: true}
	call := Call{RequestID: testActionID, OperationVersionID: enforceOperation().VersionID, Arguments: json.RawMessage(`{"invoiceId":"invoice_123"}`), ResourceID: "invoice-123", FactResolutions: []FactResolution{manual}}
	for _, refresh := range []bool{false, true} {
		prepared, err := client.prepareDataCall(context.Background(), call, "tool_call", refresh)
		if err != nil || prepared.dataHasManagedRequirements || !reflect.DeepEqual(prepared.FactResolutions, call.FactResolutions) {
			t.Fatalf("caller-owned facts changed: %+v %v", prepared.FactResolutions, err)
		}
	}
	client.dataSources = []DataSourceBinding{testDataBinding(&reads)}
	call.FactResolutions = nil
	call.dataPhase, call.dataBundleID, call.dataSequence = "tool_call", testPermitID, 1
	sequence = 2
	if _, err := client.prepareDataCall(context.Background(), call, "tool_call", true); !errors.Is(err, errConfigurationChanged) || reads.Load() != 0 {
		t.Fatalf("drifting plan reached lookup: reads=%d err=%v", reads.Load(), err)
	}
	sequence, requirements = 1, false
	prepared, err := client.prepareDataCall(context.Background(), call, "tool_call", true)
	if err != nil || prepared.dataHasManagedRequirements || reads.Load() != 0 {
		t.Fatalf("inactive binding was read: reads=%d err=%v", reads.Load(), err)
	}
}

// This exercises real SDK signing/receipt preparation so an auto-read cannot be
// omitted from an execution hash or replaced when result facts are refreshed.
func TestDataSourcesBindExecutionReceiptsAndRefreshResult(t *testing.T) {
	var reads atomic.Int32
	var callHash string
	var phases []string
	client, closeServer := enforceFixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/data-requirements":
			responseJSON(w, 200, map[string]any{"formatVersion": 1, "operationVersionId": enforceOperation().VersionID, "phase": r.URL.Query().Get("phase"), "bundleId": testPermitID, "sequence": 1, "coverage": "evaluated", "requirements": []map[string]any{{"sourceVersionId": testDataSourceID, "contract": testDataContract()}}})
		case "/evaluate":
			var body struct {
				RequestID, Phase string
				Arguments        json.RawMessage
				FactResolutions  []FactResolution `json:"factResolutions"`
				GuardEvidence    []GuardEvidence  `json:"guardEvidence"`
			}
			if json.NewDecoder(r.Body).Decode(&body) != nil {
				t.Fatal("invalid request")
			}
			phases = append(phases, body.Phase)
			if len(body.FactResolutions) != 1 || body.FactResolutions[0].Status != "ok" {
				t.Errorf("missing automatic facts: %+v", body.FactResolutions)
			}
			if body.Phase == "tool_call" {
				encoded, err := encodeIdentityInput(Call{Arguments: body.Arguments, FactResolutions: body.FactResolutions, GuardEvidence: body.GuardEvidence}, "tool_call", nil)
				if err != nil {
					t.Error(err)
				}
				sum := sha256.Sum256(encoded)
				callHash = hex.EncodeToString(sum[:])
			}
			responseJSON(w, 200, map[string]any{"requestId": body.RequestID, "mode": "enforce", "enforced": false, "coverage": "evaluated", "outcome": "allow", "recordingStatus": "retained", "reportReplayed": false, "actionId": testActionID})
		case "/execution-receipts":
			var body struct {
				Event       string
				InputSHA256 string `json:"inputSha256"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.InputSHA256 != callHash {
				t.Errorf("receipt omitted checked facts: %s != %s", body.InputSHA256, callHash)
			}
			state := "succeeded"
			if body.Event == "started" {
				state = "executing"
			}
			responseJSON(w, 201, map[string]any{"receiptId": testActionID, "state": state, "replayed": false})
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	})
	defer closeServer()
	client.dataSources = []DataSourceBinding{testDataBinding(&reads)}
	output, _, _, err := Enforce(context.Background(), client, enforceOperation(), map[string]any{"invoiceId": "invoice_123"}, func(_ context.Context, input map[string]any, recovery ExecutionContext) (map[string]any, error) {
		if reads.Load() != 1 || input["invoiceId"] != "invoice_123" || recovery.InputSHA256 != callHash {
			t.Error("effect did not retain original checked facts")
		}
		return map[string]any{"done": true}, nil
	})
	if err != nil || output["done"] != true || reads.Load() != 2 || strings.Join(phases, ",") != "tool_call,tool_result" {
		t.Fatalf("automatic phases failed: %+v %v reads=%d phases=%v", output, err, reads.Load(), phases)
	}
}
func TestDataBindingMismatchUnavailableDeadlineAndDrift(t *testing.T) {
	for _, scenario := range []string{"resource", "account", "missing", "timeout", "success", "manual"} {
		t.Run(scenario, func(t *testing.T) {
			var reads atomic.Int32
			binding := testDataBinding(&reads)
			if scenario == "resource" {
				binding.ResolveResource = func(context.Context, DataResourceContext) (string, error) { return "other", nil }
			}
			if scenario == "account" {
				binding.AccountBoundary = "other"
			}
			if scenario == "timeout" {
				binding.Read = func(ctx context.Context, _ string) (CustomerReadResult, error) {
					<-ctx.Done()
					return CustomerReadResult{}, ctx.Err()
				}
			}
			client, closeServer := enforceFixture(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/data-requirements" {
					responseJSON(w, 200, map[string]any{"formatVersion": 1, "operationVersionId": enforceOperation().VersionID, "phase": "tool_call", "bundleId": testPermitID, "sequence": 1, "coverage": "evaluated", "requirements": []map[string]any{{"sourceVersionId": testDataSourceID, "contract": testDataContract()}}})
					return
				}
				t.Errorf("unexpected network %s", r.URL.Path)
				http.NotFound(w, r)
			})
			defer closeServer()
			client.dataSources = []DataSourceBinding{binding}
			if scenario == "missing" {
				client.dataSources = []DataSourceBinding{}
			}
			call := Call{RequestID: testActionID, OperationVersionID: enforceOperation().VersionID, Arguments: json.RawMessage(`{"invoiceId":"invoice_123"}`), ResourceID: "invoice-123"}
			if scenario == "manual" {
				call.FactResolutions = []FactResolution{{SourceVersionID: testDataSourceID}}
			}
			start := time.Now()
			prepared, err := client.prepareDataCall(context.Background(), call, "tool_call")
			if scenario == "manual" {
				if err == nil {
					t.Fatal("manual/auto conflict accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if time.Since(start) > time.Second {
				t.Fatal("source timeout did not bound the read")
			}
			want := "unavailable"
			if scenario == "account" || scenario == "resource" {
				want = "untrusted"
			}
			if scenario == "success" {
				want = "ok"
			}
			if len(prepared.FactResolutions) != 1 || prepared.FactResolutions[0].Status != want {
				t.Fatalf("unexpected result %+v", prepared.FactResolutions)
			}
			if scenario != "success" && reads.Load() != 0 {
				t.Fatal("mismatched source reached reader")
			}
			if len(call.FactResolutions) != 0 {
				t.Fatal("original call mutated")
			}
		})
	}
	var reads atomic.Int32
	b := testDataBinding(&reads)
	if _, err := registerDataSources([]DataSourceBinding{b, b}); err == nil {
		t.Fatal("duplicate bindings accepted")
	}
}

// Bundle drift must stop permission even if the cached fact itself is fresh.
func TestAutomaticDataRejectsMissingPlanAndBundleDrift(t *testing.T) {
	for _, missing := range []bool{true, false} {
		t.Run(map[bool]string{true: "missing", false: "drift"}[missing], func(t *testing.T) {
			var reads atomic.Int32
			executed := false
			client, closeServer := enforceFixture(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/data-requirements" {
					if missing {
						http.NotFound(w, r)
						return
					}
					responseJSON(w, 200, map[string]any{"formatVersion": 1, "operationVersionId": enforceOperation().VersionID, "phase": "tool_call", "bundleId": testPermitID, "sequence": 1, "coverage": "evaluated", "requirements": []map[string]any{{"sourceVersionId": testDataSourceID, "contract": testDataContract()}}})
					return
				}
				if r.URL.Path == "/evaluate" {
					var body map[string]any
					_ = json.NewDecoder(r.Body).Decode(&body)
					responseJSON(w, 200, map[string]any{"requestId": body["requestId"], "mode": "enforce", "enforced": false, "coverage": "evaluated", "outcome": "allow", "recordingStatus": "retained", "reportReplayed": false, "actionId": testActionID, "bundleId": testPermitID, "sequence": 2})
					return
				}
				t.Errorf("unexpected request %s", r.URL.Path)
			})
			defer closeServer()
			client.dataSources = []DataSourceBinding{testDataBinding(&reads)}
			_, _, _, err := Enforce(context.Background(), client, enforceOperation(), map[string]any{"invoiceId": "invoice_123"}, func(context.Context, map[string]any, ExecutionContext) (map[string]any, error) {
				executed = true
				return nil, nil
			})
			if err == nil || executed {
				t.Fatal("unavailable/drifting Data configuration permitted an effect")
			}
		})
	}
}
