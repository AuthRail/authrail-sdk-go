package authrail

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var errConfigurationChanged = errors.New("sidecar configuration changed before evaluation")

type expectedBundle struct {
	BundleID string `json:"bundleId"`
	Sequence int64  `json:"sequence"`
}

const maxEvaluationRequestBytes = 512 * 1024

var uuidPattern = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var keyPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
var traceparentPattern = regexp.MustCompile(`^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$`)

func validTraceparent(value string) bool {
	return value == "" || traceparentPattern.MatchString(value) &&
		value[3:35] != strings.Repeat("0", 32) && value[36:52] != strings.Repeat("0", 16)
}

// Client talks only to a sidecar on the same host. It has no deployment credential.
type Client struct {
	// Models calls named model configurations through this deployment's sidecar.
	Models                   *ModelsClient
	endpoint                 string
	token                    string
	http                     *http.Client
	organisationID           string
	deploymentID             string
	executorPrivateKey       ed25519.PrivateKey
	clock                    func() time.Time
	guardHandlers            []GuardHandler
	dataSources              []DataSourceBinding
	executionCheckpoint      func(context.Context, Recovery) error
	releasedResultCheckpoint func(context.Context, Recovery, json.RawMessage) error
}

// Config binds one protected application to its local sidecar and signing key.
// The sidecar, not this client, holds the AuthRail deployment credential.
type Config struct {
	SidecarURL         string
	AdapterToken       string
	HTTPClient         *http.Client
	OrganisationID     string
	DeploymentID       string
	ExecutorPrivateKey ed25519.PrivateKey
	// GuardHandlers run only during Enforce, at exact reviewed string targets.
	GuardHandlers []GuardHandler
	// DataSources opts into automatic reviewed reads; nil preserves manual facts.
	DataSources []DataSourceBinding
}

// Operation identifies the reviewed action and a stable key from the workflow.
type Operation struct {
	VersionID       string
	ActionKey       string
	PrincipalID     string
	SessionID       string
	ResourceID      string
	PrincipalSource string
	ResourceSource  string
	FactResolutions []FactResolution
	Trajectory      *TrajectorySnapshot
	ReviewSummary   *ReviewSummary
	Traceparent     string
}

// ReviewSummary is bounded, safe context shown to named approval reviewers.
type ReviewSummary struct {
	Title  string        `json:"title"`
	Fields []ReviewField `json:"fields"`
}

type ReviewField struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

// Call carries one authenticated application assertion for an exact action phase.
type Call struct {
	RequestID                  string
	OperationVersionID         string
	ActionKey                  string
	PrincipalID                string
	SessionID                  string
	ResourceID                 string
	PrincipalSource            string
	ResourceSource             string
	Arguments                  json.RawMessage
	FactResolutions            []FactResolution
	Trajectory                 *TrajectorySnapshot
	ReviewSummary              *ReviewSummary
	Traceparent                string
	GuardEvidence              []GuardEvidence
	guardBundleID              string
	guardSequence              int64
	dataBundleID               string
	dataSequence               int64
	dataPhase                  string
	dataHasManagedRequirements bool
}

type attribution struct {
	PrincipalID     string  `json:"principalId"`
	SessionID       string  `json:"sessionId"`
	ResourceID      *string `json:"resourceId"`
	PrincipalSource string  `json:"principalSource,omitempty"`
	ResourceSource  string  `json:"resourceSource,omitempty"`
}

// Decision is advisory in Observe mode; RecordingStatus does not prove execution.
type Decision struct {
	checkedCall       *Call
	RequestID         string                  `json:"requestId"`
	Mode              string                  `json:"mode"`
	Enforced          bool                    `json:"enforced"`
	Coverage          string                  `json:"coverage"`
	Outcome           string                  `json:"outcome"`
	Sequence          int64                   `json:"sequence"`
	BundleID          *string                 `json:"bundleId"`
	RailVersionIDs    []string                `json:"railVersionIds"`
	MatchedRuleIDs    []string                `json:"matchedRuleIds"`
	ReasonCodes       []string                `json:"reasonCodes"`
	Facts             []FactSummary           `json:"facts,omitempty"`
	Obligations       []GuardObligationStatus `json:"obligations,omitempty"`
	RecordingStatus   string                  `json:"recordingStatus"`
	ActionID          string                  `json:"actionId"`
	CertificateID     string                  `json:"certificateId"`
	ApprovalRequestID string                  `json:"approvalRequestId"`
	ReportReplayed    *bool                   `json:"reportReplayed"`
	Unresolved        []struct {
		Root   string   `json:"root"`
		Path   []string `json:"path"`
		Reason string   `json:"reason"`
	} `json:"unresolved"`
}

// Observation reports both decision checks. Errors are coverage gaps, not tool errors.
// Observation keeps call and result checks separate from the tool's own error.
type Observation struct {
	// Call is the original frozen attempt used to bind optional execution outcome evidence.
	Call           *Call
	CallDecision   *Decision
	ResultDecision *Decision
	CallError      error
	ResultError    error
}

// NewClient accepts only loopback HTTP/HTTPS and caps check latency so local decisions
// cannot redirect or indefinitely delay the protected application.
func NewClient(config Config) (*Client, error) {
	u, err := url.Parse(config.SidecarURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		u.Path != "" || u.Hostname() != "127.0.0.1" && u.Hostname() != "::1" {
		return nil, errors.New("sidecar URL must be a local HTTP/HTTPS address")
	}
	if len(config.AdapterToken) < 32 {
		return nil, errors.New("adapter token must have at least 32 characters")
	}
	if !uuidPattern.MatchString(config.OrganisationID) || !uuidPattern.MatchString(config.DeploymentID) ||
		len(config.ExecutorPrivateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("deployment identity and executor signing key are required")
	}
	derived := ed25519.NewKeyFromSeed(config.ExecutorPrivateKey.Seed())
	if subtle.ConstantTimeCompare(derived, config.ExecutorPrivateKey) != 1 {
		return nil, errors.New("executor signing key is invalid")
	}
	sources, err := registerDataSources(config.DataSources)
	if err != nil {
		return nil, err
	}
	handlers, err := registeredGuardHandlers(config.GuardHandlers)
	if err != nil {
		return nil, err
	}
	transport := config.HTTPClient
	if transport == nil {
		transport = &http.Client{}
	}
	copyClient := *transport
	if copyClient.Timeout == 0 || copyClient.Timeout > 10*time.Second {
		copyClient.Timeout = 10 * time.Second
	}
	copyClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	base := strings.TrimRight(config.SidecarURL, "/")
	return &Client{endpoint: base + "/evaluate", token: config.AdapterToken, http: &copyClient,
		Models:         newModelsClient(base, config.AdapterToken, &copyClient),
		organisationID: config.OrganisationID, deploymentID: config.DeploymentID,
		executorPrivateKey: append(ed25519.PrivateKey(nil), config.ExecutorPrivateKey...),
		clock:              time.Now, guardHandlers: handlers, dataSources: sources}, nil
}

// Observe wraps a function while preserving its Go result and error. The
// buffered channel reports advisory checks after the function returns.
func Observe[Input, Output any](ctx context.Context, client *Client, operation Operation,
	input Input, execute func(context.Context) (Output, error)) (Output, <-chan Observation, error) {
	var output Output
	if execute == nil {
		return output, nil, errors.New("tool function is required")
	}
	if client == nil {
		output, toolError := execute(ctx)
		completed := make(chan Observation, 1)
		completed <- Observation{CallError: errors.New("sidecar client is missing"),
			ResultError: errors.New("sidecar client is missing")}
		close(completed)
		return output, completed, toolError
	}
	requestID, requestError := newRequestID()
	arguments, argumentError := json.Marshal(input)
	if requestError != nil || argumentError != nil {
		arguments = nil
	}
	call := Call{RequestID: requestID, OperationVersionID: operation.VersionID,
		ActionKey: operation.ActionKey, PrincipalID: operation.PrincipalID,
		SessionID: operation.SessionID, ResourceID: operation.ResourceID,
		PrincipalSource: operation.PrincipalSource, ResourceSource: operation.ResourceSource,
		Arguments: arguments, FactResolutions: operation.FactResolutions,
		ReviewSummary: operation.ReviewSummary}
	call.Traceparent = operation.Traceparent
	call.Trajectory = operation.Trajectory
	raw, completed, toolError := client.observeRaw(ctx, call, func(ctx context.Context) (json.RawMessage, error) {
		var err error
		output, err = execute(ctx)
		if err != nil {
			return nil, err
		}
		encoded, marshalError := json.Marshal(output)
		if marshalError != nil {
			return nil, nil
		}
		return encoded, nil
	})
	_ = raw
	return output, completed, toolError
}

// observeRaw starts checks without delaying or changing the tool's execution.
func (c *Client) observeRaw(ctx context.Context, call Call,
	execute func(context.Context) (json.RawMessage, error)) (json.RawMessage, <-chan Observation, error) {
	if execute == nil {
		return nil, nil, errors.New("tool function is required")
	}
	if !uuidPattern.MatchString(call.RequestID) ||
		!uuidPattern.MatchString(call.OperationVersionID) || !keyPattern.MatchString(call.ActionKey) ||
		!keyPattern.MatchString(call.PrincipalID) || !keyPattern.MatchString(call.SessionID) ||
		(call.ResourceID != "" && !keyPattern.MatchString(call.ResourceID)) ||
		!jsonObject(call.Arguments) {
		result, toolError := execute(ctx)
		completed := make(chan Observation, 1)
		completed <- Observation{CallError: errors.New("Observe call contract is invalid"),
			ResultError: errors.New("Observe call contract is invalid")}
		close(completed)
		return result, completed, toolError
	}
	frozenCall, freezeError := freezeObserveCall(call)
	if freezeError != nil {
		result, toolError := execute(ctx)
		completed := make(chan Observation, 1)
		completed <- Observation{CallError: errors.New("Observe context is invalid"),
			ResultError: errors.New("Observe context is invalid")}
		close(completed)
		return result, completed, toolError
	}
	call = frozenCall
	observation := make(chan Observation, 1)
	checkContext := context.WithoutCancel(ctx)
	callCheck := make(chan Observation, 1)
	callDone := make(chan struct{})
	go func() {
		prepared, prepareErr := c.prepareDataCall(checkContext, call, "tool_call")
		if prepareErr != nil {
			callCheck <- Observation{CallError: prepareErr}
			close(callDone)
			return
		}
		call = prepared
		decision, err := c.evaluate(checkContext, call, "tool_call", "observe", nil)
		if err == nil && decision.checkedCall != nil {
			call = *decision.checkedCall
		}
		callCheck <- Observation{CallDecision: decision, CallError: err}
		close(callDone)
	}()
	result, toolError := execute(ctx)
	resultCheck := make(chan Observation, 1)
	if toolError == nil {
		if jsonObject(result) {
			go func() {
				<-callDone
				decision, err := c.evaluate(checkContext, call, "tool_result", "observe", result)
				resultCheck <- Observation{ResultDecision: decision, ResultError: err}
			}()
		} else {
			resultCheck <- Observation{ResultError: errors.New("tool result is not a JSON object")}
		}
	} else {
		resultCheck <- Observation{ResultError: errors.New("tool result unavailable after tool error")}
	}
	go func() {
		callObservation := <-callCheck
		resultObservation := <-resultCheck
		callObservation.Call = &call
		callObservation.ResultDecision = resultObservation.ResultDecision
		callObservation.ResultError = resultObservation.ResultError
		observation <- callObservation
		close(observation)
	}()
	return result, observation, toolError
}

func freezeObserveCall(call Call) (Call, error) {
	if _, err := decodeInputObject(call.Arguments); err != nil {
		return Call{}, err
	}
	encoded, err := json.Marshal(call)
	if err != nil || len(encoded) > 128*1024 {
		return Call{}, errors.New("Observe context is invalid")
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.UseNumber()
	var frozen Call
	if err := decoder.Decode(&frozen); err != nil {
		return Call{}, errors.New("Observe context is invalid")
	}
	frozen.guardBundleID, frozen.guardSequence = call.guardBundleID, call.guardSequence
	frozen.dataBundleID, frozen.dataSequence, frozen.dataPhase = call.dataBundleID, call.dataSequence, call.dataPhase
	frozen.dataHasManagedRequirements = call.dataHasManagedRequirements
	return frozen, nil
}

func newRequestID() (string, error) {
	var bytes [16]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		return "", err
	}
	bytes[6] = (bytes[6] & 0x0f) | 0x40
	bytes[8] = (bytes[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", bytes[0:4], bytes[4:6], bytes[6:8], bytes[8:10], bytes[10:16]), nil
}

func bundleExpectation(call Call) *expectedBundle {
	if call.guardBundleID != "" {
		return &expectedBundle{call.guardBundleID, call.guardSequence}
	}
	if call.dataBundleID != "" {
		return &expectedBundle{call.dataBundleID, call.dataSequence}
	}
	return nil
}

func (c *Client) evaluate(ctx context.Context, call Call, phase, expectedMode string, result json.RawMessage) (*Decision, error) {
	if c.dataSources != nil && call.dataPhase != phase {
		var err error
		call, err = c.prepareDataCall(ctx, call, phase)
		if err != nil {
			return nil, err
		}
	}
	frozenCall, err := freezeObserveCall(call)
	if err != nil {
		return nil, err
	}
	call = frozenCall
	if call.ReviewSummary != nil && expectedMode != "enforce" {
		return nil, errors.New("review summary requires an Enforce call")
	}
	if call.guardBundleID != "" && call.dataBundleID != "" && (call.guardBundleID != call.dataBundleID || call.guardSequence != call.dataSequence) {
		return nil, errConfigurationChanged
	}
	preparedInput, err := encodeIdentityInput(call, phase, result)
	if err != nil {
		return nil, err
	}
	findings, err := c.readContextual(ctx, call, phase, result)
	if err != nil {
		return nil, err
	}
	if c.dataSources != nil && call.dataHasManagedRequirements && len(findings) > 0 {
		// Refresh once after slow interpretation; a changed signed input needs
		// new server bindings, never client-cached or locally re-signed findings.
		call, err = c.prepareDataCall(ctx, call, phase, true)
		if err != nil {
			return nil, err
		}
		call, err = freezeObserveCall(call)
		if err != nil {
			return nil, err
		}
		finalInput, encodeErr := encodeIdentityInput(call, phase, result)
		if encodeErr != nil {
			return nil, encodeErr
		}
		if !bytes.Equal(preparedInput, finalInput) {
			findings, err = c.readContextual(ctx, call, phase, result)
			if err != nil {
				return nil, err
			}
		}
	}
	proof, err := c.signIdentityProof(call, phase, result)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(struct {
		ExpectedBundle     *expectedBundle     `json:"expectedBundle,omitempty"`
		FormatVersion      int                 `json:"formatVersion"`
		RequestID          string              `json:"requestId"`
		OperationVersionID string              `json:"operationVersionId"`
		Phase              string              `json:"phase"`
		Arguments          json.RawMessage     `json:"arguments"`
		Result             json.RawMessage     `json:"result,omitempty"`
		FactResolutions    []FactResolution    `json:"factResolutions,omitempty"`
		Trajectory         *TrajectorySnapshot `json:"trajectory,omitempty"`
		GuardEvidence      []GuardEvidence     `json:"guardEvidence,omitempty"`
		ContextualFindings []contextualFinding `json:"contextualFindings,omitempty"`
		ReviewSummary      *ReviewSummary      `json:"reviewSummary,omitempty"`
		Attribution        attribution         `json:"attribution"`
		IdentityProof      identityProof       `json:"identityProof"`
	}{ExpectedBundle: bundleExpectation(call), FormatVersion: 1, RequestID: call.RequestID, OperationVersionID: call.OperationVersionID,
		Phase: phase, Arguments: call.Arguments, Result: result,
		FactResolutions:    call.FactResolutions,
		Trajectory:         call.Trajectory,
		GuardEvidence:      call.GuardEvidence,
		ContextualFindings: findings,
		ReviewSummary: func() *ReviewSummary {
			if phase == "tool_call" {
				return call.ReviewSummary
			}
			return nil
		}(),
		Attribution: attribution{PrincipalID: call.PrincipalID,
			SessionID: call.SessionID, ResourceID: optionalRef(call.ResourceID),
			PrincipalSource: call.PrincipalSource, ResourceSource: call.ResourceSource}, IdentityProof: proof})
	if err != nil {
		return nil, err
	}
	if len(body) > maxEvaluationRequestBytes {
		return nil, errors.New("evaluation request exceeds its size limit")
	}
	// Enforce waits for durable decision recording before any protected effect.
	// Observe remains short-lived; a caller's earlier cancellation still wins.
	timeout := 2 * time.Second
	if expectedMode == "enforce" {
		timeout = 10 * time.Second
	}
	requestCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	request, err := http.NewRequestWithContext(requestCtx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", "Bearer "+c.token)
	request.Header.Set("Idempotency-Key", call.ActionKey)
	request.Header.Set("Content-Type", "application/json")
	if !validTraceparent(call.Traceparent) {
		return nil, errors.New("trace context is invalid")
	}
	if call.Traceparent != "" {
		request.Header.Set("traceparent", call.Traceparent)
	}
	response, err := c.http.Do(request)
	if err != nil {
		return nil, fmt.Errorf("sidecar unavailable: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusConflict {
		var conflict map[string]string
		if decodeBoundedResponse(response.Body, 128, &conflict) == nil && len(conflict) == 1 && conflict["code"] == "configuration_changed" {
			return nil, errConfigurationChanged
		}
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("sidecar returned HTTP %d", response.StatusCode)
	}
	var decision Decision
	if err := decodeBoundedResponse(response.Body, 128*1024, &decision); err != nil {
		return nil, errors.New("sidecar decision is invalid")
	}
	if decision.RequestID != call.RequestID || decision.Mode != expectedMode || decision.Enforced ||
		(decision.Coverage != "evaluated" && decision.Coverage != "uncovered" && decision.Coverage != "unavailable") ||
		!validOutcome(decision.Outcome) {
		return nil, errors.New("sidecar decision contract is invalid")
	}
	if expectedMode == "enforce" && call.guardBundleID != "" &&
		(decision.BundleID == nil || *decision.BundleID != call.guardBundleID || decision.Sequence != call.guardSequence) {
		return nil, errors.New("Guard requirements changed before evaluation")
	}
	if call.dataBundleID != "" && (decision.BundleID == nil || *decision.BundleID != call.dataBundleID || decision.Sequence != call.dataSequence) {
		return nil, errors.New("Data source bundle changed")
	}
	decision.checkedCall = &call
	return &decision, nil
}

func optionalRef(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func validOutcome(value string) bool {
	switch value {
	case "allow", "deny", "approval_required", "additional_context_required", "indeterminate":
		return true
	default:
		return false
	}
}

func jsonObject(raw json.RawMessage) bool {
	_, err := decodeInputObject(raw)
	return err == nil
}
