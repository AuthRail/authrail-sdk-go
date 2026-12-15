package authrail

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

const maxTrajectoryCounter uint64 = 9007199254740991

// TrajectorySession identifies an active sidecar-owned session generation.
// Reuse NextSequence for the exact call/result pair; admit again to inspect
// the next durable sequence after an interrupted request.
type TrajectorySession struct {
	PrincipalID  string `json:"principalId"`
	SessionID    string `json:"sessionId"`
	Generation   uint64 `json:"generation"`
	NextSequence uint64 `json:"nextSequence"`
}

type TrajectoryMigration struct {
	LegacyDisabled        bool `json:"legacyDisabled"`
	RetiredLegacySessions int  `json:"retiredLegacySessions"`
}

func (c *Client) AdmitTrajectorySession(ctx context.Context, principalID, sessionID string) (TrajectorySession, error) {
	var result TrajectorySession
	if !keyPattern.MatchString(principalID) || !keyPattern.MatchString(sessionID) {
		return result, errors.New("trajectory identity is invalid")
	}
	if err := c.trajectoryRequest(ctx, "/trajectory/sessions", struct {
		PrincipalID string `json:"principalId"`
		SessionID   string `json:"sessionId"`
	}{principalID, sessionID}, http.StatusOK, &result); err != nil {
		return result, err
	}
	if result.PrincipalID != principalID || result.SessionID != sessionID || result.Generation == 0 || result.Generation > maxTrajectoryCounter || result.NextSequence == 0 || result.NextSequence > maxTrajectoryCounter {
		return TrajectorySession{}, errors.New("trajectory admission response is invalid")
	}
	return result, nil
}

// RetireTrajectorySession frees only this generation's local trajectory history.
// It never removes queued evidence or reconciles an unknown business effect.
func (c *Client) RetireTrajectorySession(ctx context.Context, session TrajectorySession) error {
	if !keyPattern.MatchString(session.PrincipalID) || !keyPattern.MatchString(session.SessionID) || session.Generation == 0 || session.Generation > maxTrajectoryCounter {
		return errors.New("trajectory retirement is invalid")
	}
	return c.trajectoryRequest(ctx, "/trajectory/sessions/retire", struct {
		PrincipalID string `json:"principalId"`
		SessionID   string `json:"sessionId"`
		Generation  uint64 `json:"generation"`
	}{session.PrincipalID, session.SessionID, session.Generation}, http.StatusNoContent, nil)
}

// MigrateLegacyTrajectorySessions explicitly disables new legacy admissions and
// retires their histories. It does not run automatically during managed admission.
func (c *Client) MigrateLegacyTrajectorySessions(ctx context.Context) (TrajectoryMigration, error) {
	var result TrajectoryMigration
	if err := c.trajectoryRequest(ctx, "/trajectory/sessions/migrate-legacy", struct {
		DisableLegacy bool `json:"disableLegacy"`
	}{true}, http.StatusOK, &result); err != nil {
		return result, err
	}
	if !result.LegacyDisabled || result.RetiredLegacySessions < 0 || result.RetiredLegacySessions > 128 {
		return TrajectoryMigration{}, errors.New("trajectory migration response is invalid")
	}
	return result, nil
}

func (c *Client) trajectoryRequest(ctx context.Context, path string, input any, status int, output any) error {
	body, err := json.Marshal(input)
	if err != nil {
		return err
	}
	deadline, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(deadline, http.MethodPost, strings.TrimSuffix(c.endpoint, "/evaluate")+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+c.token)
	request.Header.Set("Content-Type", "application/json")
	response, err := c.http.Do(request)
	if err != nil {
		return errors.New("trajectory lifecycle request unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode != status {
		return errors.New("trajectory lifecycle request was not accepted")
	}
	if status == http.StatusNoContent {
		return nil
	}
	if err := decodeBoundedResponse(response.Body, 4096, output); err != nil {
		return errors.New("trajectory lifecycle response is invalid")
	}
	return nil
}
