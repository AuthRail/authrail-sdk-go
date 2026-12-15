package authrail

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// SidecarConfig connects an application without manually supplying tenant or
// deployment IDs. The deployment credential remains in the sidecar.
type SidecarConfig struct {
	SidecarURL         string
	AdapterToken       string
	ExecutorPrivateKey ed25519.PrivateKey
	HTTPClient         *http.Client
	GuardHandlers      []GuardHandler
	DataSources        []DataSourceBinding
}

// Connect binds the application to the identity in the sidecar's verified Rails.
// NewClient remains available for callers that already have the exact IDs.
func Connect(ctx context.Context, config SidecarConfig) (*Client, error) {
	base, err := url.Parse(config.SidecarURL)
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.User != nil ||
		base.RawQuery != "" || base.Fragment != "" || base.Path != "" ||
		(base.Hostname() != "127.0.0.1" && base.Hostname() != "::1") ||
		strings.ContainsAny(config.SidecarURL, "\r\n\t ") ||
		!keyPattern.MatchString(config.AdapterToken) || len(config.AdapterToken) < 32 {
		return nil, errors.New("sidecar connection configuration is invalid")
	}
	client := &http.Client{}
	if config.HTTPClient != nil {
		copy := *config.HTTPClient
		client = &copy
	}
	if client.Timeout <= 0 || client.Timeout > 5*time.Second {
		client.Timeout = 5 * time.Second
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, base.String()+"/integration-operations", nil)
	if err != nil {
		return nil, errors.New("sidecar connection configuration is invalid")
	}
	request.Header.Set("Authorization", "Bearer "+config.AdapterToken)
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return nil, errors.New("sidecar identity is unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, errors.New("sidecar identity is unavailable; check its connection and selected Rails")
	}
	var identity struct {
		FormatVersion  int       `json:"formatVersion"`
		OrganisationID string    `json:"organisationId"`
		DeploymentID   string    `json:"deploymentId"`
		BundleID       string    `json:"bundleId"`
		Sequence       int64     `json:"sequence"`
		Mode           string    `json:"mode"`
		ExpiresAt      time.Time `json:"expiresAt"`
	}
	if decodeBoundedResponse(response.Body, 512*1024, &identity) != nil || identity.FormatVersion != 1 ||
		!uuidPattern.MatchString(identity.OrganisationID) || !uuidPattern.MatchString(identity.DeploymentID) ||
		!uuidPattern.MatchString(identity.BundleID) || identity.Sequence < 1 ||
		(identity.Mode != "observe" && identity.Mode != "enforce") || !identity.ExpiresAt.After(time.Now()) {
		return nil, errors.New("sidecar identity response is invalid or expired")
	}
	return NewClient(Config{SidecarURL: config.SidecarURL, AdapterToken: config.AdapterToken,
		OrganisationID: identity.OrganisationID, DeploymentID: identity.DeploymentID,
		ExecutorPrivateKey: config.ExecutorPrivateKey, HTTPClient: config.HTTPClient,
		GuardHandlers: config.GuardHandlers, DataSources: config.DataSources})
}
