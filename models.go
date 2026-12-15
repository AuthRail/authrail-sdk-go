package authrail

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

type ModelsClient struct {
	base  string
	token string
	http  *http.Client
}

type modelInput struct {
	Name            string `json:"name"`
	Input           string `json:"input"`
	MaxOutputTokens int    `json:"maxOutputTokens,omitempty"`
	ExecutionID     string `json:"executionId,omitempty"`
}

// ModelOptions sets an optional output limit and links usage to an existing execution.
type ModelOptions struct {
	MaxOutputTokens int
	ExecutionID     string
}

type ModelResponse struct {
	ID           string `json:"id"`
	Provider     string `json:"provider"`
	Model        string `json:"model"`
	Text         string `json:"text"`
	InputTokens  *int   `json:"inputTokens"`
	OutputTokens *int   `json:"outputTokens"`
}

type ModelEvent struct {
	Type string `json:"type"`
	ModelResponse
}

func newModelsClient(sidecarURL, adapterToken string, client *http.Client) *ModelsClient {
	modelHTTP := *client
	modelHTTP.Timeout = 70 * time.Second
	return &ModelsClient{base: sidecarURL, token: adapterToken, http: &modelHTTP}
}

func (c *ModelsClient) Invoke(ctx context.Context, name, input string, options ...ModelOptions) (ModelResponse, error) {
	var result ModelResponse
	response, err := c.request(ctx, "invoke", name, input, options)
	if err != nil {
		return result, err
	}
	defer response.Body.Close()
	err = json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&result)
	if err == nil && result.ID == "" {
		err = errors.New("invalid model response")
	}
	return result, err
}

func (c *ModelsClient) Stream(ctx context.Context, name, input string, receive func(ModelEvent) error, options ...ModelOptions) error {
	if receive == nil {
		return errors.New("a model event handler is required")
	}
	response, err := c.request(ctx, "stream", name, input, options)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	scanner := bufio.NewScanner(response.Body)
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	done := false
	for scanner.Scan() {
		var event ModelEvent
		if done || json.Unmarshal(scanner.Bytes(), &event) != nil {
			return errors.New("invalid model stream")
		}
		switch event.Type {
		case "delta":
		case "done":
			done = true
		case "error":
			return errors.New("the selected model could not complete the request")
		default:
			return errors.New("invalid model stream")
		}
		if err := receive(event); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	if !done {
		return errors.New("model stream ended before completion")
	}
	return nil
}

func (c *ModelsClient) request(ctx context.Context, operation, name, input string, options []ModelOptions) (*http.Response, error) {
	if c == nil {
		return nil, errors.New("model access requires a configured sidecar client")
	}
	if len(options) > 1 {
		return nil, errors.New("provide only one set of model options")
	}
	body := modelInput{Name: name, Input: input}
	if len(options) == 1 {
		body.MaxOutputTokens = options[0].MaxOutputTokens
		body.ExecutionID = options[0].ExecutionID
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/models/"+operation, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+c.token)
	response, err := c.http.Do(request)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		response.Body.Close()
		return nil, fmt.Errorf("AuthRail model request failed (HTTP %d)", response.StatusCode)
	}
	return response, nil
}
