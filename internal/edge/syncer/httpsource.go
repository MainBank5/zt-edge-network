package syncer

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/MainBank5/zt-edge-network/internal/shared/signing"
)

// HTTPSource talks to the control plane's edge sync API. BaseURL should be https://
// outside of local development.
type HTTPSource struct {
	BaseURL string
	Token   string
	Client  *http.Client
}

func NewHTTPSource(baseURL, token string) *HTTPSource {
	return &HTTPSource{
		BaseURL: strings.TrimRight(baseURL, "/"),
		Token:   token,
		// Must exceed the control plane's 30s long-poll hold.
		Client: &http.Client{Timeout: 45 * time.Second},
	}
}

func (h *HTTPSource) Next(ctx context.Context, since int64) (*signing.Envelope, error) {
	url := fmt.Sprintf("%s/v1/edge/config?since=%d", h.BaseURL, since)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+h.Token)

	resp, err := h.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusNotModified:
		return nil, nil
	case http.StatusOK:
		var env signing.Envelope
		if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&env); err != nil {
			return nil, fmt.Errorf("decode envelope: %w", err)
		}
		return &env, nil
	default:
		return nil, fmt.Errorf("control plane returned %s", resp.Status)
	}
}

func (h *HTTPSource) Heartbeat(ctx context.Context, appliedVersion int64) error {
	body, _ := json.Marshal(map[string]int64{"applied_version": appliedVersion})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.BaseURL+"/v1/edge/heartbeat", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+h.Token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := h.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("heartbeat: control plane returned %s", resp.Status)
	}
	return nil
}
