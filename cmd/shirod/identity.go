package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

// player is nx-baas's view of a Switch player from POST /internal/switch/identity.
type player struct {
	PID        uint64 `json:"pid"`
	BaasUserID string `json:"baas_user_id"`
	Nickname   string `json:"nickname"`
}

var (
	errIdentityUnconfigured = errors.New("nx-baas identity key not configured")
	errTokenRejected        = errors.New("token rejected")
	errAccountBanned        = errors.New("account banned")
)

// identityClient verifies a Switch NSA ID token against nx-baas
// (/internal/switch/identity), matching the pattern used by eosd and kleid.
type identityClient struct {
	nxInternalURL string
	nxInternalKey string
	httpClient    *http.Client
}

func newIdentityClient() identityClient {
	return identityClient{
		nxInternalURL: strings.TrimRight(envOr("NX_INTERNAL_URL", "http://127.0.0.1:20070"), "/"),
		nxInternalKey: os.Getenv("NX_INTERNAL_KEY"),
		httpClient:    &http.Client{Timeout: 5 * time.Second},
	}
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// Verify checks a Switch NSA ID token with nx-baas. Fails closed when the
// internal key is unset, when nx-baas rejects or bans the account, or on
// transport/decode failure.
func (c identityClient) Verify(ctx context.Context, token string) (*player, error) {
	if strings.TrimSpace(token) == "" {
		return nil, errTokenRejected
	}
	if c.nxInternalKey == "" || c.nxInternalURL == "" {
		return nil, errIdentityUnconfigured
	}
	hc := c.httpClient
	if hc == nil {
		hc = &http.Client{Timeout: 5 * time.Second}
	}
	body, err := json.Marshal(map[string]string{"id_token": token})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.nxInternalURL+"/internal/switch/identity", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Internal-Key", c.nxInternalKey)

	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("nx-baas identity: %w", err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusUnauthorized:
		return nil, fmt.Errorf("nx-baas: %s: %w", resp.Status, errTokenRejected)
	case http.StatusForbidden:
		return nil, fmt.Errorf("nx-baas: %s: %w", resp.Status, errAccountBanned)
	case http.StatusOK:
	default:
		return nil, fmt.Errorf("nx-baas identity: %s", resp.Status)
	}

	var p player
	if err := json.NewDecoder(resp.Body).Decode(&p); err != nil {
		return nil, fmt.Errorf("nx-baas identity decode: %w", err)
	}
	if p.BaasUserID == "" {
		return nil, fmt.Errorf("nx-baas identity: incomplete reply")
	}
	return &p, nil
}
