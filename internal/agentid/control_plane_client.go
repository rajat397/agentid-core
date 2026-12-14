package agentid

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"
)

// ControlPlaneClient is the gate-side half of the control plane
// (target-completion-design.md §4.2): it fetches signed mandate packs from
// an authority-distribution service, verifies them against a pinned signer
// key, caches with ETag, and enforces the max-age contract - last-good is
// served only inside maxAge; past it, a fetch failure is a policy-unavailable
// error and the gate must deny (D2). It never sends decisions or receipts.
type ControlPlaneClient struct {
	BaseURL string
	// TrustedPackSignerPEM is the pinned public key a pack must verify against.
	TrustedPackSignerPEM string
	HTTPClient           *http.Client
	MaxAge               time.Duration

	mu          sync.Mutex
	lastGood    *MandatePack
	lastFetched time.Time
	etag        string
	now         func() time.Time
}

// NewControlPlaneClient validates the endpoint (https unless loopback) and
// the pinned trust anchor.
func NewControlPlaneClient(baseURL, trustedPackSignerPEM string) (*ControlPlaneClient, error) {
	if baseURL == "" {
		return nil, errors.New("control plane: base URL is required")
	}
	if err := requireSecureSinkURL(baseURL, "control plane base URL"); err != nil {
		return nil, err
	}
	if trustedPackSignerPEM == "" {
		return nil, errors.New("control plane: a trusted pack signer key is required")
	}
	return &ControlPlaneClient{
		BaseURL:              baseURL,
		TrustedPackSignerPEM: trustedPackSignerPEM,
		HTTPClient:           noRedirectClient(10 * time.Second),
		MaxAge:               15 * time.Minute,
		now:                  dateTimeNow,
	}, nil
}

// Pack returns the current signed pack for agentID, refreshing when the
// cached copy is older than MaxAge. Errors (never a stale pack) past MaxAge.
func (c *ControlPlaneClient) Pack(ctx context.Context, agentID string) (MandatePack, error) {
	if agentID == "" {
		return MandatePack{}, errors.New("control plane: agent id is required")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if c.lastGood != nil && now.Sub(c.lastFetched) <= c.MaxAge {
		return *c.lastGood, nil
	}
	pack, err := c.fetch(ctx, agentID)
	if err != nil {
		if c.lastGood != nil && now.Sub(c.lastFetched) <= c.MaxAge {
			return *c.lastGood, nil // last-good inside the contract
		}
		return MandatePack{}, fmt.Errorf("control plane: policy unavailable: %w", err)
	}
	return pack, nil
}

// fetch does one conditional GET, verifies the signature, and updates the
// cache only on a valid pack (a bad pack never replaces last-good).
func (c *ControlPlaneClient) fetch(ctx context.Context, agentID string) (MandatePack, error) {
	endpoint := trimTrailingSlash(c.BaseURL) + "/v1/packs/" + url.PathEscape(agentID) + "/latest"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return MandatePack{}, err
	}
	if c.etag != "" {
		req.Header.Set("If-None-Match", c.etag)
	}
	client := c.HTTPClient
	if client == nil {
		client = noRedirectClient(10 * time.Second)
	}
	resp, err := client.Do(req)
	if err != nil {
		return MandatePack{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		if c.lastGood == nil {
			return MandatePack{}, errors.New("control plane: 304 without a cached pack")
		}
		c.lastFetched = c.now()
		return *c.lastGood, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return MandatePack{}, fmt.Errorf("control plane: HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil {
		return MandatePack{}, err
	}
	if len(data) > 1<<20 {
		return MandatePack{}, errors.New("control plane: pack response exceeds 1 MiB")
	}
	var pack MandatePack
	if err := decodeStrictJSON(data, &pack); err != nil {
		return MandatePack{}, fmt.Errorf("control plane: %w", err)
	}
	if err := VerifyMandatePack(pack, c.TrustedPackSignerPEM); err != nil {
		return MandatePack{}, fmt.Errorf("control plane: %w", err)
	}
	c.lastGood = &pack
	c.lastFetched = c.now()
	c.etag = resp.Header.Get("ETag")
	return pack, nil
}

// decodeStrictJSON rejects unknown fields: a control-plane pack is
// trust-bearing, so a misspelled or future field fails loudly.
func decodeStrictJSON(data []byte, value any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode(value)
}

func trimTrailingSlash(s string) string {
	for len(s) > 0 && s[len(s)-1] == '/' {
		s = s[:len(s)-1]
	}
	return s
}
