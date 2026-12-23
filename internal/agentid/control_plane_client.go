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

	mu    sync.Mutex
	cache map[string]cachedPack
	now   func() time.Time
}

// cachedPack is one agent's verified pack plus its cache metadata.
type cachedPack struct {
	pack        MandatePack
	fetchedAt   time.Time
	etag        string
	lastFailure time.Time
}

// minRefetchAfterFailure keeps a failing control plane from being hammered.
const minRefetchAfterFailure = 10 * time.Second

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
		cache:                map[string]cachedPack{},
		now:                  time.Now, // monotonic where available
	}, nil
}

// Pack returns the current signed pack for agentID, refreshing when that
// agent's cached copy is older than MaxAge. Errors (never a stale pack)
// past MaxAge. Cache and failure backoff are per agent.
func (c *ControlPlaneClient) Pack(ctx context.Context, agentID string) (MandatePack, error) {
	if agentID == "" {
		return MandatePack{}, errors.New("control plane: agent id is required")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cache == nil {
		c.cache = map[string]cachedPack{}
	}
	entry := c.cache[agentID]
	now := c.now()
	if entry.pack.SchemaVersion != 0 && c.fresh(entry.fetchedAt, now) {
		return clonePack(entry.pack), nil
	}
	if !entry.lastFailure.IsZero() && now.Sub(entry.lastFailure) < minRefetchAfterFailure {
		return MandatePack{}, errors.New("control plane: policy unavailable: recent fetch failure (retry backoff)")
	}
	pack, etag, notModified, err := c.fetch(ctx, agentID, entry.etag)
	if err != nil {
		entry.lastFailure = now
		c.cache[agentID] = entry
		if entry.pack.SchemaVersion != 0 && c.fresh(entry.fetchedAt, now) {
			return clonePack(entry.pack), nil // last-good inside the contract
		}
		return MandatePack{}, fmt.Errorf("control plane: policy unavailable: %w", err)
	}
	if notModified {
		if entry.pack.SchemaVersion == 0 {
			return MandatePack{}, errors.New("control plane: 304 without a cached pack")
		}
		entry.fetchedAt = c.now()
		entry.lastFailure = time.Time{}
		c.cache[agentID] = entry
		return clonePack(entry.pack), nil
	}
	c.cache[agentID] = cachedPack{pack: pack, fetchedAt: c.now(), etag: etag}
	return clonePack(pack), nil
}

// clonePack deep-copies a verified pack so callers cannot mutate the cache.
func clonePack(pack MandatePack) MandatePack {
	data, err := json.Marshal(pack)
	if err != nil {
		return pack
	}
	var out MandatePack
	if err := decodeStrictJSON(data, &out); err != nil {
		return pack
	}
	return out
}

// fetch does one conditional GET, verifies the signature and the agent
// binding, and reports whether the server answered 304.
func (c *ControlPlaneClient) fetch(ctx context.Context, agentID, etag string) (MandatePack, string, bool, error) {
	endpoint := trimTrailingSlash(c.BaseURL) + "/v1/packs/" + url.PathEscape(agentID) + "/latest"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return MandatePack{}, "", false, err
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	client := c.HTTPClient
	if client == nil {
		client = noRedirectClient(10 * time.Second)
	}
	resp, err := client.Do(req)
	if err != nil {
		return MandatePack{}, "", false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		return MandatePack{}, "", true, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return MandatePack{}, "", false, fmt.Errorf("control plane: HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil {
		return MandatePack{}, "", false, err
	}
	if len(data) > 1<<20 {
		return MandatePack{}, "", false, errors.New("control plane: pack response exceeds 1 MiB")
	}
	var pack MandatePack
	if err := decodeStrictJSON(data, &pack); err != nil {
		return MandatePack{}, "", false, fmt.Errorf("control plane: %w", err)
	}
	if err := VerifyMandatePack(pack, c.TrustedPackSignerPEM); err != nil {
		return MandatePack{}, "", false, fmt.Errorf("control plane: %w", err)
	}
	// The pack must be the requested agent's: a valid signature on
	// another agent's pack is not authority for this one.
	if bound := stringField(pack.Mandate, "agent_id"); bound != agentID {
		return MandatePack{}, "", false, fmt.Errorf("control plane: pack is bound to agent %q, not %q", bound, agentID)
	}
	return pack, resp.Header.Get("ETag"), false, nil
}

// decodeStrictJSON rejects unknown fields: a control-plane pack is
// trust-bearing, so a misspelled or future field fails loudly.
func decodeStrictJSON(data []byte, value any) error {
	if _, err := DecodeJSON(data); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	// UseNumber preserves integer tokens: canonical signing rejects
	// float64, so a pack must never round-trip through it.
	decoder.UseNumber()
	decoder.DisallowUnknownFields()
	return decoder.Decode(value)
}

func trimTrailingSlash(s string) string {
	for len(s) > 0 && s[len(s)-1] == '/' {
		s = s[:len(s)-1]
	}
	return s
}

// fresh reports whether a cached pack may still be served. MaxAge=0
// disables caching (every call refreshes).
func (c *ControlPlaneClient) fresh(fetchedAt, now time.Time) bool {
	return c.MaxAge > 0 && now.Sub(fetchedAt) <= c.MaxAge
}
