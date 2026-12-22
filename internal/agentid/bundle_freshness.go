package agentid

import (
	"errors"
	"fmt"
	"time"
)

// DefaultBundleTTL bounds how long a gate keeps enforcing a compiled bundle
// without refreshing it. Refresh today is recompile + restart, so the default
// is deliberately generous (7 days); shorten it once a reload path exists.
const DefaultBundleTTL = 168 * time.Hour

// bundleExpired reports whether a bundle issued at issued is stale at now.
// A zero issue time (legacy config) or a zero TTL disables the check.
func bundleExpired(now, issued time.Time, ttl time.Duration) bool {
	return ttl > 0 && !issued.IsZero() && now.After(issued.Add(ttl))
}

// parseBundleWindow parses the optional freshness fields of the gate config.
// An empty issued_at disables the check; an empty TTL takes the default.
func parseBundleWindow(issuedAt, ttl string) (time.Time, time.Duration, error) {
	if issuedAt == "" {
		return time.Time{}, 0, nil
	}
	issued, err := time.Parse(time.RFC3339, issuedAt)
	if err != nil {
		return time.Time{}, 0, fmt.Errorf("bundle_issued_at: %w", err)
	}
	d := DefaultBundleTTL
	if ttl != "" {
		d, err = time.ParseDuration(ttl)
		if err != nil {
			return time.Time{}, 0, fmt.Errorf("bundle_ttl: %w", err)
		}
	}
	if d <= 0 {
		return time.Time{}, 0, errors.New("bundle_ttl must be positive")
	}
	return issued, d, nil
}
