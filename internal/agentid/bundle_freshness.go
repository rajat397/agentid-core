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

// revocationBound is the declared worst-case revocation bound (P4-R03):
// bundle TTL + status max-age + clock skew. A non-positive bundle TTL returns
// 0, the unbounded/undeclared sentinel: when the bundle cache has no bound,
// no finite total bound may be claimed (the individual status components still
// bind, but the sum is not finite). Push may shorten the effective bound; pull
// is the floor. Each component is also enforced individually at the gate
// (bundle TTL per call, live status max-age per call), so no cache can extend
// a revocation past the sum when every component is declared.
func revocationBound(bundleTTL time.Duration, profile Profile) time.Duration {
	if bundleTTL <= 0 {
		return 0
	}
	bound := bundleTTL
	if profile.MaxStatusAge > 0 {
		bound += time.Duration(profile.MaxStatusAge) * time.Second
	}
	if profile.MaxClockSkew > 0 {
		bound += time.Duration(profile.MaxClockSkew) * time.Second
	}
	return bound
}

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
