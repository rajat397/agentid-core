package agentid

import (
	"encoding/json"
	"fmt"
	"strconv"
)

// intField reads an integer field from a decoded JSON object. The strict
// decoder yields json.Number; in-memory policy bodies hold plain ints.
func intField(m map[string]any, key string) (int, error) {
	switch v := m[key].(type) {
	case nil:
		return 0, nil
	case int:
		return v, nil
	case json.Number:
		n, err := strconv.Atoi(v.String())
		if err != nil {
			return 0, fmt.Errorf("%s must be an integer, got %q", key, v)
		}
		return n, nil
	default:
		return 0, fmt.Errorf("%s must be an integer", key)
	}
}

// checkMandateVersionChain enforces P1-R08 at the load gate: a mandate version
// is only accepted when it forms a chain. Version 1 carries no predecessor; a
// later version must have both a signed prev_version_hash and the operator's
// expected predecessor digest (mandate_prev_digest), and the two must agree.
// The gate holds the compiled bundle, not the predecessor mandate, so the
// expected digest is the operator's pin - it is what "verifies against its
// predecessor" means at this point of the path.
func checkMandateVersionChain(version int, prevDigest, expectedPrevDigest string) error {
	if version < 1 {
		return fmt.Errorf("mandate version chain: the signed bundle records no mandate version")
	}
	if version == 1 {
		if prevDigest != "" || expectedPrevDigest != "" {
			return fmt.Errorf("mandate version chain: version 1 must not carry a predecessor")
		}
		return nil
	}
	if expectedPrevDigest == "" {
		return fmt.Errorf("mandate version chain: version %d requires the predecessor digest (mandate_prev_digest) to verify the chain", version)
	}
	if prevDigest == "" {
		return fmt.Errorf("mandate version chain: version %d has no prev_version_hash in the signed bundle", version)
	}
	if expectedPrevDigest != prevDigest {
		return fmt.Errorf("mandate version chain: configured predecessor %q does not match the signed prev_version_hash %q (MD-E009)", expectedPrevDigest, prevDigest)
	}
	return nil
}
