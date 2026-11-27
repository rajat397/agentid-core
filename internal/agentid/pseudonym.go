package agentid

import (
	"crypto/sha256"
	"encoding/hex"
)

func PseudonymousID(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return "subj_" + hex.EncodeToString(sum[:])[:16]
}
