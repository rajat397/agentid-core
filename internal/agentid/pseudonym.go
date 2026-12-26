package agentid

import (
	"crypto/sha256"
	"encoding/hex"
)

// PseudonymousID is an unsalted SHA-256 pseudonym: enumerable subject
// IDs are dictionary-reversible, so this is pseudonymity, not anonymity.
func PseudonymousID(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return "subj_" + hex.EncodeToString(sum[:])[:16]
}
