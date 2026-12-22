package agentid

// mandateAtOrAboveFloor implements the P1 floor rule: a bundle is at or above
// the floor when its version is higher, or equal with the exact pinned digest.
// Digests are never ordered against each other.
func mandateAtOrAboveFloor(version int, digest string, floorVersion int, floorDigest string) bool {
	if floorVersion == 0 && floorDigest == "" {
		return true
	}
	if version != floorVersion {
		return version > floorVersion
	}
	return digest == floorDigest
}
