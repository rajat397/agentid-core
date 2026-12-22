package agentid

import "fmt"

// checkLineagePresent refuses a deployment that names a signed bundle but
// records no projection lineage (P1-R09): without the mandate version, digest
// and provenance index the gate cannot tie the authority it serves to the
// signed mandate. A stale or missing lineage never serves.
func checkLineagePresent(version int, digest string, index ProvenanceIndex) error {
	if version == 0 || digest == "" || len(index) == 0 {
		return fmt.Errorf("deployment lineage is missing: mandate_version, mandate_digest and provenance_index are required with a signed bundle (P1-R09)")
	}
	return nil
}

// checkLineageAgainstBundle refuses a stale projection or a signed mandate
// below the configured floor (P1-R09, P1-R06). The lineage must be exactly the
// signed one - a projection that drifted from its mandate is not the authority
// the operator pinned - and the floor is applied to the signed mandate, never
// to the unsigned copy in the config. Digests are never ordered against each
// other (P1 §3).
func checkLineageAgainstBundle(version int, digest string, index ProvenanceIndex, floorVersion int, floorDigest string, policy BundlePolicy) error {
	if version != policy.MandateVersion || digest != policy.MandateDigest {
		return fmt.Errorf("deployment lineage is stale: config names mandate %d/%q, signed bundle names %d/%q (MD-E010)",
			version, digest, policy.MandateVersion, policy.MandateDigest)
	}
	if !equalProvenanceValues(index, policy.ProvenanceIndex) {
		return fmt.Errorf("deployment lineage provenance_index does not match the signed bundle (MD-E010)")
	}
	if !mandateAtOrAboveFloor(policy.MandateVersion, policy.MandateDigest, floorVersion, floorDigest) {
		return fmt.Errorf("signed mandate %d/%q is below the configured floor %d/%q (MD-E005)",
			policy.MandateVersion, policy.MandateDigest, floorVersion, floorDigest)
	}
	return nil
}

// equalProvenanceValues compares a typed lineage index with the decoded JSON
// form carried by the signed bundle policy.
func equalProvenanceValues(a ProvenanceIndex, b map[string]any) bool {
	if len(a) != len(b) {
		return false
	}
	for key, value := range a {
		other, ok := b[key]
		if !ok || other != value {
			return false
		}
	}
	return true
}
