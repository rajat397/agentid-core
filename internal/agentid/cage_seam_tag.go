//go:build cageprobefail

package agentid

// Probe-fail seam (§20.8): enabled ONLY in builds with the
// cageprobefail tag (test builds). Release builds use
// cage_seam_notag.go (const false) and ignore the env entirely.
const cageProbeFailSeamEnabled = true
