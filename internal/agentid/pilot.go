package agentid

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

// Pilot evidence format (R10 slice a): a bundle a real deployment
// (external, never manufactured in-repo) produces and a reviewer
// checks without trusting the producer. Denominators are the spine:
// every artifact carries {n, hosts, kind} and the manifest-level
// EvidenceKind must agree with every artifact denominator — a
// synthetic artifact in a production-labelled bundle fails closed.

const PilotEvidenceSchemaV1 = "agentid-pilot-evidence/v1"

type PilotWindow struct {
	From string `json:"from"`
	To   string `json:"to"`
}

type PilotDenominator struct {
	N     int    `json:"n"`
	Hosts int    `json:"hosts"`
	Kind  string `json:"kind"` // synthetic | production
}

type PilotArtifact struct {
	Kind        string           `json:"kind"`
	Path        string           `json:"path"`
	SHA256      string           `json:"sha256"`
	Denominator PilotDenominator `json:"denominator"`
}

type PilotClaim struct {
	Text            string   `json:"text"`
	ArtifactDigests []string `json:"artifact_digests"`
}

type PilotEvidenceManifest struct {
	SchemaVersion   string          `json:"schema_version"`
	BinaryVersion   string          `json:"binary_version"`
	BinaryDigest    string          `json:"binary_digest"`
	ConfigDigest    string          `json:"config_digest"`
	DeploymentShape string          `json:"deployment_shape"`
	Hosts           int             `json:"hosts"`
	EvidenceKind    string          `json:"evidence_kind"` // synthetic | production
	Window          PilotWindow     `json:"window"`
	Artifacts       []PilotArtifact `json:"artifacts"`
	Claims          []PilotClaim    `json:"claims,omitempty"`
}

type PilotVerdict struct {
	Valid            bool     `json:"valid"`
	Synthetic        bool     `json:"synthetic"`
	EvidenceKind     string   `json:"evidence_kind,omitempty"`
	ArtifactsChecked int      `json:"artifacts_checked"`
	Errors           []string `json:"errors,omitempty"`
}

// CheckPilotBundle validates a pilot evidence bundle directory:
// manifest schema, digest shapes, artifact file digests, denominator
// presence, label/denominator agreement, window sanity, and claim
// digest references. A synthetic-labelled bundle passes format checks
// and is reported synthetic — never as production evidence.
func CheckPilotBundle(dir string) PilotVerdict {
	verdict := PilotVerdict{}
	fail := func(format string, args ...any) {
		verdict.Errors = append(verdict.Errors, fmt.Sprintf(format, args...))
	}
	data, err := readBoundedFile(filepath.Join(dir, "manifest.json"), maxBundleBytes)
	if err != nil {
		verdict.Errors = append(verdict.Errors, fmt.Sprintf("manifest.json: %v", err))
		return verdict
	}
	var manifest PilotEvidenceManifest
	if err := DecodeJSONInto(data, &manifest); err != nil {
		verdict.Errors = append(verdict.Errors, fmt.Sprintf("manifest.json parse: %v", err))
		return verdict
	}
	verdict.EvidenceKind = manifest.EvidenceKind
	if manifest.SchemaVersion != PilotEvidenceSchemaV1 {
		fail("schema_version %q, want %s", manifest.SchemaVersion, PilotEvidenceSchemaV1)
	}
	if !validEvidenceDigest(manifest.BinaryDigest) {
		fail("binary_digest is not a sha256 evidence digest")
	}
	if !validEvidenceDigest(manifest.ConfigDigest) {
		fail("config_digest is not a sha256 evidence digest")
	}
	if manifest.Hosts <= 0 {
		fail("hosts must be positive, got %d", manifest.Hosts)
	}
	if manifest.BinaryVersion == "" {
		fail("binary_version is required")
	}
	if manifest.DeploymentShape == "" {
		fail("deployment_shape is required")
	}
	if manifest.EvidenceKind != "synthetic" && manifest.EvidenceKind != "production" {
		fail("evidence_kind %q must be synthetic or production", manifest.EvidenceKind)
	}
	from, fromErr := time.Parse(time.RFC3339, manifest.Window.From)
	to, toErr := time.Parse(time.RFC3339, manifest.Window.To)
	if fromErr != nil || toErr != nil {
		fail("window dates must be RFC3339 (from=%q to=%q)", manifest.Window.From, manifest.Window.To)
	} else if to.Before(from) {
		fail("window to %s is before from %s", manifest.Window.To, manifest.Window.From)
	}
	if len(manifest.Artifacts) == 0 {
		fail("bundle carries no artifacts")
	}
	artifactDigests := map[string]bool{}
	anySynthetic := false
	for i, artifact := range manifest.Artifacts {
		prefix := fmt.Sprintf("artifacts[%d]", i)
		if !validEvidenceDigest(artifact.SHA256) {
			fail("%s sha256 is not a sha256 evidence digest", prefix)
			continue
		}
		artifactDigests[artifact.SHA256] = true
		artifactPath, pathErr := pilotArtifactPath(dir, artifact.Path)
		if pathErr != nil {
			fail("%s %v", prefix, pathErr)
			continue
		}
		content, err := readBoundedFile(artifactPath, maxBundleBytes)
		if err != nil {
			fail("%s %s: %v", prefix, artifact.Path, err)
			continue
		}
		if "sha256:"+DigestSHA256(content) != artifact.SHA256 {
			fail("%s %s digest mismatch (tampered or stale)", prefix, artifact.Path)
			continue
		}
		verdict.ArtifactsChecked++
		d := artifact.Denominator
		if d.N <= 0 || d.Hosts <= 0 || (d.Kind != "synthetic" && d.Kind != "production") {
			fail("%s denominator incomplete (n=%d hosts=%d kind=%q)", prefix, d.N, d.Hosts, d.Kind)
			continue
		}
		if d.Kind == "synthetic" {
			anySynthetic = true
		}
		if manifest.EvidenceKind != "" && d.Kind != manifest.EvidenceKind {
			fail("%s denominator kind %q disagrees with manifest evidence_kind %q", prefix, d.Kind, manifest.EvidenceKind)
		}
	}
	for i, claim := range manifest.Claims {
		for _, digest := range claim.ArtifactDigests {
			if !artifactDigests[digest] {
				fail("claims[%d] references unknown artifact digest %s", i, digest)
			}
		}
	}
	verdict.Synthetic = anySynthetic || manifest.EvidenceKind == "synthetic"
	verdict.Valid = len(verdict.Errors) == 0
	return verdict
}

// pilotArtifactPath confines artifact paths to the bundle directory
// (producer-supplied bundles are untrusted input to the checker).
func pilotArtifactPath(dir, artifactPath string) (string, error) {
	if artifactPath == "" || filepath.IsAbs(artifactPath) || strings.Contains(artifactPath, "\\") {
		return "", fmt.Errorf("artifact path %q must be a relative in-bundle path", artifactPath)
	}
	joined := filepath.Join(dir, artifactPath)
	rel, err := filepath.Rel(filepath.Clean(dir), joined)
	if err != nil {
		return "", fmt.Errorf("artifact path %q: %w", artifactPath, err)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("artifact path %q escapes the bundle", artifactPath)
	}
	// Symlink containment: resolve the bundle and target (when the
	// target exists) and require the target inside the bundle.
	resolvedDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", fmt.Errorf("artifact path %q: %w", artifactPath, err)
	}
	if resolved, err := filepath.EvalSymlinks(joined); err == nil {
		relResolved, rerr := filepath.Rel(resolvedDir, resolved)
		if rerr != nil || relResolved == ".." || strings.HasPrefix(relResolved, ".."+string(filepath.Separator)) {
			return "", fmt.Errorf("artifact path %q escapes the bundle via symlink", artifactPath)
		}
		return resolved, nil
	}
	return joined, nil
}
