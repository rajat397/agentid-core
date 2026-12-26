# Coverage evidence artifacts (P8 G3/G4)

`agentid doctor coverage` grades G3/G4 only from real evidence artifact
files. The file content is validated semantically before digesting; the
digest is bound into the report (`egress_evidence_digest` /
`os_conf_evidence_digest`, covered by `evidence_digest`).

## G3 egress evidence (`--egress-evidence-file`)

JSON artifact:

```json
{
  "kind": "egress-allowlist",
  "broker_only": true,
  "allows_direct_downstream": false,
  "direct_paths": []
}
```

Validation (`ValidateEgressEvidenceContent`): kind must be
`egress-allowlist`, `broker_only` must be true, and no direct downstream
path may be declared (`allows_direct_downstream` false, `direct_paths`
empty). Anything else is rejected before grading.

## G4 OS confinement evidence (`--os-evidence-file`)

JSON artifact:

```json
{
  "kind": "os-confinement",
  "separate_user": true,
  "network_restricted": true
}
```

Validation (`ValidateOSConfEvidenceContent`): kind must be
`os-confinement`, `separate_user` and `network_restricted` must both be
true.

Artifact *production* (running the allowlist/confinement and exporting
these facts) is deployment evidence (DEFERRED D-15); the formats above
are the contract doctor enforces.
