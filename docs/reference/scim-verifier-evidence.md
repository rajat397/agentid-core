# SCIM 2.0 lifecycle verifier evidence

**Status:** fourth implemented standards slice (partial stack — see LIMITATIONS), 2026-11-30.
**Scope:** public `agentid-core` SCIM User/PATCH lifecycle payload verification only. No live SCIM client, webhook receiver, control-plane sync, registry, or status mutation.

## Normative sources

- RFC 7643, "System for Cross-domain Identity Management: Core Schema", Sept 2015: https://www.rfc-editor.org/rfc/rfc7643.txt
- RFC 7644, "System for Cross-domain Identity Management: Protocol", Sept 2015: https://www.rfc-editor.org/rfc/rfc7644.txt
- Sections used: RFC 7643 §3, §3.1, §4.1; RFC 7644 §3.5.2.

## RED first

Command:

```bash
GOMODCACHE=/tmp/opencode/gomod GOPATH=/tmp/opencode/gopath \
  /home/rajat/sdk/go1.27.0/bin/go test ./internal/agentid -run 'TestVerifySCIM' -count=1
```

Observed build failure before implementation:

```text
undefined: VerifySCIMUserResource
undefined: VerifySCIMUserDeactivation
undefined: VerifySCIMDeactivationPatch
FAIL github.com/rajat397/agentid-core/internal/agentid [build failed]
```

## GREEN and coverage

```bash
GOMODCACHE=/tmp/opencode/gomod GOPATH=/tmp/opencode/gopath \
  /home/rajat/sdk/go1.27.0/bin/go test ./internal/agentid ./api -count=1
```

Targeted result:

```text
ok  github.com/rajat397/agentid-core/internal/agentid
ok  github.com/rajat397/agentid-core/api
```

New-file coverage:

```text
scim_verifier.go coverage: 93/93 = 100.0%
```

## Shipped behavior

- `SCIMUser`, `SCIMLifecycleIntent`, `VerifySCIMUserResource`, `VerifySCIMUserDeactivation`, and `VerifySCIMDeactivationPatch` in `internal/agentid/scim_verifier.go`, with public wrappers in `api/api.go`.
- Requires SCIM `schemas` array with the User or PatchOp URN as appropriate; rejects empty, malformed and duplicate schema lists.
- Validates User `userName`, `externalId`, `id`, `active` and `meta.resourceType`.
- Validates PATCH `Operations`, allowed `add`/`replace` deactivation, path `active`, and Boolean `false`.
- Emits only `deactivate`, a source label, and a pseudonymous `SubjectRef`; no raw PII.
- Does not mutate status or contact a SCIM provider.

## Negative tests

Coverage includes missing/empty/malformed/duplicate schemas, empty/non-string schema items, missing base schema, missing/empty userName, empty externalId, empty/non-string id, non-Boolean active, non-map meta, wrong resourceType, extension schemas, deactivation from full resource, wrong patch value, missing PatchOp schema, missing/non-array/empty Operations, malformed operation, unsupported path, missing path, remove op, multiple operations, and missing resource ID.

## File digests

```text
8a165e9f90359f0dd10b6ab588d3c9b2298c3854a616f1d90648170dfbcf4a99  internal/agentid/scim_verifier.go
ade11909ddb2e3535ce0afe13d1f440b17966c9e182c9d349351bb42be5eb223  internal/agentid/scim_verifier_test.go
1c77b96644c3c30d30ba7fed87f4f45bcef2343b6be990f2d4a6cdb6c21c3bac  api/api.go
c4042e3b2c4834fafab31fbfcca85cc182beed6d4fe5e2ac24f1a68f60827de7  api/scim_test.go
```

## Residual gaps

- No live SCIM HTTP client, webhook receiver, discovery, bulk operations, filters, or group lifecycle handling.
- PATCH support is intentionally narrow: one `active=false` `add`/`replace` operation with explicit path.
- Callers supply the PATCH resource ID; the verifier does not parse HTTP URLs.
- Adversarial review passed with no P0/P1.
