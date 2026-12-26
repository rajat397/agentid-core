# NGAC-style policy graph verifier evidence

**Status:** fifth implemented standards slice (partial stack — see LIMITATIONS), 2026-11-30.
**Scope:** public `agentid-core` NGAC-style policy graph verification only. This is **not ANSI/INCITS 499-2013 conformance**. Obligations, EPP/PIP/RAP, process nodes, administrative rights and multi-policy-class nuance are deferred.

## Basis

- NIST IR 7987r1, "Policy Machine: Features, Architecture, and Specification": https://nvlpubs.nist.gov/nistpubs/ir/2015/nist.ir.7987r1.pdf
- Firecrawl copy: `.firecrawl/ngac-nistir-7987r1.md` §1.2 lines 324-327 (Policy Machine basis for NGAC), §3.3.1 lines 1113-1124 (associations), §3 privilege derivation lines 1249-1254, §prohibitions lines 1399-1406.
- NIST NGAC resource page: https://pages.nist.gov/blossom/pages/resources/ngac/index.html
- ANSI/INCITS 499-2013 remains paywalled and unread.

## RED first

Command:

```bash
GOMODCACHE=/tmp/opencode/gomod GOPATH=/tmp/opencode/gopath \
  /home/rajat/sdk/go1.27.0/bin/go test ./internal/agentid -run 'NGAC' -count=1
```

Observed build failure before implementation:

```text
undefined: VerifyNGACPolicyGraph
undefined: EvaluateNGACRequest
undefined: NGACRequest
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
ngac.go coverage: 158/180 = 87.8%
```

## Shipped behavior

- `NGACGraph`, `NGACRequest`, `VerifyNGACPolicyGraph`, and `EvaluateNGACRequest` in `internal/agentid/ngac.go`, with public wrappers in `api/api.go`.
- Graph validation accepts `user`, `user_attribute`, `object_attribute`, `object`, `policy_class`; requires exactly one policy class; rejects dangling edges, ill-typed assignment endpoints, assignment cycles and any element without a path to the policy class.
- Privilege derivation follows NIST IR 7987r1 lines 1249-1254: user reaches association user attribute via one-or-more assignments; object reaches target via zero-or-more assignments; right is in association rights.
- Prohibitions negate matching privileges and dominate, matching lines 1399-1406 and our deny-overrides posture.
- Evaluation returns the existing `Decision` shape with valid/invalid outcome, reason and evaluated trace.
- No obligations, EPP/PIP/RAP, process nodes, administrative rights, discovery, network calls or new dependencies.

## Negative tests

Coverage includes missing nodes, unknown node type, zero/two policy classes, dangling assignment, ill-typed assignment endpoints, assignment cycle, no path to policy class, invalid association, empty rights, unknown actor, implicit deny, and prohibition dominance.

## File digests

```text
b7150e72c7f007c06e2ed0b4a479e9bc2bf15dfc8d8d14e7b1fb5a217236bacf  internal/agentid/ngac.go
378bd4852a85d6a034a4b07f871a1ba5a101d827ce8808f1e7c0ae68f26e7d9f  internal/agentid/ngac_test.go
54fc364aff68a1497b751987cbbb094e3c030208a26014297faae123cfbdab60  api/api.go
f6800db2ae948338aa8822f00bf9491f6bf9f653018484de9a6e2e4197552115  api/ngac_test.go
```

## Residual gaps

- No ANSI/INCITS 499-2013 conformance claim.
- No obligations, EPP/PIP/RAP, process nodes, administrative rights, or multi-policy-class nuance.
- Adversarial review passed with no P0/P1.
