# Iterations

## Pass 1 — verify state (read-only)
Read types.go/ledger.go/httpapi.go/anchor.go/profile.go/envelope.go/flow.go/pq.go + LIMITATIONS S2-04 + roadmap S2-04 + prior intent-work (s2-04-minimal, s2-04-full-migration) + git. Baseline `go test ./... -count=1` GREEN incl integration. `check-claims`+`check-limitations` GREEN. Confirmed CMS external TSA NOT verified offline. Confirmed pre-existing uncommitted changes + flow.go duplicate lines untouched.

## Pass 2 — TDD
RED: `go test -run TestVerifyChainRejects` → all FAIL (tampered id accepted; signature_alg mismatch accepted; clean-isolation accepted; empty accepted).
GREEN: implemented `checkReceiptID` + `VerifyChain` id + `signature_alg` checks + `VerifyHashes` id. `go test ./internal/agentid -run TestVerifyChainRejects` ok.

## Pass 3 — full + integration + gates
`go test ./... -count=1` GREEN; `go vet ./...` GREEN; `go test ./integration/...` GREEN; `check-claims.sh` + `check-limitations.sh` GREEN after honest LIMITATIONS update. No push.

## Measurement audit
- tests can fail (RED proven before GREEN). 
- clean-isolation test proves signature verifies yet explicit signature_alg check rejects. 
- baseline compared before/after. 
- not claiming full S2-04 / CMS / exactly-once. 
- pre-existing changes not attributed to me.

## Remaining caveats
CMS external TSA offline NO; schema-v2 items NO; S2-18/S2-03/S2-05 deps; NOT exactly-once; adversarial review not completed (no `task` tool; see PROGRAM-STATE / final).
