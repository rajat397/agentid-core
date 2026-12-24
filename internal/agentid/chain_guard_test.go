package agentid

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// buildChain creates a signed chain of hops that all carry the same
// constraints. hopOptions may customise each hop; the signer, the parent and
// the actor key pin of the next hop are always wired by the helper.
func buildChain(t *testing.T, hops int,
	hopOptions func(i int) DelegationOptions) ([]Delegation, []byte, []*DevSigner) {
	t.Helper()
	signers := make([]*DevSigner, hops)
	pubs := make([][]byte, hops)
	for i := 0; i < hops; i++ {
		signers[i], pubs[i] = newSigner(t, fmt.Sprintf("chain_hop%d", i))
	}
	subject := map[string]any{"type": "human", "id": "usr"}
	chain := make([]Delegation, 0, hops)
	for i := 0; i < hops; i++ {
		options := DelegationOptions{}
		if hopOptions != nil {
			options = hopOptions(i)
		}
		options.Signer = signers[i]
		options.NoPQ = true
		if i == 0 {
			options.Parent = nil
		} else {
			options.Parent = &chain[i-1]
		}
		if i+1 < hops {
			options.ActorPublicPEM = pubs[i+1]
		}
		hop, err := CreateDelegation(nil, subject, fmt.Sprintf("agent%d", i),
			testConstraints(), "2030-01-01T00:00:00Z", options)
		if err != nil {
			t.Fatalf("hop %d: %v", i+1, err)
		}
		chain = append(chain, hop)
	}
	return chain, pubs[0], signers
}

// resignHop replaces a hop's constraints (when non-nil) and re-signs the body
// with the hop's own key, so a tampered hop still verifies cryptographically.
func resignHop(t *testing.T, hop Delegation, signer Signer, constraints map[string]any) Delegation {
	t.Helper()
	if constraints != nil {
		hop.Constraints = constraints
	}
	signature, err := signer.Sign(hop.UnsignedBody())
	if err != nil {
		t.Fatal(err)
	}
	hop.Signature = signature
	return hop
}

// TestMiddleHopRevocationDeniesLeafWithReceipt is P2-R06: revoking a middle hop
// must invalidate the whole descendant chain at the next consequential call. A
// gate that checks only the leaf status allows and is caught here.
func TestMiddleHopRevocationDeniesLeafWithReceipt(t *testing.T) {
	statusSigner, _ := newSigner(t, "status_signer")
	now := int(time.Now().Unix())
	statuses := []int{StatusValid, StatusValid, StatusValid}
	chain, rootPub, signers := buildChain(t, 3, func(i int) DelegationOptions {
		idx := i
		return DelegationOptions{StatusIdx: &idx}
	})
	lookup := func() func(uri string, idx int) (int, error) {
		token, err := BuildStatusToken("https://example.invalid/status", statuses,
			statusSigner, now, now+600, 300, 1)
		if err != nil {
			t.Fatal(err)
		}
		keys := statusSigner.PublicKeys()
		return func(uri string, idx int) (int, error) {
			return CheckStatus(token, idx, keys, 300, now)
		}
	}
	run := func() (*Receipt, ValidationResult) {
		receipt, result, err := Act(&Ledger{}, chain, testAction(), ExampleProfile(), rootPub,
			ActOptions{Signer: signers[2], StatusLookup: lookup()})
		if err != nil {
			t.Fatal(err)
		}
		return receipt, result
	}
	if _, result := run(); result.Outcome != "valid" {
		t.Fatalf("live chain denied: %s", result.Reason)
	}
	statuses[1] = StatusRevoked // revoke the middle hop only
	receipt, result := run()
	if result.Outcome == "valid" {
		t.Fatal("a gate that checks only the leaf status allowed a revoked middle hop")
	}
	if !strings.Contains(result.Reason, ChainErrRevoked) || !strings.Contains(result.Reason, "hop 2") {
		t.Fatalf("reason does not name the revoked hop: %s", result.Reason)
	}
	if receipt == nil {
		t.Fatal("denial minted no receipt")
	}
	if reason := stringValue(receipt.Decision["reason"]); !strings.Contains(reason, ChainErrRevoked) {
		t.Fatalf("receipt does not carry the denial: %v", receipt.Decision)
	}
}

// TestExpiredIntermediateHopDenies is P2-R06 for time: an intermediate hop that
// is past (or has no) expiry invalidates the descendant chain even when the
// leaf itself is still live.
func TestExpiredIntermediateHopDenies(t *testing.T) {
	t.Run("past expiry", func(t *testing.T) {
		chain, rootPub, signers := buildChain(t, 2, nil)
		expired := chain[0]
		expired.ExpiresAt = "2020-01-01T00:00:00Z"
		chain[0] = resignHop(t, expired, signers[0], nil)
		result := Validate(chain, testAction(), ExampleProfile(), rootPub, ValidationOptions{})
		if result.Outcome == "valid" {
			t.Fatal("expired intermediate hop allowed")
		}
		if !strings.Contains(result.Reason, ChainErrExpired) || !strings.Contains(result.Reason, "hop 1") {
			t.Fatalf("reason does not name the expired hop: %s", result.Reason)
		}
	})
	t.Run("missing expiry", func(t *testing.T) {
		chain, rootPub, signers := buildChain(t, 2, nil)
		missing := chain[0]
		missing.ExpiresAt = ""
		chain[0] = resignHop(t, missing, signers[0], nil)
		result := Validate(chain, testAction(), ExampleProfile(), rootPub, ValidationOptions{})
		if result.Outcome == "valid" {
			t.Fatal("intermediate hop without an expiry allowed")
		}
		if !strings.Contains(result.Reason, ChainErrExpired) {
			t.Fatalf("reason does not report the expiry: %s", result.Reason)
		}
	})
}

// TestStatusUnavailableDenies is P2-R06's fail-closed half: no lookup, a
// lookup error and a token past max_status_age all deny (AT-E009); a cached
// token inside max-age is used.
func TestStatusUnavailableDenies(t *testing.T) {
	chain, rootPub, _ := buildChain(t, 2, func(i int) DelegationOptions {
		idx := i
		return DelegationOptions{StatusIdx: &idx}
	})
	noLookup := Validate(chain, testAction(), ExampleProfile(), rootPub, ValidationOptions{})
	if noLookup.Outcome == "valid" || !strings.Contains(noLookup.Reason, ChainErrStatusUnavailable) {
		t.Fatalf("missing lookup did not deny with %s: %s", ChainErrStatusUnavailable, noLookup.Reason)
	}
	broken := Validate(chain, testAction(), ExampleProfile(), rootPub,
		ValidationOptions{StatusLookup: func(uri string, idx int) (int, error) {
			return 0, fmt.Errorf("status endpoint unreachable")
		}})
	if broken.Outcome == "valid" || !strings.Contains(broken.Reason, ChainErrStatusUnavailable) ||
		!strings.Contains(broken.Reason, "unreachable") {
		t.Fatalf("lookup error did not deny with its cause: %s", broken.Reason)
	}

	statusSigner, _ := newSigner(t, "status_age")
	issued := int(time.Now().Unix())
	token, err := BuildStatusToken("https://example.invalid/status", []int{StatusValid, StatusValid},
		statusSigner, issued, issued+3600, 300, 1)
	if err != nil {
		t.Fatal(err)
	}
	keys := statusSigner.PublicKeys()
	if status, err := CheckStatus(token, 0, keys, 300, issued+100); err != nil || status != StatusValid {
		t.Fatalf("cached status inside max-age not used: %d %v", status, err)
	}
	if _, err := CheckStatus(token, 0, keys, 300, issued+301); err == nil {
		t.Fatal("status past max-age was accepted")
	}
	lookupAt := func(now int) func(uri string, idx int) (int, error) {
		return func(uri string, idx int) (int, error) {
			return CheckStatus(token, idx, keys, 300, now)
		}
	}
	if fresh := Validate(chain, testAction(), ExampleProfile(), rootPub,
		ValidationOptions{StatusLookup: lookupAt(issued + 100)}); fresh.Outcome != "valid" {
		t.Fatalf("cached status inside max-age denied: %s", fresh.Reason)
	}
	stale := Validate(chain, testAction(), ExampleProfile(), rootPub,
		ValidationOptions{StatusLookup: lookupAt(issued + 301)})
	if stale.Outcome == "valid" || !strings.Contains(stale.Reason, ChainErrStatusUnavailable) {
		t.Fatalf("stale status did not deny with %s: %s", ChainErrStatusUnavailable, stale.Reason)
	}
}

// TestChainGraphProblems covers the parent-graph checker directly: malformed
// input is classified and the walk terminates on a cycle instead of looping.
func TestChainGraphProblems(t *testing.T) {
	hop := func(id, parent string) Delegation {
		return Delegation{ID: id, ParentDelegationID: parent}
	}
	cases := []struct {
		name    string
		chain   []Delegation
		want    string
		problem bool
	}{
		{"healthy chain", []Delegation{hop("a", ""), hop("b", "a"), hop("c", "b")}, "", false},
		{"truncated chain", []Delegation{hop("c", "b")}, "", false},
		{"self parent", []Delegation{hop("a", "a")}, ChainErrParentCycle, true},
		{"three hop cycle", []Delegation{hop("a", "c"), hop("b", "a"), hop("c", "b")}, ChainErrParentCycle, true},
		{"duplicate hop", []Delegation{hop("a", ""), hop("a", "")}, ChainErrParentCycle, true},
		{"missing parent", []Delegation{hop("a", ""), hop("b", "x")}, ChainErrMissingParent, true},
		{"empty parent", []Delegation{hop("a", ""), hop("b", "")}, ChainErrMissingParent, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			problems := chainGraphProblems(tc.chain)
			if !tc.problem {
				if len(problems) > 0 {
					t.Fatalf("healthy graph reported: %v", problems)
				}
				return
			}
			if len(problems) == 0 {
				t.Fatal("graph problem not reported")
			}
			if joined := strings.Join(problems, "; "); !strings.Contains(joined, tc.want) {
				t.Fatalf("problems %q do not name %s", joined, tc.want)
			}
		})
	}
}

// TestCreateDelegationRejectsParentGraphCycle is P2-R08 at issuance: a
// self-parent and a DAG that reconverges to an ancestor are both refused, and
// the depth cap stays a second independent bound.
func TestCreateDelegationRejectsParentGraphCycle(t *testing.T) {
	signer, _ := newSigner(t, "cycle_issuer")
	subject := map[string]any{"type": "human", "id": "usr"}
	create := func(parent *Delegation, ancestors []Delegation) (Delegation, error) {
		return CreateDelegation(nil, subject, "agent", testConstraints(),
			"2030-01-01T00:00:00Z", DelegationOptions{
				Signer: signer, NoPQ: true, Parent: parent, Ancestors: ancestors,
			})
	}
	root, err := create(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	mid, err := create(&root, nil)
	if err != nil {
		t.Fatal(err)
	}
	hop, err := create(&mid, []Delegation{root})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("self-parent", func(t *testing.T) {
		corrupt := mid
		corrupt.ParentDelegationID = corrupt.ID
		if _, err := create(&corrupt, []Delegation{root}); err == nil ||
			!strings.Contains(err.Error(), ChainErrParentCycle) {
			t.Fatalf("self-parent accepted: %v", err)
		}
	})
	t.Run("reconverging DAG", func(t *testing.T) {
		// The hop names root as parent while the presented chain says its
		// parent is mid: root is reachable twice, which counts as a cycle.
		reconverged := hop
		reconverged.ParentDelegationID = root.ID
		if _, err := create(&reconverged, []Delegation{root, mid}); err == nil ||
			!strings.Contains(err.Error(), ChainErrParentCycle) {
			t.Fatalf("reconverging DAG accepted: %v", err)
		}
	})
}

// TestParentGraphCycleDeniedAtUse is P2-R08 at use time: a cycle in the
// presented parent graph denies even when every signature is intact.
func TestParentGraphCycleDeniedAtUse(t *testing.T) {
	chain, rootPub, signers := buildChain(t, 2, nil)
	cyclic := chain[0]
	cyclic.ParentDelegationID = chain[1].ID
	chain[0] = resignHop(t, cyclic, signers[0], nil)
	result := Validate(chain, testAction(), ExampleProfile(), rootPub, ValidationOptions{})
	if result.Outcome == "valid" {
		t.Fatal("cyclic parent graph allowed at use")
	}
	if !strings.Contains(result.Reason, ChainErrParentCycle) {
		t.Fatalf("reason does not report the cycle: %s", result.Reason)
	}
}

// TestDepthCapIsASecondBoundAtUse is P2-R08's second bound at use time: the
// presented length and each hop's claimed depth are both capped.
func TestDepthCapIsASecondBoundAtUse(t *testing.T) {
	chain, rootPub, _ := buildChain(t, 3, nil)
	shallow := ExampleProfile()
	shallow.MaxChainLength = 2
	if result := Validate(chain, testAction(), shallow, rootPub, ValidationOptions{}); result.Outcome == "valid" ||
		!strings.Contains(result.Reason, ChainErrDepth) {
		t.Fatalf("over-long chain not denied with %s: %s", ChainErrDepth, result.Reason)
	}
	deep, deepPub, deepSigners := buildChain(t, 1, nil)
	over := deep[0]
	over.ChainDepth = ExampleProfile().MaxChainLength + 1
	deep[0] = resignHop(t, over, deepSigners[0], nil)
	if result := Validate(deep, testAction(), ExampleProfile(), deepPub, ValidationOptions{}); result.Outcome == "valid" ||
		!strings.Contains(result.Reason, ChainErrDepth) {
		t.Fatalf("hop past the depth cap not denied with %s: %s", ChainErrDepth, result.Reason)
	}
}

// TestReSignedWidenedHopDeniedAtUse is P2-R09's adversarial vector: every hop
// signature verifies (the attacker holds the hop key the parent pins) but one
// hop exceeds an ancestor constraint, so the use-time recheck denies AT-E001.
func TestReSignedWidenedHopDeniedAtUse(t *testing.T) {
	rootSigner, rootPub := newSigner(t, "r09_root")
	childSigner, childPub := newSigner(t, "r09_child")
	subject := map[string]any{"type": "human", "id": "usr"}
	permissions := []any{map[string]any{"action": "support.ticket.resolve", "system": "zendesk"}}
	rootConstraints := map[string]any{
		"permissions": permissions,
		"predicates":  []any{map[string]any{"type": "max", "path": "/attributes/count", "value": "50"}},
	}
	root, err := CreateDelegation(nil, subject, "agent", rootConstraints,
		"2030-01-01T00:00:00Z", DelegationOptions{Signer: rootSigner, NoPQ: true, ActorPublicPEM: childPub})
	if err != nil {
		t.Fatal(err)
	}
	child, err := CreateDelegation(nil, subject, "worker", rootConstraints,
		"2030-01-01T00:00:00Z", DelegationOptions{Signer: childSigner, NoPQ: true, Parent: &root})
	if err != nil {
		t.Fatal(err)
	}
	withPredicate := func(value, unit string) map[string]any {
		predicate := map[string]any{"type": "max", "path": "/attributes/count", "value": value}
		if unit != "" {
			predicate["unit"] = unit
		}
		return map[string]any{
			"permissions": permissions,
			"predicates":  []any{predicate},
		}
	}
	if result := Validate([]Delegation{root, child}, testAction(), ExampleProfile(), rootPub,
		ValidationOptions{}); result.Outcome != "valid" {
		t.Fatalf("baseline chain invalid: %s", result.Reason)
	}
	narrower := resignHop(t, child, childSigner, withPredicate("10", ""))
	if result := Validate([]Delegation{root, narrower}, testAction(), ExampleProfile(), rootPub,
		ValidationOptions{}); result.Outcome != "valid" {
		t.Fatalf("re-signed narrower hop rejected: %s", result.Reason)
	}
	widened := resignHop(t, child, childSigner, withPredicate("500", ""))
	result := Validate([]Delegation{root, widened}, testAction(), ExampleProfile(), rootPub,
		ValidationOptions{})
	if result.Outcome == "valid" {
		t.Fatal("re-signed widened hop allowed at use")
	}
	if !strings.Contains(result.Reason, ChainErrAttenuation) {
		t.Fatalf("widened hop not denied as %s: %s", ChainErrAttenuation, result.Reason)
	}
	mismatched := resignHop(t, child, childSigner, withPredicate("5", "EUR"))
	if result := Validate([]Delegation{root, mismatched}, testAction(), ExampleProfile(), rootPub,
		ValidationOptions{}); result.Outcome != "indeterminate" ||
		!strings.Contains(result.Reason, ChainErrIndeterminate) {
		t.Fatalf("unit mismatch not indeterminate with %s: %s %s",
			ChainErrIndeterminate, result.Outcome, result.Reason)
	}
}

// TestChainDenialCodesAreReachable pins the taxonomy rows this slice owns: each
// code is produced by an executed path, not merely documented.
func TestChainDenialCodesAreReachable(t *testing.T) {
	signer, pub := newSigner(t, "taxonomy")
	subject := map[string]any{"type": "human", "id": "usr"}
	constraints := map[string]any{
		"permissions": []any{map[string]any{"action": "support.ticket.resolve", "system": "zendesk"}},
		"predicates":  []any{map[string]any{"type": "sum_max", "path": "/attributes/count", "max": "10"}},
	}
	delegation, err := CreateDelegation(nil, subject, "agent", constraints,
		"2030-01-01T00:00:00Z", DelegationOptions{Signer: signer, NoPQ: true})
	if err != nil {
		t.Fatal(err)
	}
	action := testAction()
	action["count"] = 20
	result := Validate([]Delegation{delegation}, action, ExampleProfile(), pub, ValidationOptions{})
	if result.Outcome == "valid" || !strings.Contains(result.Reason, ChainErrBudget) {
		t.Fatalf("over-budget request not denied with %s: %s", ChainErrBudget, result.Reason)
	}
}
