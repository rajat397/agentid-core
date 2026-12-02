package agentid

import "testing"

func TestVersionDriftHardFailsWithoutReapproval(t *testing.T) {
	chain, pub := versionedChain(t,
		AgentVersion{Build: "v1", Engine: "runtime-a"},
		AgentVersion{Build: "v2", Engine: "runtime-a"})
	_, result, err := Act(&Ledger{}, chain, testAction(), ExampleProfile(), pub, ActOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if result.Outcome != "invalid" && result.Outcome != "indeterminate" {
		t.Fatalf("version drift should hard-fail, got %q %+v", result.Outcome, result)
	}
}

func TestVersionDriftStillFailsWithApproval(t *testing.T) {
	chain, pub := versionedChain(t,
		AgentVersion{Build: "v1", Engine: "runtime-a"},
		AgentVersion{Build: "v2", Engine: "runtime-a"})
	// Create a valid approval that would normally discharge amount obligation,
	// but drift must still hard-fail.
	approval := map[string]any{
		"id": "apr_test", "delegation_id": chain[1].ID,
		"action": "support.ticket.resolve", "amount": "100.00",
		"approver": "human@test", "nonce": "n1",
		"expires_at": "2030-01-01T00:00:00Z",
	}
	signer, _ := newSigner(t, "approver")
	signed, err := SignApproval(approval, signer)
	if err != nil {
		t.Fatal(err)
	}
	_, result, err := Act(&Ledger{}, chain, testAction(), ExampleProfile(), pub,
		ActOptions{Approval: signed})
	if err != nil {
		t.Fatal(err)
	}
	if result.Outcome != "invalid" {
		t.Fatalf("version drift should hard-fail even with approval, got %q", result.Outcome)
	}
	found := false
	for _, o := range result.Obligations {
		if stringField(AsMap(o), "type") == "agent_version_drift" {
			found = true
		}
	}
	if !found {
		t.Fatalf("drift obligation missing: %+v", result.Obligations)
	}
}
