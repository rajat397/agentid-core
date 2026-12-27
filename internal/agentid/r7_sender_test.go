package agentid

import (
	"os"
	"testing"
	"time"
)

// R7 slice (a) / D-18 falsifier: sender-constrained leases resolve
// only for the exact proof digest under the sender kind; wrong digest,
// wrong kind, plain SecretFor, and revoked systems all deny; unknown
// binding kinds refuse at issue.
func TestSenderConstrainedLease(t *testing.T) {
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	broker := NewLeaseBroker(func(env string) (string, error) {
		if env == "TOKEN_A" {
			return "secret-a", nil
		}
		return "", os.ErrNotExist
	})
	broker.now = func() time.Time { return now }
	thumb := "dpop-thumbprint-value"
	lease, err := broker.IssueWithBinding("meta-ads", "ad.credit.purchase", "TOKEN_A", time.Minute,
		LeaseBinding{Kind: LeaseBindingDPoPThumbprint, Value: thumb})
	if err != nil {
		t.Fatal(err)
	}
	if lease.BindingKind != "dpop_thumbprint" {
		t.Fatalf("binding kind = %q", lease.BindingKind)
	}
	secret, err := broker.SecretForBinding(lease.ID, lease.Action,
		LeaseBinding{Kind: LeaseBindingDPoPThumbprint, Value: thumb})
	if err != nil || secret != "secret-a" {
		t.Fatalf("correct proof digest must resolve: %q %v", secret, err)
	}
	if _, err := broker.SecretForBinding(lease.ID, lease.Action,
		LeaseBinding{Kind: LeaseBindingDPoPThumbprint, Value: "wrong-thumbprint"}); err == nil {
		t.Fatal("wrong proof digest must deny")
	}
	if _, err := broker.SecretForBinding(lease.ID, lease.Action,
		LeaseBinding{Kind: LeaseBindingMTLSCertDigest, Value: thumb}); err == nil {
		t.Fatal("wrong binding kind must deny even with matching value")
	}
	if _, err := broker.SecretFor(lease.ID, lease.Action); err == nil {
		t.Fatal("sender-bound lease must refuse plain SecretFor")
	}
	// Unknown kinds refuse at issue (closed set, fail closed).
	if _, err := broker.IssueWithBinding("meta-ads", "ad.credit.purchase", "TOKEN_A", time.Minute,
		LeaseBinding{Kind: "invented-kind", Value: "x"}); err == nil {
		t.Fatal("unknown binding kind must refuse issue")
	}
	// mTLS kind behaves the same.
	mtlsLease, err := broker.IssueWithBinding("meta-ads", "ad.credit.purchase", "TOKEN_A", time.Minute,
		LeaseBinding{Kind: LeaseBindingMTLSCertDigest, Value: "cert-digest-value"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := broker.SecretForBinding(mtlsLease.ID, mtlsLease.Action,
		LeaseBinding{Kind: LeaseBindingMTLSCertDigest, Value: "cert-digest-value"}); err != nil {
		t.Fatalf("mtls correct digest must resolve: %v", err)
	}
	// Revoked system denies even the correct proof.
	_ = broker.RevokeSystem("meta-ads")
	if _, err := broker.SecretForBinding(lease.ID, lease.Action,
		LeaseBinding{Kind: LeaseBindingDPoPThumbprint, Value: thumb}); err == nil {
		t.Fatal("revoked system must deny sender-bound lease")
	}
}
