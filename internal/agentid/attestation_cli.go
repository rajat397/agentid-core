package agentid

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"
)

// cmdAttest issues a signed software attestation (P6-R06 binary path):
// agentid attest issue --key attestor.pem --spiffe-id ... --trust-domain ...
//
//	--actor-key agent.pub.pem --nonce N --out attestation.json
//
// The matching public key is configured on the gate as attestor_keys.
func cmdAttest(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 || args[0] != "issue" {
		fmt.Fprintln(stderr, "usage: agentid attest issue --key PEM --spiffe-id ID --trust-domain D --actor-key PUB.pem [--kid K] [--nonce N] [--valid-for 15m] --out FILE")
		return 2
	}
	flags, err := lifecycleFlags(args[1:])
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	keyPath := lifecycleOne(flags, "key")
	actorKeyPath := lifecycleOne(flags, "actor-key")
	spiffeID := lifecycleOne(flags, "spiffe-id")
	trustDomain := lifecycleOne(flags, "trust-domain")
	outPath := lifecycleOne(flags, "out")
	if keyPath == "" || actorKeyPath == "" || spiffeID == "" || trustDomain == "" || outPath == "" {
		fmt.Fprintln(stderr, "attest issue requires --key, --actor-key, --spiffe-id, --trust-domain and --out")
		return 2
	}
	keyData, err := os.ReadFile(keyPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	privateKey, err := ParsePrivatePEM(keyData)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	publicPEM, err := PublicPEMFromPrivate(privateKey)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	kid := lifecycleOne(flags, "kid")
	if kid == "" {
		kid = "sw-attestor"
	}
	signer, err := NewDevSigner(keyData, publicPEM, kid)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	actorKey, err := os.ReadFile(actorKeyPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	validFor := 15 * time.Minute
	if raw := lifecycleOne(flags, "valid-for"); raw != "" {
		validFor, err = time.ParseDuration(raw)
		if err != nil || validFor <= 0 {
			fmt.Fprintln(stderr, "attest issue --valid-for must be a positive duration")
			return 2
		}
	}
	attestor := SoftwareAttestor{
		SPIFFEID: spiffeID, TrustDomain: trustDomain, ActorPublicPEM: actorKey,
		Nonce: lifecycleOne(flags, "nonce"), Signer: signer, ValidFor: validFor,
	}
	attestation, err := attestor.Attest()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	data, err := json.MarshalIndent(attestation, "", "  ")
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if err := os.WriteFile(outPath, append(data, '\n'), 0o644); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "attestation method=%s spiffe_id=%s trust_domain=%s\n",
		attestation.Method, attestation.SPIFFEID, attestation.TrustDomain)
	return 0
}
