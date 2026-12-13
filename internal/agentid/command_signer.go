package agentid

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// commandSignerTimeout bounds one helper invocation; a variable so the
// timeout path is testable without a 10s test.
var commandSignerTimeout = 10 * time.Second

// CommandSigner backs the ExternalSigner seam with an external signing
// helper (HSM CLI, cloud KMS CLI, hardware token): the gate's private key
// never enters this process. The helper receives the canonical payload on
// stdin and must print the DER signature as base64url (no padding) on
// stdout; a non-zero exit fails the signature and its stderr is surfaced.
// Argv is executed directly (no shell), bounded by a 10s timeout.
func NewCommandSigner(argv []string, publicPEM, kid string) (Signer, error) {
	if len(argv) == 0 || argv[0] == "" {
		return nil, errors.New("signer command: executable is required")
	}
	if strings.TrimSpace(publicPEM) == "" {
		return nil, errors.New("signer command: public key is required")
	}
	if err := requireP256PublicKey(publicPEM); err != nil {
		return nil, fmt.Errorf("signer command: %w", err)
	}
	if kid == "" {
		kid = KeyFingerprint([]byte(publicPEM))
	}
	signFn := func(data []byte) ([]byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), commandSignerTimeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
		cmd.Stdin = bytes.NewReader(data)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			detail := strings.TrimSpace(stderr.String())
			if detail != "" {
				return nil, fmt.Errorf("signer command failed: %w: %s", err, detail)
			}
			return nil, fmt.Errorf("signer command failed: %w", err)
		}
		encoded := strings.TrimSpace(stdout.String())
		raw, err := base64.RawURLEncoding.DecodeString(encoded)
		if err != nil || len(raw) == 0 {
			return nil, errors.New("signer command: stdout is not a non-empty base64url signature")
		}
		return raw, nil
	}
	return NewExternalSigner(kid, publicPEM, signFn), nil
}
