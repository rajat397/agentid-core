package agentid

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// cmdLifecycle is the minimal operator surface for the P4-B/C lifecycle
// stores. Every mutation is a signed record; mcp.json lifecycle_trusted_keys
// (or --trusted-keys here) pins the keys the gate trusts.
func cmdLifecycle(args []string, stdout, stderr io.Writer) int {
	const usage = "usage: agentid lifecycle <kill-switch activate|reenable | break-glass request|grant|activate|begin-review|close | recert record> ..."
	if len(args) < 2 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	switch args[0] {
	case "kill-switch":
		return cmdLifecycleKillSwitch(args[1:], stdout, stderr)
	case "break-glass":
		return cmdLifecycleBreakGlass(args[1:], stdout, stderr)
	case "recert":
		return cmdLifecycleRecert(args[1:], stdout, stderr)
	default:
		fmt.Fprintln(stderr, usage)
		return 2
	}
}

func lifecycleFlags(args []string) (map[string][]string, error) {
	flags := map[string][]string{}
	for i := 0; i < len(args); i++ {
		if !strings.HasPrefix(args[i], "--") {
			return nil, fmt.Errorf("unexpected argument %q", args[i])
		}
		name := strings.TrimPrefix(args[i], "--")
		if i+1 >= len(args) {
			return nil, fmt.Errorf("flag --%s needs a value", name)
		}
		i++
		flags[name] = append(flags[name], args[i])
	}
	return flags, nil
}

func lifecycleOne(flags map[string][]string, name string) string {
	values := flags[name]
	if len(values) == 0 {
		return ""
	}
	return values[len(values)-1]
}

func lifecyclePrincipal(flags map[string][]string) (PrincipalRef, error) {
	ref := PrincipalRef{
		Kind:    lifecycleOne(flags, "by-kind"),
		Issuer:  lifecycleOne(flags, "by-issuer"),
		Subject: lifecycleOne(flags, "by-subject"),
	}
	if err := ref.validate(); err != nil {
		return PrincipalRef{}, err
	}
	return ref, nil
}

func lifecycleSigner(flags map[string][]string) (Signer, error) {
	keyPath := lifecycleOne(flags, "key")
	if keyPath == "" {
		return nil, errors.New("--key is required")
	}
	data, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	privateKey, err := ParsePrivatePEM(data)
	if err != nil {
		return nil, err
	}
	publicPEM, err := PublicPEMFromPrivate(privateKey)
	if err != nil {
		return nil, err
	}
	kid := lifecycleOne(flags, "kid")
	if kid == "" {
		kid = "operator"
	}
	return NewDevSigner(data, publicPEM, kid)
}

func lifecycleTrustedKeys(flags map[string][]string) (map[string]string, error) {
	path := lifecycleOne(flags, "trusted-keys")
	if path == "" {
		return nil, nil
	}
	return LoadLifecycleTrustedKeys(path)
}

func cmdLifecycleKillSwitch(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		fmt.Fprintln(stderr, "usage: agentid lifecycle kill-switch <activate|reenable> --dir D --scope S --by-kind K --by-issuer I --by-subject S --key PEM [--kid KID] [--trusted-keys FILE]")
		return 2
	}
	sub := args[0]
	flags, err := lifecycleFlags(args[1:])
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	dir := lifecycleOne(flags, "dir")
	scope := lifecycleOne(flags, "scope")
	if dir == "" || scope == "" {
		fmt.Fprintln(stderr, "kill-switch requires --dir and --scope")
		return 2
	}
	by, err := lifecyclePrincipal(flags)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	trusted, err := lifecycleTrustedKeys(flags)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	signer, err := lifecycleSigner(flags)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	store := NewKillSwitchStore(dir, trusted)
	var rec KillSwitchRecord
	switch sub {
	case "activate":
		rec, err = store.Activate(scope, by, signer)
	case "reenable":
		rec, err = store.ReEnable(scope, by, signer)
	default:
		fmt.Fprintf(stderr, "unknown kill-switch command %q\n", sub)
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "kill-switch scope=%s state=%s receipt=%s\n", rec.Scope, rec.State, rec.ReceiptID)
	return 0
}

func cmdLifecycleBreakGlass(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		fmt.Fprintln(stderr, "usage: agentid lifecycle break-glass <request|grant|activate|begin-review|close> --dir D ...")
		return 2
	}
	sub := args[0]
	flags, err := lifecycleFlags(args[1:])
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	dir := lifecycleOne(flags, "dir")
	id := lifecycleOne(flags, "id")
	if dir == "" || id == "" {
		fmt.Fprintln(stderr, "break-glass requires --dir and --id")
		return 2
	}
	trusted, err := lifecycleTrustedKeys(flags)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	store := NewBreakGlassStore(dir, trusted)
	switch sub {
	case "request":
		by, err := lifecyclePrincipal(flags)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		expiresRaw := lifecycleOne(flags, "expires-at")
		expires, err := time.Parse(time.RFC3339, expiresRaw)
		if err != nil {
			fmt.Fprintln(stderr, "break-glass request requires --expires-at RFC3339")
			return 2
		}
		scope := lifecycleOne(flags, "scope")
		role := lifecycleOne(flags, "role")
		justification := lifecycleOne(flags, "justification")
		grant, err := store.Request(id, scope, role, justification, by, expires)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintf(stdout, "break-glass id=%s state=%s\n", grant.ID, grant.State)
		return 0
	case "grant":
		grant, err := store.Get(id)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		signers := flags["signer"]
		identities := flags["identity"]
		if len(signers) == 0 || len(signers) != len(identities) {
			fmt.Fprintln(stderr, "break-glass grant requires matching repeated --signer and --identity flags")
			return 2
		}
		kids := flags["signer-kid"]
		sigs := make([]BreakGlassSignature, 0, len(signers))
		for i, path := range signers {
			data, err := os.ReadFile(path)
			if err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			privateKey, err := ParsePrivatePEM(data)
			if err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			publicPEM, err := PublicPEMFromPrivate(privateKey)
			if err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			kid := "operator"
			if i < len(kids) {
				kid = kids[i]
			}
			signer, err := NewDevSigner(data, publicPEM, kid)
			if err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			sig, err := BreakGlassSignatureFor(signer, identities[i], grant)
			if err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			sigs = append(sigs, sig)
		}
		granted, err := store.Grant(id, sigs)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintf(stdout, "break-glass id=%s state=%s\n", granted.ID, granted.State)
		return 0
	case "activate":
		granted, err := store.Activate(id)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintf(stdout, "break-glass id=%s state=%s\n", granted.ID, granted.State)
		return 0
	case "begin-review":
		granted, err := store.BeginReview(id)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintf(stdout, "break-glass id=%s state=%s\n", granted.ID, granted.State)
		return 0
	case "close":
		granted, err := store.Close(id, lifecycleOne(flags, "review-receipt"))
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintf(stdout, "break-glass id=%s state=%s\n", granted.ID, granted.State)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown break-glass command %q\n", sub)
		return 2
	}
}

func cmdLifecycleRecert(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 || args[0] != "record" {
		fmt.Fprintln(stderr, "usage: agentid lifecycle recert record --dir D --mandate-digest DG --mandate-version N --decision recertified|rejected --by-kind K --by-issuer I --by-subject S --key PEM [--kid KID] --trusted-keys FILE [--at RFC3339]")
		return 2
	}
	flags, err := lifecycleFlags(args[1:])
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	dir := lifecycleOne(flags, "dir")
	digest := lifecycleOne(flags, "mandate-digest")
	decision := lifecycleOne(flags, "decision")
	if dir == "" || digest == "" || decision == "" {
		fmt.Fprintln(stderr, "recert record requires --dir, --mandate-digest and --decision")
		return 2
	}
	version := 0
	if raw := lifecycleOne(flags, "mandate-version"); raw != "" {
		if _, err := fmt.Sscanf(raw, "%d", &version); err != nil {
			fmt.Fprintln(stderr, "recert record --mandate-version must be an integer")
			return 2
		}
	}
	by, err := lifecyclePrincipal(flags)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	trusted, err := lifecycleTrustedKeys(flags)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if len(trusted) == 0 {
		fmt.Fprintln(stderr, "--trusted-keys is required (fail closed)")
		return 2
	}
	signer, err := lifecycleSigner(flags)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	at := time.Time{}
	if raw := lifecycleOne(flags, "at"); raw != "" {
		at, err = time.Parse(time.RFC3339, raw)
		if err != nil {
			fmt.Fprintln(stderr, "recert record --at must be RFC3339")
			return 2
		}
	}
	store := NewRecertStore(dir, trusted)
	rec, err := store.Record(digest, version, decision, by, signer, at)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "recertification mandate=%s version=%d decision=%s\n", rec.MandateDigest, rec.MandateVersion, rec.Decision)
	return 0
}
