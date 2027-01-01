package agentid

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/rajat397/agentid-core/attest"
)

// BuildVersion is set at link time for release artifacts.
var BuildVersion = "dev"

// Run dispatches the agentid CLI. It returns a process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: agentid <version|profile|demo|quickstart|mint-dev|compile|sign|mandate|doctor|receipts|budget|anchor|w5-demo|evidence|lifecycle|attest|verify-anchor|verify-signed|verify-tsa|pq|template|pack|classify|wrap|claude-hook|mcp-serve|gateway|flow-demo|serve|mock-ads|hook-serve|config|rotate|audit-export>")
		return 2
	}
	if args[0] == "__cage-bootstrap" {
		return cageBootstrapMain()
	}
	if args[0] == "__cage-shim" {
		return cageShimMain()
	}
	if args[0] == "__cage-gate" {
		return cageGateMain()
	}
	if args[0] == "__cage-mcp-shim" {
		return cageMCPShimMain()
	}
	if args[0] == "__cage-egress-shim" {
		return cageEgressShimMain()
	}
	if args[0] == "__cage-embedded" {
		return cageEmbeddedMain()
	}
	if args[0] == "__cage-probe" {
		return cageProbeMain()
	}
	if handler, ok := EnterpriseCommand(args[0]); ok {
		return handler(args[1:], stdout, stderr)
	}
	switch args[0] {
	case "version":
		fmt.Fprintf(stdout, "agentid %s (go)\n", BuildVersion)
		return 0
	case "sbom":
		data, err := SBOMJSON()
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintln(stdout, string(data))
		return 0
	case "profile":
		return cmdProfile(stdout)
	case "demo":
		return cmdDemo(stdout, stderr)
	case "quickstart":
		return cmdQuickstart(args[1:], stdout, stderr)
	case "mint-dev":
		return cmdMintDev(args[1:], stdout, stderr)
	case "compile":
		return cmdCompile(args[1:], stdout, stderr)
	case "mandate":
		return cmdMandate(args[1:], stdout, stderr)
	case "sign":
		return cmdSign(args[1:], stdout, stderr)
	case "shadow":
		return cmdShadow(args[1:], stdout, stderr)
	case "explain":
		return cmdExplain(args[1:], stdout, stderr)
	case "doctor":
		return cmdDoctor(args[1:], stdout, stderr)
	case "receipts":
		return cmdReceipts(args[1:], stdout, stderr)
	case "budget":
		return cmdBudget(args[1:], stdout, stderr)
	case "anchor":
		return cmdAnchor(args[1:], stdout, stderr)
	case "w5-demo":
		return cmdW5Demo(args[1:], stdout, stderr)
	case "verify-anchor":
		return cmdVerifyAnchor(args[1:], stdout)
	case "evidence":
		return cmdEvidence(args[1:], stdout, stderr)
	case "lifecycle":
		return cmdLifecycle(args[1:], stdout, stderr)
	case "attest":
		return cmdAttest(args[1:], stdout, stderr)
	case "serve":
		return cmdServe(args[1:], stdout, stderr)
	case "mcp-serve":
		return cmdMCPServe(args[1:], stdout, stderr)
	case "gateway":
		return cmdGateway(args[1:], stdout, stderr)
	case "mock-ads":
		return cmdMockAds(args[1:], stdout, stderr)
	case "verify-signed":
		return cmdVerifySigned(args[1:], stdout, stderr)
	case "verify-tsa":
		return cmdVerifyTSA(args[1:], stdout, stderr)
	case "pq":
		return cmdPQ(args[1:], stdout, stderr)
	case "template":
		return cmdTemplate(args[1:], stdout, stderr)
	case "pack":
		return cmdPack(args[1:], stdout, stderr)
	case "classify":
		return cmdClassify(args[1:], stdout, stderr)
	case "steward":
		return cmdSteward(args[1:], stdout, stderr)
	case "reputation":
		return cmdReputation(args[1:], stdout, stderr)
	case "cage":
		return CageCLI(args[1:], stdout, stderr)
	case "flow-demo":
		return cmdFlowDemo(args[1:], stdout, stderr)
	case "wrap":
		return cmdWrap(args[1:], stdout, stderr)
	case "claude-hook":
		return cmdClaudeHook(args[1:], stdout, stderr)
	case "hook-serve":
		return cmdHookServe(args[1:], stdout, stderr)
	case "config":
		return cmdConfig(args[1:], stdout, stderr)
	case "rotate":
		return cmdRotate(args[1:], stdout, stderr)
	case "audit-export":
		return cmdAuditExport(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n", args[0])
		return 2
	}
}

// cmdReceipts implements `agentid receipts summary --sink DIR`:
// per-action outcome tallies over a sink ledger — the promotion
// evidence base (§4.11). Read-only; never prints payloads or secrets.
// summarizeLedger tallies receipts by action|system|result.
func summarizeLedger(l *Ledger) map[string]int {
	counts := map[string]int{}
	for _, r := range l.Receipts {
		result := stringField(r.Decision, "result")
		if result == "" {
			result = stringField(r.Outcome, "status")
		}
		counts[r.Action+"|"+r.ActionSystem()+"|"+result]++
	}
	return counts
}

func cmdReceipts(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "promote" {
		return cmdReceiptsPromote(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "disclosure" {
		return cmdReceiptsDisclosure(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "monitor" {
		return cmdReceiptsMonitor(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "simulate" {
		return cmdReceiptsSimulate(args[1:], stdout, stderr)
	}
	if len(args) == 0 || args[0] != "summary" {
		fmt.Fprintln(stderr, "usage: agentid receipts summary --sink DIR | agentid receipts promote --sink DIR --mandate M --out OUT --stage S --approver A | agentid receipts monitor --sink DIR --mandate PROMOTED.json | agentid receipts simulate --sink DIR --mandate DRAFT.json [--tools tools.json]")
		return 2
	}
	sinkDir := ""
	for i := 1; i < len(args); i++ {
		if args[i] == "--sink" && i+1 < len(args) {
			sinkDir = args[i+1]
			i++
			continue
		}
		fmt.Fprintln(stderr, "usage: agentid receipts summary --sink DIR")
		return 2
	}
	if sinkDir == "" {
		fmt.Fprintln(stderr, "usage: agentid receipts summary --sink DIR")
		return 2
	}
	ledger, err := LoadLedgerFromSinkDir(sinkDir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if problems := ledger.VerifyHashes(); len(problems) > 0 {
		fmt.Fprintf(stderr, "receipt chain invalid: %v\n", problems)
		return 1
	}
	counts := summarizeLedger(ledger)
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fmt.Fprintf(stdout, "receipts: %d", len(ledger.Receipts))
	if len(ledger.Receipts) > 0 {
		fmt.Fprintf(stdout, " (%s .. %s)", ledger.Receipts[0].IssuedAt, ledger.Receipts[len(ledger.Receipts)-1].IssuedAt)
	}
	fmt.Fprintln(stdout)
	for _, k := range keys {
		parts := strings.SplitN(k, "|", 3)
		fmt.Fprintf(stdout, "  %s@%s  %s: %d\n", parts[0], parts[1], parts[2], counts[k])
	}
	return 0
}

// cmdReceiptsPromote writes a promoted mandate version: it verifies the
// sink chain, validates the shadow evidence, and stamps a PromotionRecord
// (approver + stage + receipt count + sink head + shadow report reference)
// onto a copy of the mandate with its Version incremented. Promotion never
// happens from prompt text (§4.11) and never on irreversible effect classes
// (P8-R06); an unelapsed canary blocks the next promotion (P1-R13).
func cmdReceiptsPromote(args []string, stdout, stderr io.Writer) int {
	sinkDir, mandatePath, outPath, stage, approver, shadowReport, coApprover := "", "", "", "", "", "", ""
	canaryHours := 0
	minReceipts := 1
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--sink", "--mandate", "--out", "--stage", "--approver", "--shadow-report", "--min-receipts", "--co-approver", "--canary-hours":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "usage: agentid receipts promote --sink DIR --mandate M --out OUT --stage S --approver A --shadow-report REPORT.json")
				return 2
			}
			switch args[i] {
			case "--sink":
				sinkDir = args[i+1]
			case "--mandate":
				mandatePath = args[i+1]
			case "--out":
				outPath = args[i+1]
			case "--stage":
				stage = args[i+1]
			case "--approver":
				approver = args[i+1]
			case "--shadow-report":
				shadowReport = args[i+1]
			case "--co-approver":
				coApprover = args[i+1]
			case "--canary-hours":
				n, err := strconv.Atoi(args[i+1])
				if err != nil || n < 0 {
					fmt.Fprintln(stderr, "receipts promote: --canary-hours must be a non-negative integer")
					return 2
				}
				canaryHours = n
			case "--min-receipts":
				n, err := strconv.Atoi(args[i+1])
				if err != nil || n < 1 {
					fmt.Fprintln(stderr, "receipts promote: --min-receipts must be a positive integer")
					return 2
				}
				minReceipts = n
			}
			i++
		default:
			fmt.Fprintf(stderr, "receipts promote: unknown argument %q\n", args[i])
			return 2
		}
	}
	if sinkDir == "" || mandatePath == "" || outPath == "" || stage == "" || approver == "" {
		fmt.Fprintln(stderr, "usage: agentid receipts promote --sink DIR --mandate M --out OUT --stage S --approver A --shadow-report REPORT.json")
		return 2
	}
	if shadowReport == "" {
		fmt.Fprintln(stderr, "receipts promote: --shadow-report is required: a promotion needs a shadow report digest and a receipt count over a shadow window (P1-R13)")
		return 2
	}
	if coApprover != "" && coApprover == approver {
		fmt.Fprintln(stderr, "receipts promote: --co-approver must differ from --approver (dual sign-off)")
		return 2
	}
	mandateData, err := os.ReadFile(mandatePath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	mandate, _, err := readMandateFile(mandatePath, mandateData)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	now := dateTimeNow()
	if err := checkPromotionCanary(&mandate, now); err != nil {
		fmt.Fprintln(stderr, "receipts promote: "+err.Error())
		return 1
	}
	if err := refuseIrreversibleShadow(&mandate, "receipts promote"); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	ledger, err := LoadLedgerFromSinkDir(sinkDir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if problems := ledger.VerifyHashes(); len(problems) > 0 {
		fmt.Fprintf(stderr, "receipt chain invalid: %v\n", problems)
		return 1
	}
	if len(ledger.Receipts) == 0 {
		fmt.Fprintln(stderr, "receipts promote: sink ledger is empty")
		return 1
	}
	if len(ledger.Receipts) < minReceipts {
		fmt.Fprintf(stderr, "receipts promote: %d receipts < --min-receipts %d\n", len(ledger.Receipts), minReceipts)
		return 1
	}
	reportData, err := os.ReadFile(shadowReport)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	shadow, err := validatePromotionShadow(reportData, &mandate, ledger, now)
	if err != nil {
		fmt.Fprintln(stderr, "receipts promote: "+err.Error())
		return 1
	}
	head, err := ledger.Receipts[len(ledger.Receipts)-1].Hash()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	counts := summarizeLedger(ledger)
	// A promoted version is a new mandate version: chain it to the version
	// it was promoted from (P1-R08).
	_, prevHash, err := canonicalMandateDigest(&mandate)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	mandate.PrevVersionHash = prevHash
	mandate.Version++
	promotion := &PromotionRecord{
		Stage: stage, Approver: approver, CoApprover: coApprover,
		PromotedAt: now.Format(timeLayout),
		Receipts:   len(ledger.Receipts), SinkHead: head,
		ShadowReportSHA: shadow.ReportSHA, ShadowReceipts: shadow.Receipts,
		ShadowWindowFrom: shadow.From, ShadowWindowTo: shadow.To,
	}
	if canaryHours > 0 {
		promotion.CanaryUntil = now.Add(time.Duration(canaryHours) * time.Hour).Format(timeLayout)
	}
	mandate.Promoted = promotion
	outData, err := json.MarshalIndent(mandate, "", "  ")
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if err := os.WriteFile(outPath, append(outData, '\n'), 0o644); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "promoted %s -> %s (version %d, receipts %d, approver %s) -> %s\n",
		mandate.AgentID, stage, mandate.Version, len(ledger.Receipts), approver, outPath)
	for k, n := range counts {
		parts := strings.SplitN(k, "|", 3)
		fmt.Fprintf(stdout, "  evidence: %s@%s %s: %d\n", parts[0], parts[1], parts[2], n)
	}
	return 0
}

// anchorLoop runs once immediately, then on every tick, logging transient
// failures and continuing (daemon semantics, §4.8). Returns 0 when ctx is
// cancelled (operator stop); once-errors never exit the loop.
func anchorLoop(ctx context.Context, interval time.Duration, once func() error, logf func(string)) int {
	if interval <= 0 {
		interval = time.Millisecond
	}
	if err := once(); err != nil {
		logf("anchor: " + err.Error())
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return 0
		case <-ticker.C:
			if err := once(); err != nil {
				logf("anchor: " + err.Error())
			}
		}
	}
}

// cmdReceiptsMonitor evaluates a promoted mandate's canary window
// against sink receipts (design §4.11): deny-rate during the window vs
// the pre-promotion baseline. Exit codes: 0 pass (window elapsed, no
// breach), 3 breach (deny-rate > baseline x multiple), 2 pending
// (window still open, no breach yet) or usage/record errors. It never
// mutates the evaluated mandate. With --rollback-to PREV --out ACTIVE
// (both required, ACTIVE distinct from both inputs), a breach verdict
// additionally restores PREV's bytes to ACTIVE; pass/pending write
// nothing.
func cmdReceiptsMonitor(args []string, stdout, stderr io.Writer) int {
	sinkDir, mandatePath := "", ""
	rollbackTo, outPath := "", ""
	multiple := 2.0
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--sink", "--mandate", "--breach-multiple", "--rollback-to", "--out":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "usage: agentid receipts monitor --sink DIR --mandate PROMOTED.json [--breach-multiple 2.0]")
				return 2
			}
			switch args[i] {
			case "--sink":
				sinkDir = args[i+1]
			case "--mandate":
				mandatePath = args[i+1]
			case "--rollback-to":
				rollbackTo = args[i+1]
			case "--out":
				outPath = args[i+1]
			case "--breach-multiple":
				v, err := strconv.ParseFloat(args[i+1], 64)
				if err != nil || v <= 0 {
					fmt.Fprintln(stderr, "receipts monitor: --breach-multiple must be a positive number")
					return 2
				}
				multiple = v
			}
			i++
		default:
			fmt.Fprintf(stderr, "receipts monitor: unknown argument %q\n", args[i])
			return 2
		}
	}
	if sinkDir == "" || mandatePath == "" {
		fmt.Fprintln(stderr, "usage: agentid receipts monitor --sink DIR --mandate PROMOTED.json [--breach-multiple 2.0] [--rollback-to PREV.json --out ACTIVE.json]")
		return 2
	}
	if (rollbackTo == "") != (outPath == "") {
		fmt.Fprintln(stderr, "receipts monitor: --rollback-to and --out must be given together")
		return 2
	}
	if rollbackTo != "" && (samePath(outPath, mandatePath) || samePath(outPath, rollbackTo)) {
		fmt.Fprintln(stderr, "receipts monitor: --out must differ from --mandate and --rollback-to")
		return 2
	}
	mandateData, err := os.ReadFile(mandatePath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	mandate, _, err := readMandateFile(mandatePath, mandateData)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if mandate.Promoted == nil {
		fmt.Fprintln(stderr, "receipts monitor: mandate has no promotion record")
		return 2
	}
	promotedAt, err := time.Parse(timeLayout, mandate.Promoted.PromotedAt)
	if err != nil {
		fmt.Fprintf(stderr, "receipts monitor: promoted_at unparseable: %v\n", err)
		return 2
	}
	var canaryUntil time.Time
	hasCanary := mandate.Promoted.CanaryUntil != ""
	if hasCanary {
		canaryUntil, err = time.Parse(timeLayout, mandate.Promoted.CanaryUntil)
		if err != nil {
			fmt.Fprintf(stderr, "receipts monitor: canary_until unparseable: %v\n", err)
			return 2
		}
	}
	ledger, err := LoadLedgerFromSinkDir(sinkDir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if problems := ledger.VerifyHashes(); len(problems) > 0 {
		fmt.Fprintf(stderr, "receipt chain invalid: %v\n", problems)
		return 1
	}
	now := dateTimeNow()
	var baseTotal, baseDenied, canaryTotal, canaryDenied int
	for _, r := range ledger.Receipts {
		issued, perr := parseRFC3339UTC(r.IssuedAt)
		if perr != nil {
			continue
		}
		denied := stringField(r.Decision, "result") == "denied"
		switch {
		case issued.Before(promotedAt):
			baseTotal++
			if denied {
				baseDenied++
			}
		case !hasCanary || !issued.After(canaryUntil):
			canaryTotal++
			if denied {
				canaryDenied++
			}
		}
	}
	rate := func(denied, total int) float64 {
		if total == 0 {
			return 0
		}
		return float64(denied) / float64(total)
	}
	baseRate, canaryRate := rate(baseDenied, baseTotal), rate(canaryDenied, canaryTotal)
	fmt.Fprintf(stdout, "receipts: %d (baseline %d, canary %d)\n", len(ledger.Receipts), baseTotal, canaryTotal)
	fmt.Fprintf(stdout, "deny-rate: baseline %.1f%% (%d/%d) · canary %.1f%% (%d/%d)\n",
		baseRate*100, baseDenied, baseTotal, canaryRate*100, canaryDenied, canaryTotal)
	if canaryDenied > 0 && canaryRate > baseRate*multiple {
		fmt.Fprintf(stdout, "canary: breach (deny-rate exceeds %.1fx baseline)\n", multiple)
		if rollbackTo != "" {
			// Breach is the verdict: restore failure is reported on
			// stderr but never changes the exit code (still 3), so
			// automation keying on breach cannot miss it.
			if err := restoreRollback(rollbackTo, outPath); err != nil {
				fmt.Fprintf(stderr, "rollback: FAILED to restore %s -> %s: %v\n", rollbackTo, outPath, err)
			} else {
				fmt.Fprintf(stdout, "rollback: restored %s -> %s (canary breach)\n", rollbackTo, outPath)
			}
		}
		return 3
	}
	if hasCanary && now.Before(canaryUntil) {
		fmt.Fprintf(stdout, "canary: pending (until %s)\n", mandate.Promoted.CanaryUntil)
		return 2
	}
	fmt.Fprintln(stdout, "canary: pass")
	return 0
}

// canonicalPath resolves p to an absolute, symlink-evaluated path for
// alias comparisons (existing targets fully evaluated; missing targets
// via their parent directory).
func canonicalPath(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		return filepath.Clean(p)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved
	}
	if resolvedDir, err := filepath.EvalSymlinks(filepath.Dir(abs)); err == nil {
		return filepath.Join(resolvedDir, filepath.Base(abs))
	}
	return abs
}

// samePath reports whether a and b name the same file, accounting for
// relative/absolute spellings, symlinks, and same-file identity.
func samePath(a, b string) bool {
	if canonicalPath(a) == canonicalPath(b) {
		return true
	}
	infoA, errA := os.Stat(a)
	infoB, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(infoA, infoB)
}

// restoreRollback validates the previous mandate and atomically installs
// its bytes at dst (temp file in the same directory + fsync + rename),
// so an interrupted restore never leaves a truncated ACTIVE file.
func restoreRollback(prevPath, dstPath string) error {
	prevData, err := os.ReadFile(prevPath)
	if err != nil {
		return err
	}
	if _, _, err := readMandateFile(prevPath, prevData); err != nil {
		return fmt.Errorf("rollback mandate invalid: %w", err)
	}
	dir := filepath.Dir(dstPath)
	// Preserve the existing ACTIVE file's mode (e.g. 0600); default 0644.
	mode := os.FileMode(0o644)
	if info, err := os.Stat(dstPath); err == nil {
		mode = info.Mode().Perm()
	}
	tmp, err := os.CreateTemp(dir, ".agentid-rollback-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after successful rename
	if _, err := tmp.Write(prevData); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dstPath); err != nil {
		return err
	}
	// Fsync the directory so the rename itself is durable.
	if dirHandle, err := os.Open(dir); err == nil {
		syncErr := dirHandle.Sync()
		dirHandle.Close()
		if syncErr != nil {
			return syncErr
		}
	}
	return nil
}

// cmdAnchor stamps the current sink chain head with a customer bucket
// signature (design §4.8): appends one JSONL record (flavor=bucket) to
// --out. The anchor signer key never leaves this process; the stamp's
// public key is published alongside for offline verification.
// anchorOnce stamps the current sink head once. It returns appended=false
// (and writes nothing) when the last stamp in outPath already names the
// current head — scheduled runs at a stable head are no-ops.
func anchorOnce(sinkDir string, signer Signer, pubPEM []byte, outPath string) (bool, string, error) {
	ledger, err := LoadLedgerFromSinkDir(sinkDir)
	if err != nil {
		return false, "", err
	}
	if len(ledger.Receipts) == 0 {
		return false, "", errors.New("anchor: sink ledger is empty")
	}
	head, err := ledger.Receipts[len(ledger.Receipts)-1].Hash()
	if err != nil {
		return false, "", err
	}
	if data, rerr := os.ReadFile(outPath); rerr == nil {
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		if len(lines) > 0 && lines[len(lines)-1] != "" {
			if value, derr := DecodeJSON([]byte(lines[len(lines)-1])); derr == nil {
				if BucketStampFromMap(AsMap(value)).HeadHash == head {
					return false, head, nil
				}
			}
		}
	}
	stamp := BucketStamp{
		HeadSeq:   len(ledger.Receipts) - 1,
		HeadHash:  head,
		GenTime:   dateTimeNow().Format(timeLayout),
		SignerKid: signer.Kid(),
		Alg:       "ES256",
	}
	sig, err := signer.Sign(stamp.Body())
	if err != nil {
		return false, "", err
	}
	stamp.Signature = sig.Value
	record := map[string]any{
		"flavor":        "bucket",
		"head_seq":      stamp.HeadSeq,
		"head_hash":     stamp.HeadHash,
		"gen_time":      stamp.GenTime,
		"signer_kid":    stamp.SignerKid,
		"alg":           stamp.Alg,
		"signature":     stamp.Signature,
		"signer_public": string(pubPEM),
	}
	line, err := CanonicalJSON(record)
	if err != nil {
		return false, "", err
	}
	f, err := os.OpenFile(outPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return false, "", err
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		return false, "", err
	}
	return true, head, nil
}

func loadAnchorSigner(signerPath string) (Signer, []byte, error) {
	privData, err := os.ReadFile(signerPath)
	if err != nil {
		return nil, nil, err
	}
	priv, err := ParsePrivatePEM(privData)
	if err != nil {
		return nil, nil, err
	}
	pubPEM, err := PublicPEMFromPrivate(priv)
	if err != nil {
		return nil, nil, err
	}
	signer, err := NewDevSigner(privData, pubPEM, "anchor_signer")
	return signer, pubPEM, err
}

func cmdAnchor(args []string, stdout, stderr io.Writer) int {
	sinkDir, signerPath, outPath, intervalFlag := "", "", "", ""
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--sink", "--signer", "--out", "--interval":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "usage: agentid anchor --sink DIR --signer signer.pem --out anchors.jsonl [--interval 1h]")
				return 2
			}
			switch args[i] {
			case "--sink":
				sinkDir = args[i+1]
			case "--signer":
				signerPath = args[i+1]
			case "--out":
				outPath = args[i+1]
			case "--interval":
				intervalFlag = args[i+1]
			}
			i++
		default:
			fmt.Fprintf(stderr, "anchor: unknown argument %q\n", args[i])
			return 2
		}
	}
	if sinkDir == "" || signerPath == "" || outPath == "" {
		fmt.Fprintln(stderr, "usage: agentid anchor --sink DIR --signer signer.pem --out anchors.jsonl [--interval 1h]")
		return 2
	}
	var interval time.Duration
	if intervalFlag != "" {
		d, err := time.ParseDuration(intervalFlag)
		if err != nil || d <= 0 {
			fmt.Fprintf(stderr, "anchor: --interval must be a positive duration, got %q\n", intervalFlag)
			return 2
		}
		interval = d
	}
	signer, pubPEM, err := loadAnchorSigner(signerPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	runOnceErr := func() error {
		appended, head, err := anchorOnce(sinkDir, signer, pubPEM, outPath)
		if err != nil {
			return err
		}
		if appended {
			fmt.Fprintf(stdout, "anchored head %s -> %s\n", head, outPath)
		} else {
			fmt.Fprintf(stdout, "anchor: head %s unchanged, skipped\n", head)
		}
		return nil
	}
	if interval == 0 {
		if err := runOnceErr(); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return anchorLoop(ctx, interval, runOnceErr, func(msg string) {
		fmt.Fprintln(stderr, msg)
	})
}

// cmdDoctorDiscover registers one server's tools from a captured
// tools/list JSON and classifies each effect from its declared
// annotations (fail-closed). Writes tools.json + mandate.draft.json,
// dry-run only: nothing enforces until compiled and reviewed.
func cmdDoctorDiscover(toolsPath, server, outDir string, trustAnnotations bool, stdout, stderr io.Writer) int {
	data, err := os.ReadFile(toolsPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	value, err := DecodeJSON(data)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	tools, err := DiscoverTools(server, AsMap(value), trustAnnotations)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return writeDiscoveryDrafts(server, tools, outDir, stdout, stderr)
}

// cmdDoctorDiscoverLive spawns an MCP stdio server, fetches tools/list
// live, and writes the same discovery drafts as --discover (dry-run).
func cmdDoctorDiscoverLive(commandPath string, commandArgs []string, server, outDir string, trustAnnotations bool, stdout, stderr io.Writer) int {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, commandPath, commandArgs...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(stderr, "doctor --discover-live: start %s: %v\n", commandPath, err)
		return 1
	}
	result, fetchErr := FetchToolsList(stdin, stdoutPipe)
	_ = stdin.Close()
	_ = cmd.Wait() // child exits on stdin EOF; the context kills a hung one
	if fetchErr != nil {
		if ctx.Err() != nil {
			fmt.Fprintln(stderr, "doctor --discover-live: timed out")
		} else {
			fmt.Fprintln(stderr, fetchErr)
		}
		return 1
	}
	tools, err := DiscoverTools(server, result, trustAnnotations)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return writeDiscoveryDrafts(server, tools, outDir, stdout, stderr)
}

// cmdDoctorImportMatrix scans a project root for every supported harness,
// strictly parses each, writes dry-run drafts, and fails on cross-harness
// conflicts without discarding the drafts.
func cmdDoctorImportMatrix(root, outDir string, stdout, stderr io.Writer) int {
	found, conflicts, err := ImportHarnessMatrix(root)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if len(found) == 0 {
		fmt.Fprintln(stderr, "doctor --import-matrix: no supported harness config found under "+root)
		return 1
	}
	harnesses := make([]string, 0, len(found))
	for harness := range found {
		harnesses = append(harnesses, harness)
	}
	sort.Strings(harnesses)
	for _, harness := range harnesses {
		if err := WriteHarnessDraft(harness, found[harness], outDir); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}
	fmt.Fprintf(stdout, "imported %d harnesses from %s -> %s\n", len(harnesses), root, outDir)
	for _, harness := range harnesses {
		fmt.Fprintf(stdout, "  %s: %d servers\n", harness, len(found[harness]))
	}
	if len(conflicts) > 0 {
		fmt.Fprintln(stderr, "conflicts (same server, different endpoint across harnesses; resolve explicitly):")
		for _, conflict := range conflicts {
			fmt.Fprintln(stderr, "  "+conflict)
		}
		return 1
	}
	fmt.Fprintln(stderr, "warning: drafts use placeholder tools (side_effect, untrusted) - map real tools via tools/list before compiling")
	return 0
}

// cmdDoctorDiscoverLiveURL fetches tools/list from a streamable-HTTP MCP
// endpoint and writes discovery drafts (dry-run).
func cmdDoctorDiscoverLiveURL(endpoint, server, outDir string, trustAnnotations bool, stdout, stderr io.Writer) int {
	result, err := FetchToolsListHTTP(endpoint, nil)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	tools, err := DiscoverTools(server, result, trustAnnotations)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return writeDiscoveryDrafts(server, tools, outDir, stdout, stderr)
}

// writeDiscoveryDrafts writes tools.json + mandate.draft.json and the
// classification summary for a discovered tool set.
func writeDiscoveryDrafts(server string, tools []ToolMapping, outDir string, stdout, stderr io.Writer) int {
	draft := Mandate{
		AgentID:    "imported-agent",
		Principal:  PrincipalRef{Kind: "human", Subject: "operator"},
		Allow:      MandateAllow{Systems: []string{server}},
		ExpiresAt:  dateTimeNow().Add(90 * 24 * time.Hour).Format(timeLayout),
		Provenance: MandateProvenanceGenerated,
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	draftData, err := json.MarshalIndent(draft, "", "  ")
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	toolsData, err := json.MarshalIndent(tools, "", "  ")
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if err := os.WriteFile(filepath.Join(outDir, "mandate.draft.json"), append(draftData, '\n'), 0o644); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if err := os.WriteFile(filepath.Join(outDir, "tools.json"), append(toolsData, '\n'), 0o644); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stderr, "warning: stages are classified from server-declared annotations (unannotated = side_effect); review each tool before enforcing\n")
	for _, tool := range tools {
		fmt.Fprintf(stdout, "  %s: %s\n", tool.Name, tool.Stage)
	}
	fmt.Fprintf(stdout, "discovered %d tools from %s\ndraft mandate: %s\n", len(tools), server, filepath.Join(outDir, "mandate.draft.json"))
	return 0
}

// cmdDoctorImportMCP drafts mandate + tools from an MCP-client config
// ({mcpServers: {name: {command, args}}}): one placeholder tool per
// server (name = server, action = "<server>.call", stage read, no
// downstream URL so wrap forwards to the child). Placeholders are
// explicit: operators must map real tool names from the server's
// tools/list before compiling. Dry-run only — nothing enforces.
func cmdDoctorImportMCP(clientPath, outDir string, stdout, stderr io.Writer) int {
	data, err := os.ReadFile(clientPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	var names []string
	if value, err := DecodeJSON(data); err == nil {
		servers := AsMap(AsMap(value)["mcpServers"])
		if len(servers) == 0 {
			// VS Code shape: {servers: {...}} (.vscode/mcp.json).
			servers = AsMap(AsMap(value)["servers"])
		}
		if len(servers) == 0 {
			fmt.Fprintln(stderr, "doctor --import-mcp: no mcpServers/servers found in config")
			return 1
		}
		for name := range servers {
			names = append(names, name)
		}
		sort.Strings(names)
	} else {
		// Codex shape: TOML [mcp_servers.<name>] tables (subset parser).
		parsed, perr := parseCodexMCPServerNames(data)
		if perr != nil {
			fmt.Fprintf(stderr, "doctor --import-mcp: %v\n", perr)
			return 1
		}
		names = parsed
	}
	if len(names) == 0 {
		fmt.Fprintln(stderr, "doctor --import-mcp: no mcpServers/servers found in config")
		return 1
	}
	var tools []ToolMapping
	for _, name := range names {
		tools = append(tools, ToolMapping{
			Name: name, Action: name + ".call", System: name,
			ResourceType: "mcp_server", Stage: "read",
		})
	}
	draft := Mandate{
		AgentID:    "imported-agent",
		Principal:  PrincipalRef{Kind: "human", Subject: "operator"},
		Allow:      MandateAllow{Systems: names},
		ExpiresAt:  dateTimeNow().Add(90 * 24 * time.Hour).Format(timeLayout),
		Provenance: MandateProvenanceGenerated,
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	draftData, err := json.MarshalIndent(draft, "", "  ")
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	toolsData, err := json.MarshalIndent(tools, "", "  ")
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if err := os.WriteFile(filepath.Join(outDir, "mandate.draft.json"), append(draftData, '\n'), 0o644); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if err := os.WriteFile(filepath.Join(outDir, "tools.json"), append(toolsData, '\n'), 0o644); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stderr, "warning: tool names/actions are placeholders from server names — verify real tool names via tools/list and map them before compiling\n")
	fmt.Fprintf(stdout, "imported %d servers from %s\ndraft mandate: %s\n", len(tools), clientPath, filepath.Join(outDir, "mandate.draft.json"))
	return 0
}

func cmdDoctorImport(settingsPath, outDir string, stdout, stderr io.Writer) int {
	data, err := os.ReadFile(settingsPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	value, err := DecodeJSON(data)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	configPath := findAgentidHookConfig(AsMap(value))
	if configPath == "" {
		fmt.Fprintln(stderr, "doctor --import: no agentid claude-hook found in settings hooks.PreToolUse")
		return 1
	}
	wrapper, err := LoadMCPWrapper(configPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	cfg := wrapper.config
	if len(cfg.Chain) == 0 {
		fmt.Fprintln(stderr, "doctor --import: config has no delegation chain to draft from")
		return 1
	}
	leaf := cfg.Chain[len(cfg.Chain)-1]
	draft := Mandate{
		AgentID:    stringField(leaf.Actor, "id"),
		Principal:  legacyPrincipalRef(leaf.Subject), // import-only (P1-R14)
		ExpiresAt:  leaf.ExpiresAt,
		Provenance: MandateProvenanceGenerated,
	}
	var warnings []string
	seenSystems := map[string]bool{}
	var systems []string
	if rawPerms, ok := leaf.Constraints["permissions"].([]any); ok {
		for _, item := range rawPerms {
			sys := stringField(AsMap(item), "system")
			if sys != "" && !seenSystems[sys] {
				seenSystems[sys] = true
				systems = append(systems, sys)
			}
		}
	}
	sort.Strings(systems)
	draft.Allow.Systems = systems
	if raw, ok := leaf.Constraints["max_amount"].(map[string]any); ok {
		draft.Allow.Caps.MaxAmount = &MandateAmount{Value: stringValue(raw["value"]), Currency: stringValue(raw["currency"])}
	}
	if raw, ok := leaf.Constraints["budget"].(map[string]any); ok {
		if intValue(raw["period_seconds"]) == 2592000 {
			draft.Allow.Caps.MonthlySpendUSD = stringValue(raw["value"])
		} else {
			warnings = append(warnings, "source budget period is not 30d; monthly cap not imported")
		}
	}
	if raw, ok := leaf.Constraints["requires_human_approval_above"].(map[string]any); ok {
		draft.RequireApproval = []MandateApproval{{AboveUSD: stringValue(raw["value"])}}
		warnings = append(warnings, "approver not recorded in source delegation — set approvers in the draft before compiling")
	}
	warnings = append(warnings, "deny list not recorded in source config — review before compiling")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	draftData, err := json.MarshalIndent(draft, "", "  ")
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	toolsData, err := json.MarshalIndent(cfg.Tools, "", "  ")
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if err := os.WriteFile(filepath.Join(outDir, "mandate.draft.json"), append(draftData, '\n'), 0o644); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if err := os.WriteFile(filepath.Join(outDir, "tools.json"), append(toolsData, '\n'), 0o644); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	for _, w := range warnings {
		fmt.Fprintf(stderr, "warning: %s\n", w)
	}
	fmt.Fprintf(stdout, "imported %d tools from %s\ndraft mandate: %s\n", len(cfg.Tools), configPath, filepath.Join(outDir, "mandate.draft.json"))
	return 0
}

// findAgentidHookConfig scans Claude Code settings hooks.PreToolUse for an
// agentid claude-hook command and returns its --config path.
func findAgentidHookConfig(settings map[string]any) string {
	hooks := AsMap(settings["hooks"])
	preTool, _ := hooks["PreToolUse"].([]any)
	for _, entry := range preTool {
		for _, h := range AsSlice(AsMap(entry)["hooks"]) {
			hook := AsMap(h)
			args := AsSlice(hook["args"])
			joined := stringField(hook, "command")
			for _, a := range args {
				joined += " " + fmt.Sprint(a)
			}
			if !strings.Contains(joined, "claude-hook") {
				continue
			}
			for i, a := range args {
				if fmt.Sprint(a) == "--config" && i+1 < len(args) {
					return fmt.Sprint(args[i+1])
				}
			}
			if idx := strings.Index(joined, "--config"); idx >= 0 {
				rest := strings.TrimSpace(joined[idx+len("--config"):])
				if fields := strings.Fields(rest); len(fields) > 0 {
					return strings.Trim(fields[0], `"'`)
				}
			}
		}
	}
	return ""
}

func cmdDoctor(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "pilot" {
		return cmdDoctorPilot(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "coverage" {
		return cmdDoctorCoverageArgs(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "--alerts" {
		return cmdDoctorAlerts(args[1:], stdout, stderr)
	}
	path := ""
	importPath := ""
	importMCPPath := ""
	discoverPath := ""
	discoverServer := ""
	discoverLive := false
	discoverURL := ""
	trustAnnotations := false
	importMatrix := false
	matrixRoot := ""
	commandPath := ""
	var commandArgs []string
	importOut := ""
	coverageMode := false
	coverageOwner := ""
	coverageEgress := ""
	coverageOS := ""
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--coverage":
			coverageMode = true
		case "--egress-evidence-file":
			if i+1 >= len(args) {
				return 2
			}
			content, rerr := os.ReadFile(args[i+1])
			if rerr != nil {
				fmt.Fprintf(stderr, "egress evidence file: %v\n", rerr)
				return 1
			}
			if verr := ValidateEgressEvidenceContent(content); verr != nil {
				fmt.Fprintf(stderr, "egress evidence invalid: %v\n", verr)
				return 1
			}
			coverageEgress = "sha256:" + DigestSHA256(content)
			i++
		case "--os-evidence-file":
			if i+1 >= len(args) {
				return 2
			}
			content, rerr := os.ReadFile(args[i+1])
			if rerr != nil {
				fmt.Fprintf(stderr, "os evidence file: %v\n", rerr)
				return 1
			}
			if verr := ValidateOSConfEvidenceContent(content); verr != nil {
				fmt.Fprintf(stderr, "os evidence invalid: %v\n", verr)
				return 1
			}
			coverageOS = "sha256:" + DigestSHA256(content)
			i++
		case "--owner":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "usage: agentid doctor coverage --config <mcp.json> [--owner NAME] [--egress-evidence-file FILE] [--os-evidence-file FILE]")
				return 2
			}
			coverageOwner = args[i+1]
			i++
		case "--import":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "usage: agentid doctor [--config <mcp.json> | --import <settings.json> --out DIR]")
				return 2
			}
			importPath = args[i+1]
			i++
		case "--out":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "usage: agentid doctor [--config <mcp.json> | --import <settings.json> --out DIR]")
				return 2
			}
			importOut = args[i+1]
			i++
		case "--import-mcp":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "usage: agentid doctor --import-mcp <.mcp.json> --out DIR")
				return 2
			}
			importMCPPath = args[i+1]
			i++
		case "--discover":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "usage: agentid doctor --discover <tools-list.json> --server NAME --out DIR")
				return 2
			}
			discoverPath = args[i+1]
			i++
		case "--trust-annotations":
			trustAnnotations = true
		case "--discover-live":
			discoverLive = true
		case "--import-matrix":
			importMatrix = true
		case "--root":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "usage: agentid doctor --import-matrix --root DIR --out DIR")
				return 2
			}
			matrixRoot = args[i+1]
			i++
		case "--url":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "usage: agentid doctor --discover-live --url URL --server NAME --out DIR")
				return 2
			}
			discoverURL = args[i+1]
			i++
		case "--command":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "usage: agentid doctor --discover-live --command EXE [args...] --server NAME --out DIR")
				return 2
			}
			commandPath = args[i+1]
			i++
		case "--":
			commandArgs = args[i+1:]
			i = len(args)
		case "--server":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "usage: agentid doctor --discover <tools-list.json> --server NAME --out DIR")
				return 2
			}
			discoverServer = args[i+1]
			i++
		case "--config", "--file":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "usage: agentid doctor [--config] <mcp.json>")
				return 2
			}
			path = args[i+1]
			i++
		default:
			if strings.HasPrefix(args[i], "-") || path != "" {
				fmt.Fprintln(stderr, "usage: agentid doctor [--config] <mcp.json>")
				return 2
			}
			path = args[i]
		}
	}
	if importMatrix {
		if matrixRoot == "" || importOut == "" || discoverPath != "" || path != "" || importPath != "" || importMCPPath != "" || discoverLive {
			fmt.Fprintln(stderr, "usage: agentid doctor --import-matrix --root DIR --out DIR")
			return 2
		}
		return cmdDoctorImportMatrix(matrixRoot, importOut, stdout, stderr)
	}
	if discoverLive {
		if discoverServer == "" || importOut == "" || discoverPath != "" || path != "" || importPath != "" || importMCPPath != "" ||
			(commandPath == "") == (discoverURL == "") {
			fmt.Fprintln(stderr, "usage: agentid doctor --discover-live (--command EXE [args...] | --url URL) --server NAME --out DIR")
			return 2
		}
		if discoverURL != "" {
			return cmdDoctorDiscoverLiveURL(discoverURL, discoverServer, importOut, trustAnnotations, stdout, stderr)
		}
		return cmdDoctorDiscoverLive(commandPath, commandArgs, discoverServer, importOut, trustAnnotations, stdout, stderr)
	}
	if discoverPath != "" {
		if importOut == "" || discoverServer == "" || path != "" || importPath != "" || importMCPPath != "" {
			fmt.Fprintln(stderr, "usage: agentid doctor --discover <tools-list.json> --server NAME --out DIR")
			return 2
		}
		return cmdDoctorDiscover(discoverPath, discoverServer, importOut, trustAnnotations, stdout, stderr)
	}
	if importMCPPath != "" {
		if importOut == "" || path != "" || importPath != "" {
			fmt.Fprintln(stderr, "usage: agentid doctor --import-mcp <.mcp.json> --out DIR")
			return 2
		}
		return cmdDoctorImportMCP(importMCPPath, importOut, stdout, stderr)
	}
	if importPath != "" {
		if importOut == "" || path != "" {
			fmt.Fprintln(stderr, "usage: agentid doctor --import <settings.json> --out DIR")
			return 2
		}
		return cmdDoctorImport(importPath, importOut, stdout, stderr)
	}
	if coverageMode {
		if path == "" || importPath != "" || importMCPPath != "" || discoverPath != "" || importMatrix || discoverLive {
			fmt.Fprintln(stderr, "usage: agentid doctor coverage --config <mcp.json> [--owner NAME] [--egress-evidence-file FILE] [--os-evidence-file FILE]")
			return 2
		}
		return cmdDoctorCoverage(path, coverageOwner, coverageEgress, coverageOS, stdout, stderr)
	}
	if path == "" {
		fmt.Fprintln(stderr, "usage: agentid doctor [--config] <mcp.json>")
		return 2
	}
	// P17-R07: doctor hard-fails listing EVERY failure (bad keys AC-E001,
	// no delegation AC-E002, missing downstream credential AC-E003),
	// names only — never values.
	var failures []string
	unknownKeys := []string{}
	if data, rerr := readBoundedFile(path, maxBundleBytes); rerr == nil {
		if value, derr := DecodeJSON(data); derr == nil {
			unknownKeys = unknownConfigKeys(AsMap(value))
		}
	}
	for _, key := range unknownKeys {
		failures = append(failures, "AC-E001: unknown config key "+key)
	}
	if _, err := CheckMCPConfigFile(path); err != nil && len(unknownKeys) == 0 {
		failures = append(failures, "AC-E001: "+err.Error())
	}
	wrapper, err := LoadMCPWrapper(path)
	if err != nil {
		if len(unknownKeys) == 0 {
			failures = append(failures, "load failed: "+err.Error())
		}
		// Multi-failure listing continues from the raw document even
		// when the wrapper cannot load (credential envs by name only).
		if data, rerr := readBoundedFile(path, maxBundleBytes); rerr == nil {
			if value, derr := DecodeJSON(data); derr == nil {
				doc := AsMap(value)
				if stringField(doc, "delegations") == "" {
					failures = append(failures, "AC-E002: no delegation configured (delegations path empty)")
				}
				for _, raw := range AsSlice(doc["tools"]) {
					tool := AsMap(raw)
					// AC-E003 scopes to tools that actually resolve a gate
					// credential (downstream HTTP tools); child-forward
					// tools never resolve it in-gate.
					if stringField(tool, "downstream_url") == "" {
						continue
					}
					if envName := stringField(tool, "credential_env"); envName != "" && os.Getenv(envName) == "" {
						failures = append(failures, fmt.Sprintf("AC-E003: credential env %s (missing) for tool %s", envName, stringField(tool, "name")))
					}
				}
			}
		}
	} else {
		if len(wrapper.config.Chain) == 0 {
			failures = append(failures, "AC-E002: no delegation in chain")
		}
		for _, tool := range wrapper.config.Tools {
			if tool.DownstreamURL == "" && tool.Connector == nil {
				continue // child-forward: gate never resolves this credential
			}
			if tool.CredentialEnv != "" && os.Getenv(tool.CredentialEnv) == "" {
				failures = append(failures, fmt.Sprintf("AC-E003: credential env %s (missing) for tool %s", tool.CredentialEnv, tool.Name))
			}
		}
	}
	if len(failures) > 0 {
		fmt.Fprintln(stdout, "doctor: FAIL")
		for _, failure := range failures {
			fmt.Fprintf(stdout, "%s\n", failure)
		}
		return 1
	}
	cfg := wrapper.config
	unmappedPolicy := "deny (default)"
	if cfg.StrictUnmapped {
		unmappedPolicy = "deny (strict_unmapped)"
	} else if cfg.AllowUnmapped {
		unmappedPolicy = "allow (allow_unmapped legacy opt-in)"
	}
	mode := cfg.Mode
	if mode == "" {
		mode = OperatorModeEnforce
	}
	fmt.Fprintf(stdout, "doctor: %s\n", path)
	fmt.Fprintf(stdout, "mode: %s (unmapped: %s)\n", mode, unmappedPolicy)
	fmt.Fprintf(stdout, "tools: %d\n", len(cfg.Tools))
	var warnings []string
	for _, tool := range cfg.Tools {
		downstream := tool.DownstreamURL
		if downstream == "" {
			downstream = "child-forward (no downstream_url)"
		}
		credState := ""
		if tool.CredentialEnv != "" {
			if os.Getenv(tool.CredentialEnv) != "" {
				credState = " (set)"
			} else {
				credState = " (missing)"
				warnings = append(warnings, fmt.Sprintf("credential env %s (missing) for tool %s — downstream calls will fail missing_credential until set", tool.CredentialEnv, tool.Name))
			}
		}
		fmt.Fprintf(stdout, "  %s  %s@%s  stage=%s  downstream=%s  credential_env=%s%s\n",
			tool.Name, tool.Action, tool.System, tool.Stage, downstream, tool.CredentialEnv, credState)
	}
	fmt.Fprintf(stdout, "profile predicates: %s\n", strings.Join(cfg.Profile.Predicates, ", "))
	if cfg.AllowUnmapped && !cfg.StrictUnmapped {
		warnings = append(warnings, "allow_unmapped is on: unmapped hook tools allow by default (remove allow_unmapped or set \"strict_unmapped\": true to deny)")
	}
	for _, w := range warnings {
		fmt.Fprintf(stdout, "warning: %s\n", w)
	}
	return 0
}

func cmdConfig(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "check" {
		fmt.Fprintln(stderr, "usage: agentid config check [--file|--config] <mcp.json>")
		return 2
	}
	flagPath := ""
	positional := ""
	positionalCount := 0
	reject := false
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--file", "--config":
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "-") || flagPath != "" {
				reject = true
				break
			}
			flagPath = args[i+1]
			i++
		default:
			if strings.HasPrefix(args[i], "-") {
				reject = true
				break
			}
			positionalCount++
			positional = args[i]
		}
		if reject {
			break
		}
	}
	path := flagPath
	if path == "" {
		path = positional
	}
	if reject || path == "" || positionalCount > 1 || (flagPath != "" && positionalCount > 0) {
		fmt.Fprintln(stderr, "usage: agentid config check [--file|--config] <mcp.json>")
		return 2
	}
	summary, err := CheckMCPConfigFile(path)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 2
	}
	fmt.Fprintln(stdout, summary)
	return 0
}

// cmdCompile compiles a mandate JSON + tools JSON into a loadable
// wrapper bundle in --out (see CompileMandate).
// cmdSign signs a mandate file with one or more PEM private keys, writing a
// signed envelope (canonical mandate + a signature list). Repeating --signer
// appends a signature; the first signer is the mandate owner (P1-R07).
func cmdSign(args []string, stdout, stderr io.Writer) int {
	const usage = "usage: agentid sign --mandate MANDATE.json --signer signer.pem [--signer cosigner.pem] --out SIGNED.json"
	mandatePath, outPath := "", ""
	var signerPaths []string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--mandate", "--signer", "--out":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			switch args[i] {
			case "--mandate":
				mandatePath = args[i+1]
			case "--signer":
				signerPaths = append(signerPaths, args[i+1])
			case "--out":
				outPath = args[i+1]
			}
			i++
		default:
			fmt.Fprintf(stderr, "sign: unknown argument %q\n", args[i])
			return 2
		}
	}
	if mandatePath == "" || len(signerPaths) == 0 || outPath == "" {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	if err := SignMandateFile(mandatePath, signerPaths, outPath); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "signed mandate -> %s (%d signature(s))\n", outPath, len(signerPaths))
	return 0
}

func cmdCompile(args []string, stdout, stderr io.Writer) int {
	const usage = "usage: agentid compile --mandate MANDATE.json [--tools TOOLS.json] --out DIR [--draft] [--require-signed] [--trusted-signer pub.pem]... [--bundle-signer key.pem]... [--predecessor PREV.json] [--trust-baseline BASELINE.json] [--kill-switch-dir D] [--break-glass-dir D] [--recertification-dir D] [--lifecycle-trusted-keys FILE] [--trusted-approver-keys FILE] [--trusted-approver-roles FILE] [--approver-registry-source FILE] [--broker-secret-dir DIR] [--status-file FILE] [--key-paths PATH]..."
	mandatePath, toolsPath, outDir := "", "", ""
	predecessorPath := ""
	trustBaselinePath := ""
	killSwitchDir, breakGlassDir, recertificationDir, lifecycleTrustedKeys := "", "", "", ""
	attestationPath := ""
	trustedApproverKeysPath, trustedApproverRolesPath, approverRegistrySourcePath := "", "", ""
	var keyPathsOpt []string
	brokerSecretDirOpt, statusFileOpt, shadowReportPathOpt, packDigestOpt := "", "", "", ""
	requireSigned := false
	draft := false
	var trustedSignerPaths []string
	var bundleSignerPaths []string
	for i := 0; i < len(args); i++ {
		next := func() (string, bool) {
			if i+1 >= len(args) {
				return "", false
			}
			i++
			return args[i], true
		}
		switch args[i] {
		case "--draft":
			// Policy validity without installability: the output is marked,
			// and the gate refuses it when trust is missing (P1-R01).
			draft = true
		case "--require-signed":
			requireSigned = true
		case "--trusted-signer":
			v, ok := next()
			if !ok {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			trustedSignerPaths = append(trustedSignerPaths, v)
		case "--bundle-signer":
			v, ok := next()
			if !ok {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			bundleSignerPaths = append(bundleSignerPaths, v)
		case "--predecessor":
			v, ok := next()
			if !ok {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			predecessorPath = v
		case "--trust-baseline":
			v, ok := next()
			if !ok {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			trustBaselinePath = v
		case "--kill-switch-dir":
			v, ok := next()
			if !ok {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			killSwitchDir = v
		case "--break-glass-dir":
			v, ok := next()
			if !ok {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			breakGlassDir = v
		case "--recertification-dir":
			v, ok := next()
			if !ok {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			recertificationDir = v
		case "--attestation-file":
			v, ok := next()
			if !ok {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			attestationPath = v
		case "--trusted-approver-keys":
			v, ok := next()
			if !ok {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			trustedApproverKeysPath = v
		case "--trusted-approver-roles":
			v, ok := next()
			if !ok {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			trustedApproverRolesPath = v
		case "--broker-secret-dir":
			v, ok := next()
			if !ok {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			brokerSecretDirOpt = v
		case "--shadow-report-path":
			v, ok := next()
			if !ok {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			shadowReportPathOpt = v
		case "--pack-digest":
			v, ok := next()
			if !ok {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			packDigestOpt = v
		case "--status-file":
			v, ok := next()
			if !ok {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			statusFileOpt = v
		case "--key-paths":
			v, ok := next()
			if !ok {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			keyPathsOpt = append(keyPathsOpt, v)
		case "--approver-registry-source":
			v, ok := next()
			if !ok {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			approverRegistrySourcePath = v
		case "--lifecycle-trusted-keys":
			v, ok := next()
			if !ok {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			lifecycleTrustedKeys = v
		case "--mandate":
			v, ok := next()
			if !ok {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			mandatePath = v
		case "--tools":
			v, ok := next()
			if !ok {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			toolsPath = v
		case "--out":
			v, ok := next()
			if !ok {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			outDir = v
		default:
			fmt.Fprintf(stderr, "compile: unknown argument %q\n", args[i])
			return 2
		}
	}
	if mandatePath == "" || outDir == "" {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	opts := CompileOptions{RequireSigned: requireSigned, PredecessorPath: predecessorPath, Draft: draft,
		KillSwitchDir: killSwitchDir, BreakGlassDir: breakGlassDir,
		RecertificationDir: recertificationDir, LifecycleTrustedKeys: lifecycleTrustedKeys, AttestationPath: attestationPath, TrustedApproverKeysPath: trustedApproverKeysPath,
		TrustedApproverRolesPath: trustedApproverRolesPath, ApproverRegistrySource: approverRegistrySourcePath, KeyPaths: keyPathsOpt, BrokerSecretDir: brokerSecretDirOpt, StatusFilePath: statusFileOpt, ShadowReportPath: shadowReportPathOpt, PackDigest: packDigestOpt}
	if trustBaselinePath != "" {
		data, err := os.ReadFile(trustBaselinePath)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		var baseline TrustBaseline
		if err := DecodeJSONInto(data, &baseline); err != nil {
			fmt.Fprintf(stderr, "compile: trust baseline: %v\n", err)
			return 1
		}
		opts.TrustBaseline = &baseline
	}
	for _, signerPath := range trustedSignerPaths {
		pubData, err := os.ReadFile(signerPath)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		opts.TrustedSignerPubs = append(opts.TrustedSignerPubs, string(pubData))
	}
	for _, keyPath := range bundleSignerPaths {
		keyData, err := os.ReadFile(keyPath)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		priv, err := ParsePrivatePEM(keyData)
		if err != nil {
			fmt.Fprintf(stderr, "compile: bundle signer %s: %v\n", keyPath, err)
			return 1
		}
		pubPEM, err := PublicPEMFromPrivate(priv)
		if err != nil {
			fmt.Fprintf(stderr, "compile: bundle signer %s: %v\n", keyPath, err)
			return 1
		}
		bundleSigner, err := NewDevSigner(keyData, pubPEM, KeyFingerprint(pubPEM))
		if err != nil {
			fmt.Fprintf(stderr, "compile: bundle signer %s: %v\n", keyPath, err)
			return 1
		}
		opts.BundleSigners = append(opts.BundleSigners, bundleSigner)
	}
	digest, warnings, err := CompileMandateWithOptions(mandatePath, toolsPath, outDir, opts)
	if err != nil {
		fmt.Fprintln(stderr, "compile:", err)
		return 1
	}
	for _, w := range warnings {
		fmt.Fprintf(stderr, "warning: %s\n", w)
	}
	absOut, _ := filepath.Abs(outDir)
	if draft {
		fmt.Fprintf(stdout, "compiled draft %s bundle_digest=%s\n", absOut, digest)
		return 0
	}
	fmt.Fprintf(stdout, "compiled %s bundle_digest=%s\n", absOut, digest)
	return 0
}

// cmdMandate implements the mandate subcommands. `mandate import` converts
// the legacy three-artifact deployment into the v1 mandate that becomes its
// source, plus the tools registry it compiles with (P1-R14). Trust comes only
// from --trust-baseline: without it the mandate is a non-installable draft.
func cmdMandate(args []string, stdout, stderr io.Writer) int {
	const usage = "usage: agentid mandate import --from LEGACY_DIR --out DIR [--trust-baseline BASELINE.json]"
	if len(args) == 0 || args[0] != "import" {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	fromDir, outDir, baselinePath := "", "", ""
	for i := 1; i < len(args); i++ {
		next := func() (string, bool) {
			if i+1 >= len(args) {
				return "", false
			}
			i++
			return args[i], true
		}
		switch args[i] {
		case "--from":
			v, ok := next()
			if !ok {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			fromDir = v
		case "--out":
			v, ok := next()
			if !ok {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			outDir = v
		case "--trust-baseline":
			v, ok := next()
			if !ok {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			baselinePath = v
		default:
			fmt.Fprintf(stderr, "mandate import: unknown argument %q\n", args[i])
			return 2
		}
	}
	if fromDir == "" || outDir == "" {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	opts := LegacyImportOptions{}
	if baselinePath != "" {
		data, err := os.ReadFile(baselinePath)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		var baseline TrustBaseline
		if err := DecodeJSONInto(data, &baseline); err != nil {
			fmt.Fprintf(stderr, "mandate import: trust baseline: %v\n", err)
			return 1
		}
		opts.TrustBaseline = &baseline
	}
	imported, err := ImportLegacyDeployment(fromDir, opts)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	mandateData, err := json.MarshalIndent(imported.Mandate, "", "  ")
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	toolsData, err := json.MarshalIndent(imported.Tools, "", "  ")
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if err := os.WriteFile(filepath.Join(outDir, "mandate.json"), append(mandateData, '\n'), 0o644); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if err := os.WriteFile(filepath.Join(outDir, "tools.json"), append(toolsData, '\n'), 0o644); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	for _, line := range imported.Report.Mapped {
		fmt.Fprintf(stdout, "mapped: %s\n", line)
	}
	for _, line := range imported.Report.Unmappable {
		fmt.Fprintf(stderr, "unmappable: %s\n", line)
	}
	for _, line := range imported.Report.Warnings {
		fmt.Fprintf(stderr, "warning: %s\n", line)
	}
	trust := "none (non-installable draft)"
	if opts.TrustBaseline != nil {
		trust = "inherited from the operator baseline"
	}
	fmt.Fprintf(stdout, "imported %s -> %s (provenance imported, trust %s)\n",
		fromDir, filepath.Join(outDir, "mandate.json"), trust)
	return 0
}

// cmdMintDev writes local dev keys, a delegation, the stock example
// profile, and an MCP wrapper config into --out. It exists so the
// hands-on guide (docs/TRY-IT.md) needs no second-language bootstrap:
// everything after this command is the same Go gate. Dev keys only.
func cmdMintDev(args []string, stdout, stderr io.Writer) int {
	outDir := "agentid-dev"
	minutes := 60
	force := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--out":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "usage: agentid mint-dev [--out DIR] [--minutes N] [--force]")
				return 2
			}
			outDir = args[i+1]
			i++
		case "--force":
			force = true
		case "--minutes":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "usage: agentid mint-dev [--out DIR] [--minutes N] [--force]")
				return 2
			}
			n, err := strconv.Atoi(args[i+1])
			if err != nil || n <= 0 || n > 1440 {
				fmt.Fprintln(stderr, "mint-dev: --minutes must be an integer in 1..1440")
				return 2
			}
			minutes = n
			i++
		default:
			fmt.Fprintf(stderr, "mint-dev: unknown argument %q\n", args[i])
			return 2
		}
	}
	absOut, err := filepath.Abs(outDir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if !force {
		if _, err := os.Stat(filepath.Join(absOut, "signer.pem")); err == nil {
			fmt.Fprintln(stderr, "mint-dev: signer.pem already exists in "+absOut+" — refusing to overwrite keys (use --force to rotate dev keys)")
			return 2
		}
	}
	if err := os.MkdirAll(absOut, 0o755); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	signer, err := NewDevSigner(priv, pub, "dev_signer")
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	subject := map[string]any{"type": "human", "id": "try-it|operator"}
	constraints := map[string]any{
		"permissions": []any{
			map[string]any{"action": "ad.credit.purchase", "system": "meta-ads"},
			map[string]any{"action": "support.ticket.lookup", "system": "zendesk"},
			map[string]any{"action": "support.ticket.echo", "system": "zendesk"},
		},
	}
	delegation, err := CreateDelegation(nil, subject, "try-it-agent", constraints,
		dateTimeNow().Add(time.Duration(minutes)*time.Minute).Format(timeLayout), DelegationOptions{
			Signer: signer,
			Attestor: attest.DevAttestor{
				SPIFFEID:  "spiffe://example.trust/agent/try-it-agent",
				PublicKey: pub,
			},
			ActorPublicPEM: pub,
		})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	delegationLine, err := CanonicalJSON(delegation.ToMap())
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	profileData, err := CanonicalJSON(ExampleProfile().document())
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	tools := []ToolMapping{
		{Name: "lookup_ticket", Action: "support.ticket.lookup", System: "zendesk",
			ResourceType: "ticket", ResourceIDField: "ticket_id",
			AllowedArgs: []string{"ticket_id"}, Stage: "read", Provenance: "trusted", Effect: "read",
			CredentialEnv: "TRYIT_DOWNSTREAM_TOKEN",
			DownstreamURL: "http://127.0.0.1:18091/", DownstreamMethod: "POST"},
		{Name: "echo_via_child", Action: "support.ticket.echo", System: "zendesk",
			ResourceType: "ticket", ResourceIDField: "ticket_id",
			AllowedArgs: []string{"ticket_id", "text"}, Stage: "read", Provenance: "trusted", Effect: "read",
			CredentialEnv: "TRYIT_DOWNSTREAM_TOKEN"},
		{Name: "purchase_ads", Action: "ad.credit.purchase", System: "meta-ads",
			ResourceType: "ad_credit_account", ResourceIDField: "account",
			AllowedArgs: []string{"account", "amount", "currency"}, Stage: "side_effect", Provenance: "trusted", Effect: "spend",
			CredentialEnv: "TRYIT_DOWNSTREAM_TOKEN",
			DownstreamURL: "http://127.0.0.1:19999/", DownstreamMethod: "POST"},
	}
	config := MCPConfigFile{
		Mode:        "enforce",
		Tools:       tools,
		Delegations: filepath.Join(absOut, "delegations.jsonl"),
		Profile:     filepath.Join(absOut, "profile.json"),
		RootKey:     filepath.Join(absOut, "root.pem"),
		SignerKey:   filepath.Join(absOut, "signer.pem"),
	}
	configData, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	writes := []struct {
		name string
		data []byte
		perm os.FileMode
	}{
		{"signer.pem", priv, 0o600},
		{"root.pem", pub, 0o644},
		{"delegations.jsonl", append(delegationLine, '\n'), 0o644},
		{"profile.json", append(profileData, '\n'), 0o644},
		{"mcp.json", append(configData, '\n'), 0o644},
	}
	for _, w := range writes {
		if err := os.WriteFile(filepath.Join(absOut, w.name), w.data, w.perm); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}
	// WriteFile perm is ignored for pre-existing files; enforce explicitly.
	if err := os.Chmod(filepath.Join(absOut, "signer.pem"), 0o600); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintln(stderr, "mint-dev: local dev keys only — NOT FOR PRODUCTION; use ExternalSigner with a KMS/HSM adapter.")
	fmt.Fprintf(stdout, "minted %s\n", absOut)
	return 0
}

func cmdProfile(stdout io.Writer) int {
	profile := ExampleProfile()
	data, err := CanonicalJSON(profile.document())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	digest, _ := profile.Digest()
	fmt.Fprintf(stdout, "%s\ndigest=%s\n", data, digest)
	return 0
}

type demoBundle struct {
	ledger        *Ledger
	delegation    Delegation
	approval      map[string]any
	signer        Signer
	denial        *Receipt
	allowed       *Receipt
	denialResult  ValidationResult
	allowedResult ValidationResult
}

func buildDemoLedger() (*demoBundle, error) {
	privatePEM, publicPEM, err := GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	signer, err := NewDevSigner(privatePEM, publicPEM, "demo_signer")
	if err != nil {
		return nil, err
	}
	subject := map[string]any{"type": "human", "id": "oidc|acme-retail|usr_8842"}
	constraints := map[string]any{
		"permissions": []any{map[string]any{
			"action": "ad.credit.purchase", "system": "meta-ads"}},
		"max_amount":                    map[string]any{"value": "2000.00", "currency": "USD"},
		"requires_human_approval_above": map[string]any{"value": "500.00", "currency": "USD"},
	}
	delegation, err := CreateDelegation(nil, subject, "marketing-agent", constraints,
		dateTimeNow().Add(30*time.Minute).Format(timeLayout), DelegationOptions{
			Signer: signer,
			Attestor: attest.DevAttestor{
				SPIFFEID:  "spiffe://example.trust/agent/marketing-agent",
				PublicKey: publicPEM,
			},
			ActorPublicPEM: publicPEM,
		})
	if err != nil {
		return nil, err
	}
	ledger := &Ledger{}
	denial, denialResult, err := Act(ledger, []Delegation{delegation}, map[string]any{
		"action": "ad.credit.purchase", "system": "meta-ads", "amount": 4500,
		"currency": "USD", "resource_type": "ad_credit_account",
		"resource_id": "acme_retail_meta", "external_ref": "meta_ad_order_993812",
		"personal_data_refs": []any{"cust_4471"},
	}, ExampleProfile(), publicPEM, ActOptions{Signer: signer})
	if err != nil {
		return nil, err
	}
	reviewerPEM, reviewerPub, err := GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	reviewer, err := NewDevSigner(reviewerPEM, reviewerPub, "demo_reviewer")
	if err != nil {
		return nil, err
	}
	demoDigest, err := EnvelopeDigest(map[string]any{
		"action": "ad.credit.purchase", "system": "meta-ads", "amount": 2000,
		"currency": "USD", "resource_type": "ad_credit_account",
		"resource_id": "acme_retail_meta", "external_ref": "meta_ad_order_993813",
		"personal_data_refs": []any{"cust_4471"},
	})
	if err != nil {
		return nil, err
	}
	approval, err := SignApproval(map[string]any{
		"id": "apr_01DEMO", "delegation_id": delegation.ID,
		"action": "ad.credit.purchase", "amount": "2000.00",
		"approver": "oidc|acme-retail|usr_8842", "nonce": "nonce-demo", "expires_at": "2030-01-01T00:00:00Z",
		"envelope_digest": demoDigest,
	}, reviewer)
	if err != nil {
		return nil, err
	}
	allowed, allowedResult, err := Act(ledger, []Delegation{delegation}, map[string]any{
		"action": "ad.credit.purchase", "system": "meta-ads", "amount": 2000,
		"currency": "USD", "resource_type": "ad_credit_account",
		"resource_id": "acme_retail_meta", "external_ref": "meta_ad_order_993813",
		"personal_data_refs": []any{"cust_4471"},
	}, ExampleProfile(), publicPEM, ActOptions{Signer: signer, Approval: approval})
	if err != nil {
		return nil, err
	}
	return &demoBundle{ledger: ledger, delegation: delegation, approval: approval,
		signer: signer, denial: denial, allowed: allowed,
		denialResult: denialResult, allowedResult: allowedResult}, nil
}

func cmdDemo(stdout, stderr io.Writer) int {
	fmt.Fprintln(stderr, "DevSigner uses a local private key — NOT FOR PRODUCTION; use ExternalSigner with a KMS/HSM adapter.")
	bundle, err := buildDemoLedger()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintln(stdout, "agentid — the full lifecycle, running against real Go code")
	fmt.Fprintf(stdout, "\n1. Human grants authority: %s (kid %s)\n",
		bundle.delegation.ID, bundle.delegation.Signature.Kid)
	fmt.Fprintf(stdout, "2. Over-cap action: %s — %s (receipt %s)\n",
		bundle.denialResult.Outcome, bundle.denialResult.Reason, bundle.denial.ID)
	fmt.Fprintf(stdout, "3. Within authority: %s (receipt %s)\n",
		bundle.allowedResult.Outcome, bundle.allowed.ID)
	fmt.Fprintf(stdout, "4. Four questions: agent=%s, subject=%s, credential=%s, approval=%s\n",
		stringField(bundle.allowed.Actor, "spiffe_id"),
		principalSubject(bundle.delegation.Subject),
		stringField(bundle.allowed.Actor, "credential_kid"),
		stringField(bundle.approval, "id"))
	bundle.ledger.Receipts[0].Action = "social.post.publish"
	problems := bundle.ledger.VerifyChain(bundle.ledger.SignerKeys)
	fmt.Fprintf(stdout, "5. Tampered receipt: signatures + hash chain verify: %t (%s)\n",
		len(problems) == 0, firstProblem(problems))
	return 0
}

func cmdQuickstart(args []string, stdout, stderr io.Writer) int {
	outDir := ""
	for i := 0; i < len(args); i++ {
		if args[i] == "--out" && i+1 < len(args) {
			i++
			outDir = args[i]
		}
	}
	if outDir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		outDir = filepath.Join(home, ".agentid", "quickstart")
	}

	result, err := RunQuickstart(outDir, "")
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if !result.Verified {
		fmt.Fprintln(stderr, "offline verification failed")
		return 1
	}
	fmt.Fprintf(stdout, "first receipt: %s\n", result.FirstReceipt)
	fmt.Fprintf(stdout, "first denied receipt: %s\n", result.DeniedReceipt)
	record := result.ActivationRecord
	fmt.Fprintf(stdout, "activation: method=%s environment=%s time_to_first_denied=%s denied_receipt=%s\n",
		record.Method, record.Environment, record.ElapsedToFirstDenied.Truncate(time.Millisecond), record.FirstDeniedReceiptID)
	fmt.Fprintf(stdout, "blocked calls: %d\n", result.BlockedCalls)
	fmt.Fprintf(stdout, "downstream executed: %d call(s)\n", result.DownstreamCallsAllowed)
	fmt.Fprintf(stdout, "downstream_calls_denied=%d\n", result.DownstreamCallsDenied)
	fmt.Fprintf(stdout, "downstream_calls_allowed=%d\n", result.DownstreamCallsAllowed)
	fmt.Fprintf(stdout, "bundle: %s\n", result.BundlePath)
	fmt.Fprintln(stdout, "verify: offline VERIFIED")
	fmt.Fprintf(stdout, "elapsed: %s\n", result.Elapsed.Truncate(time.Millisecond))
	return 0
}

func firstProblem(problems []string) string {
	if len(problems) == 0 {
		return "none"
	}
	return problems[0]
}

func loadLedgerFile(path string) (*Ledger, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	ledger := &Ledger{}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		value, err := DecodeJSON([]byte(line))
		if err != nil {
			return nil, err
		}
		receipt := ReceiptFromMap(AsMap(value))
		if err := ledger.Append(&receipt); err != nil {
			return nil, err
		}
	}
	return ledger, nil
}

func writeReceipts(path string, ledger *Ledger) error {
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	defer file.Close()
	encoder := json.NewEncoder(file)
	encoder.SetEscapeHTML(false)
	for _, receipt := range ledger.Receipts {
		if err := encoder.Encode(receipt.ToMap()); err != nil {
			return err
		}
	}
	return nil
}

func appendAnchor(path string, record map[string]any) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer file.Close()
	data, err := CanonicalJSON(record)
	if err != nil {
		return err
	}
	_, err = file.Write(append(data, '\n'))
	return err
}

func cmdVerifyAnchor(args []string, stdout io.Writer) int {
	anchorPath, ledgerPath := "", ""
	for i := 0; i < len(args); i++ {
		if args[i] == "--file" && i+1 < len(args) {
			i++
			anchorPath = args[i]
		}
		if args[i] == "--ledger" && i+1 < len(args) {
			i++
			ledgerPath = args[i]
		}
	}
	if anchorPath == "" || ledgerPath == "" {
		fmt.Fprintln(os.Stderr, "verify-anchor requires --file and --ledger")
		return 2
	}
	anchors, err := LoadAnchors(anchorPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	ledger, err := loadLedgerFile(ledgerPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	ok := 0
	for _, anchor := range anchors {
		problems := VerifyAnchor(anchor, ledger)
		if len(problems) == 0 {
			ok++
			fmt.Fprintf(stdout, "anchor[%d] VERIFIED head=%s\n", ok, shortHash(stringField(anchor, "head_hash")))
		} else {
			fmt.Fprintf(stdout, "anchor[%d] FAILED: %s\n", ok+1, firstProblem(problems))
		}
	}
	fmt.Fprintf(stdout, "%d/%d anchors verify\n", ok, len(anchors))
	if ok != len(anchors) {
		return 1
	}
	return 0
}

func cmdEvidence(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: agentid evidence <export|verify|provision-bucket>")
		return 2
	}
	switch args[0] {
	case "export":
		outPath := "evidence-bundle.json"
		demo := false
		ledgerPath, delegationsPath, profilePath := "", "", ""
		keysPath := ""
		anchorsPath := ""
		for i := 1; i < len(args); i++ {
			switch args[i] {
			case "--demo":
				demo = true
			case "--out":
				if i+1 < len(args) {
					i++
					outPath = args[i]
				}
			case "--ledger":
				if i+1 < len(args) {
					i++
					ledgerPath = args[i]
				}
			case "--delegations":
				if i+1 < len(args) {
					i++
					delegationsPath = args[i]
				}
			case "--profile":
				if i+1 < len(args) {
					i++
					profilePath = args[i]
				}
			case "--anchors":
				if i+1 < len(args) {
					i++
					anchorsPath = args[i]
				}
			case "--keys":
				if i+1 < len(args) {
					i++
					keysPath = args[i]
				}
			}
		}
		profile := ExampleProfile()
		var ledger *Ledger
		var delegations []Delegation
		var statusTokens []string
		extraKeys := map[string]string{}
		if demo {
			bundle, err := buildDemoLedger()
			if err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			ledger = bundle.ledger
			delegations = []Delegation{bundle.delegation}
			token, err := BuildStatusToken("https://example.invalid/status",
				[]int{0x00, 0x01}, bundle.signer,
				int(dateTimeNow().Unix()), int(dateTimeNow().Unix())+600, 300, 1)
			if err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			statusTokens = append(statusTokens, token)
		} else if ledgerPath != "" {
			loaded, err := loadLedgerFile(ledgerPath)
			if err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			ledger = loaded
			if keysPath != "" {
				keysData, kerr := readBoundedFile(keysPath, maxBundleBytes)
				if kerr != nil {
					fmt.Fprintln(stderr, kerr)
					return 1
				}
				seeded := map[string]string{}
				if derr := DecodeJSONInto(keysData, &seeded); derr != nil {
					fmt.Fprintln(stderr, derr)
					return 1
				}
				if ledger.SignerKeys == nil {
					ledger.SignerKeys = map[string]string{}
				}
				for kid, material := range seeded {
					ledger.SignerKeys[kid] = material
				}
			}
			if profilePath != "" {
				data, err := os.ReadFile(profilePath)
				if err != nil {
					fmt.Fprintln(stderr, err)
					return 1
				}
				value, err := DecodeJSON(data)
				if err != nil {
					fmt.Fprintln(stderr, err)
					return 1
				}
				profile, err = ProfileFromMap(AsMap(value))
				if err != nil {
					fmt.Fprintln(stderr, err)
					return 1
				}
			}
			if delegationsPath != "" {
				data, err := os.ReadFile(delegationsPath)
				if err != nil {
					fmt.Fprintln(stderr, err)
					return 1
				}
				for _, line := range strings.Split(string(data), "\n") {
					if strings.TrimSpace(line) == "" {
						continue
					}
					value, err := DecodeJSON([]byte(line))
					if err != nil {
						fmt.Fprintln(stderr, err)
						return 1
					}
					delegation, err := DelegationFromMap(AsMap(value))
					if err != nil {
						fmt.Fprintln(stderr, err)
						return 1
					}
					delegations = append(delegations, delegation)
					for kid, material := range delegation.SignerKeys {
						extraKeys[kid] = material
					}
				}
			}
		} else {
			fmt.Fprintln(stderr, "evidence export requires --demo or --ledger")
			return 2
		}
		var anchors []map[string]any
		if anchorsPath != "" {
			loaded, err := LoadAnchors(anchorsPath)
			if err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			anchors = loaded
		}
		bundle, err := BuildEvidenceBundle("default", ledger, delegations, profile,
			anchors, statusTokens, extraKeys)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if err := WriteBundle(outPath, bundle); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintf(stdout, "wrote %s (digest %v, %d receipts)\n",
			outPath, bundle.Manifest["digest"], len(bundle.Receipts))
		return 0
	case "provision-bucket":
		bucket, region := "", ""
		objectLock := false
		for i := 1; i < len(args); i++ {
			switch args[i] {
			case "--bucket", "--region":
				if i+1 >= len(args) {
					fmt.Fprintln(stderr, "usage: agentid evidence provision-bucket --bucket NAME [--region R] [--object-lock]")
					return 2
				}
				if args[i] == "--bucket" {
					bucket = args[i+1]
				} else {
					region = args[i+1]
				}
				i++
			case "--object-lock":
				objectLock = true
			default:
				fmt.Fprintf(stderr, "evidence provision-bucket: unknown argument %q\n", args[i])
				return 2
			}
		}
		if bucket == "" {
			fmt.Fprintln(stderr, "usage: agentid evidence provision-bucket --bucket NAME [--region R] [--object-lock]")
			return 2
		}
		if err := ProvisionObjectLockBucket(os.Getenv("AGENTID_S3_ENDPOINT"), bucket, region, objectLock); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		lockNote := ""
		if objectLock {
			lockNote = " with Object Lock enabled"
		}
		fmt.Fprintf(stdout, "provisioned bucket %s%s\n", bucket, lockNote)
		return 0
	case "verify":
		path := ""
		requireAnchors := false
		trustedKeysFile := ""
		historical := false
		selfConsistent := false
		for i := 1; i < len(args); i++ {
			if args[i] == "--file" && i+1 < len(args) {
				i++
				path = args[i]
			}
			if args[i] == "--require-anchors" {
				requireAnchors = true
			}
			if args[i] == "--historical" {
				historical = true
			}
			if args[i] == "--self-consistent" {
				selfConsistent = true
			}
			if args[i] == "--keys" && i+1 < len(args) {
				i++
				trustedKeysFile = args[i]
			}
		}
		if path == "" {
			fmt.Fprintln(stderr, "evidence verify requires --file")
			return 2
		}
		bundle, err := LoadEvidenceBundle(path)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		var problems []string
		if trustedKeysFile != "" {
			keysJSON, err := os.ReadFile(trustedKeysFile)
			if err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			trustedKeys := map[string]string{}
			if err := DecodeJSONInto(keysJSON, &trustedKeys); err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			problems = VerifyEvidenceBundleTrustedKeys(bundle, trustedKeys)
		} else {
			problems = VerifyEvidenceBundle(bundle)
		}
		if requireAnchors && len(bundle.Anchors) == 0 {
			problems = append(problems, "no anchors; --require-anchors")
		}
		// P14-R09/VF-E001: problems consisting solely of missing signer
		// keys are not_checked -> UNVERIFIED (exit 2), never INVALID.
		hardProblems, keyProblems := classifyVerifyProblems(problems)
		if len(hardProblems) > 0 {
			for _, problem := range hardProblems {
				fmt.Fprintf(stdout, "FAILED: %s\n", problem)
			}
			keyModeEarly := "pinned_keys"
			if trustedKeysFile == "" && !selfConsistent {
				keyModeEarly = "unverified_keys_not_pinned"
			} else if selfConsistent {
				keyModeEarly = "self_consistency_only"
			}
			fmt.Fprintf(stdout, "key_mode=%s\n", keyModeEarly)
			fmt.Fprintln(stdout, "authority_now=UNKNOWN (not evaluated: invalid bundle)")
			fmt.Fprintf(stdout, "evidence bundle INVALID (%d receipts, %d delegations, %d anchors, %d status tokens)\n",
				len(bundle.Receipts), len(bundle.Delegations), len(bundle.Anchors), len(bundle.StatusTokens))
			return 1
		}
		missingKeys := len(keyProblems) > 0
		for _, problem := range keyProblems {
			fmt.Fprintf(stdout, "not_checked signer_keys: %s\n", problem)
		}
		// P14-R05: bundle-supplied keys are never trusted by default; the
		// caller must pin keys (--keys) or explicitly request
		// self-consistency-only mode (--self-consistent).
		untrustedKeys := trustedKeysFile == "" && !selfConsistent
		keyMode := "pinned_keys"
		if selfConsistent {
			keyMode = "self_consistency_only"
		} else if untrustedKeys {
			keyMode = "unverified_keys_not_pinned"
		}
		fmt.Fprintf(stdout, "key_mode=%s\n", keyMode)
		receipts := make([]Receipt, 0, len(bundle.Receipts))
		for _, raw := range bundle.Receipts {
			receipts = append(receipts, ReceiptFromMap(AsMap(raw)))
		}
		pqComplete, pqPending := PQLegSummary(receipts)
		// P4-R08: state the relied status age per token and never present
		// past-max-age status as currently valid, nor a referenced
		// revocation as valid. The historical record stays intact; only
		// the authority-now claim is refused (exit 3, like a pending PQ leg).
		statusAgeDowngrade := false
		anyRevoked, anyUnverifiable := false, false
		for _, entry := range OfflineStatusReport(bundle, time.Now()) {
			if entry.MissingReference {
				fmt.Fprintf(stdout, "status_ref[%s#%d]: status_validity=%s (no bundled status token for referenced delegation index)\n",
					entry.URI, entry.RefIndex, entry.Label)
				statusAgeDowngrade = true
				anyUnverifiable = true
				continue
			}
			fmt.Fprintf(stdout, "status_token[%d]: status_age=%ds max_age=%ds status_validity=%s iat=%d uri=%s\n",
				entry.Index, entry.AgeSeconds, entry.MaxAgeSeconds, entry.Label, entry.IssuedAt, entry.URI)
			switch entry.Label {
			case OfflineStatusRevoked:
				fmt.Fprintf(stdout, "status_token[%d]: REVOKED at referenced delegation index; historical record intact, current authority refused\n", entry.Index)
				statusAgeDowngrade = true
				anyRevoked = true
			case OfflineStatusUnverifiable:
				statusAgeDowngrade = true
				anyUnverifiable = true
			case OfflineStatusCurrent:
			default:
				statusAgeDowngrade = true
			}
		}
		// P14-R06/R07: authority_now reported explicitly; stale/revoked/
		// unverifiable status refuses the authority-now claim (UNVERIFIED,
		// exit 2) unless --historical, which keeps the historical verdict
		// but still labels authority_now=VALID_AT_DECISION_TIME/UNKNOWN.
		authorityNow := "CURRENT"
		switch {
		case anyRevoked || anyUnverifiable:
			authorityNow = "UNKNOWN"
		case statusAgeDowngrade:
			authorityNow = "VALID_AT_DECISION_TIME"
		}
		fmt.Fprintf(stdout, "authority_now=%s\n", authorityNow)
		unverified := untrustedKeys || missingKeys || (statusAgeDowngrade && !historical)
		if untrustedKeys {
			fmt.Fprintln(stdout, "not_checked signer_keys: no trusted keys supplied (pin with --keys or pass --self-consistent)")
		}
		verdict := "VERIFIED"
		switch {
		case unverified:
			if anyRevoked {
				verdict = "UNVERIFIED (referenced status revoked now; historical record intact)"
			} else if anyUnverifiable {
				verdict = "UNVERIFIED (status unverifiable)"
			} else if statusAgeDowngrade {
				verdict = "UNVERIFIED (status past max-age; authority-now claim refused)"
			} else if missingKeys {
				verdict = "UNVERIFIED (signer key missing; not_checked)"
			} else {
				verdict = "UNVERIFIED (signer keys not pinned)"
			}
		case pqPending > 0:
			verdict = "VERIFIED_PRIMARY_PQ_PENDING"
		}
		fmt.Fprintf(stdout, "evidence bundle %s (%d receipts, %d delegations, %d anchors, %d status tokens; pq legs: %d complete, %d pending)\n",
			verdict, len(bundle.Receipts), len(bundle.Delegations), len(bundle.Anchors), len(bundle.StatusTokens), pqComplete, pqPending)
		return evidenceVerifyExitCode(false, pqPending, unverified)
	default:
		fmt.Fprintf(stderr, "unknown evidence command %q\n", args[0])
		return 2
	}
}

func cmdServe(args []string, stdout, stderr io.Writer) int {
	bundlePath, addr := "", "127.0.0.1:8080"
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--bundle":
			if i+1 < len(args) {
				i++
				bundlePath = args[i]
			}
		case "--addr":
			if i+1 < len(args) {
				i++
				addr = args[i]
			}
		}
	}
	if bundlePath == "" {
		fmt.Fprintln(stderr, "serve requires --bundle <evidence-bundle.json>")
		return 2
	}
	bundle, err := LoadEvidenceBundle(bundlePath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "mounting /receipts/verify, /v1/keys and /metrics on %s (caller-owned infrastructure)\n", addr)
	metrics := NewMetrics()
	return serveError(gateHTTPServer(addr, NewVerificationHandler(bundle.SignerKeys, metrics)).ListenAndServe())
}

// gateHTTPServer builds a bounded HTTP server (P18-R08 slowloris
// resistance): header read and idle timeouts always set; no overall
// ReadTimeout/WriteTimeout so long-lived SSE streams are unaffected.
func gateHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

func serveError(err error) int {
	if err == nil {
		return 0
	}
	fmt.Fprintln(os.Stderr, err)
	return 1
}

func cmdMCPServe(args []string, stdout, stderr io.Writer) int {
	configPath, addr, authEnv, approvalAuthEnv := "", "127.0.0.1:8090", "", ""
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--config":
			if i+1 < len(args) {
				i++
				configPath = args[i]
			}
		case "--addr":
			if i+1 < len(args) {
				i++
				addr = args[i]
			}
		case "--auth-token-env":
			if i+1 < len(args) {
				i++
				authEnv = args[i]
			}
		case "--approval-auth-token-env":
			if i+1 < len(args) {
				i++
				approvalAuthEnv = args[i]
			}
		}
	}
	if configPath == "" || authEnv == "" {
		fmt.Fprintln(stderr, "mcp-serve requires --config <file> and --auth-token-env <NAME>")
		return 2
	}
	authToken := os.Getenv(authEnv)
	if authToken == "" {
		fmt.Fprintf(stderr, "environment variable %s is not set\n", authEnv)
		return 2
	}
	wrapper, err := LoadMCPWrapper(configPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if !writeInitialShadowReport(wrapper, stderr) {
		return 1
	}
	startShadowExpiryTimer(wrapper, stderr, shadowTimerInterval)
	wrapper.SetAuthToken(authToken)
	if approvalAuthEnv != "" {
		approvalToken := os.Getenv(approvalAuthEnv)
		if approvalToken == "" {
			fmt.Fprintf(stderr, "environment variable %s is not set\n", approvalAuthEnv)
			return 2
		}
		wrapper.SetApprovalAuthToken(approvalToken)
	}
	installReloadSignal(wrapper, stderr)
	fmt.Fprintf(stdout, "MCP wrapper mounted on %s (authenticated; credentials held by wrapper; approvals at /v1/approvals; SIGHUP reloads the configuration)\n", addr)
	mux := http.NewServeMux()
	mux.Handle("/", NewMCPHandler(wrapper))
	approvalHandler := ApprovalHandler(wrapper)
	mux.Handle("/v1/approvals", approvalHandler)
	mux.Handle("/v1/approvals/", approvalHandler)
	return serveError(gateHTTPServer(addr, mux).ListenAndServe())
}

func cmdGateway(args []string, stdout, stderr io.Writer) int {
	configPath, addr, authEnv, downstream := "", "127.0.0.1:8090", "", ""
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--config":
			if i+1 < len(args) {
				i++
				configPath = args[i]
			}
		case "--addr":
			if i+1 < len(args) {
				i++
				addr = args[i]
			}
		case "--auth-token-env":
			if i+1 < len(args) {
				i++
				authEnv = args[i]
			}
		case "--downstream":
			if i+1 < len(args) {
				i++
				downstream = args[i]
			}
		}
	}
	if configPath == "" || authEnv == "" {
		fmt.Fprintln(stderr, "gateway requires --config <file> and --auth-token-env <NAME>")
		return 2
	}
	authToken := os.Getenv(authEnv)
	if authToken == "" {
		fmt.Fprintf(stderr, "environment variable %s is not set\n", authEnv)
		return 2
	}
	wrapper, err := LoadMCPWrapper(configPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if !writeInitialShadowReport(wrapper, stderr) {
		return 1
	}
	startShadowExpiryTimer(wrapper, stderr, shadowTimerInterval)
	wrapper.SetAuthToken(authToken)
	installReloadSignal(wrapper, stderr)
	gateway := NewMCPStreamableHTTPGateway(wrapper, downstream)
	fmt.Fprintf(stdout, "streamable-HTTP gateway on %s (authenticated; credentials held by wrapper; SIGHUP reloads the configuration)\n", addr)
	return serveError(gateHTTPServer(addr, gateway).ListenAndServe())
}

func cmdMockAds(args []string, stdout, stderr io.Writer) int {
	envName, addr := "MOCK_ADS_TOKEN", "127.0.0.1:8091"
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--credential-env":
			if i+1 < len(args) {
				i++
				envName = args[i]
			}
		case "--addr":
			if i+1 < len(args) {
				i++
				addr = args[i]
			}
		}
	}
	credential := os.Getenv(envName)
	if credential == "" {
		fmt.Fprintf(stderr, "environment variable %s is not set\n", envName)
		return 2
	}
	fmt.Fprintf(stdout, "mock meta-ads mounted on %s\n", addr)
	return serveError(gateHTTPServer(addr, MockMetaAdsHandler(credential)).ListenAndServe())
}

func cmdOTelDemo(args []string, stdout, stderr io.Writer) int {
	summary := false
	for _, arg := range args {
		if arg == "--summary" {
			summary = true
		}
	}
	bundle, err := buildDemoLedger()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	receipt := bundle.ledger.Receipts[1]
	trace := TraceContext{
		TraceID: stringField(receipt.Decision, "trace_id"),
		SpanID:  stringField(receipt.Decision, "span_id"),
	}
	spans := BuildEvidenceSpans(receipt, bundle.delegation, trace, false)
	mismatches := ReconcileEvidenceSpans(spans, bundle.ledger)
	result := map[string]any{"count": len(mismatches), "mismatches": mismatches}
	if summary {
		kinds := []string{}
		for _, span := range spans {
			kinds = append(kinds, stringField(span, "kind"))
		}
		fmt.Fprintf(stdout, "five spans: %s\n", strings.Join(kinds, ", "))
		fmt.Fprintf(stdout, "reconciliation: agentid.mismatch = %v\n", result["count"])
		fmt.Fprintln(stdout, "propagation: W3C traceparent + agentid authority tracestate")
		fmt.Fprintln(stdout, "PII: subject refs pseudonymous by default")
		return 0
	}
	data, _ := CanonicalJSON(map[string]any{
		"spans": spans, "reconciliation": result,
	})
	fmt.Fprintln(stdout, string(data))
	return 0
}

// cmdDoctorPilot validates a pilot evidence bundle (R10 slice a):
// digests, denominators, label agreement. Exit 1 unless valid; a
// synthetic-valid bundle exits 0 and is labelled synthetic in the
// verdict — never as production evidence.
func cmdDoctorPilot(args []string, stdout, stderr io.Writer) int {
	bundle := ""
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--bundle":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "usage: agentid doctor pilot --bundle DIR")
				return 2
			}
			bundle = args[i+1]
			i++
		default:
			fmt.Fprintf(stderr, "doctor pilot: unknown argument %q\n", args[i])
			return 2
		}
	}
	if bundle == "" {
		fmt.Fprintln(stderr, "usage: agentid doctor pilot --bundle DIR")
		return 2
	}
	verdict := CheckPilotBundle(bundle)
	data, err := json.MarshalIndent(verdict, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "doctor pilot: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, string(data))
	if !verdict.Valid {
		return 1
	}
	return 0
}

// cmdReputation signs a reputation file (R7 slices c/d). The gate
// verifies against explicitly trusted keys at load; signing is the
// security owner's act, mirroring pack sign.
func cmdReputation(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "sign" {
		fmt.Fprintln(stderr, "usage: agentid reputation sign --file reputation.json --key key.pem [--kid K] --out signed.json")
		return 2
	}
	values := map[string]string{}
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--file", "--key", "--kid", "--out":
			if i+1 >= len(args) {
				fmt.Fprintf(stderr, "reputation sign: %s requires a value\n", args[i])
				return 2
			}
			values[args[i]] = args[i+1]
			i++
		default:
			fmt.Fprintf(stderr, "reputation sign: unknown argument %q\n", args[i])
			return 2
		}
	}
	if values["--file"] == "" || values["--key"] == "" || values["--out"] == "" {
		fmt.Fprintln(stderr, "usage: agentid reputation sign --file reputation.json --key key.pem [--kid K] --out signed.json")
		return 2
	}
	data, err := readBoundedFile(values["--file"], maxBundleBytes)
	if err != nil {
		fmt.Fprintf(stderr, "reputation sign: %v\n", err)
		return 1
	}
	if _, err := DecodeJSON(data); err != nil {
		fmt.Fprintf(stderr, "reputation sign: %v\n", err)
		return 1
	}
	var file ReputationFile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&file); err != nil {
		fmt.Fprintf(stderr, "reputation sign: %v\n", err)
		return 1
	}
	if dec.More() {
		fmt.Fprintf(stderr, "reputation sign: trailing data after first JSON document\n")
		return 1
	}
	privData, err := os.ReadFile(values["--key"])
	if err != nil {
		fmt.Fprintf(stderr, "reputation sign: %v\n", err)
		return 1
	}
	priv, err := ParsePrivatePEM(privData)
	if err != nil {
		fmt.Fprintf(stderr, "reputation sign: %v\n", err)
		return 1
	}
	pubPEM, err := PublicPEMFromPrivate(priv)
	if err != nil {
		fmt.Fprintf(stderr, "reputation sign: %v\n", err)
		return 1
	}
	kid := values["--kid"]
	if kid == "" {
		kid = KeyFingerprint(pubPEM)
	}
	signer, err := NewDevSigner(privData, pubPEM, kid)
	if err != nil {
		fmt.Fprintf(stderr, "reputation sign: %v\n", err)
		return 1
	}
	if err := SignReputationFile(&file, signer); err != nil {
		fmt.Fprintf(stderr, "reputation sign: %v\n", err)
		return 1
	}
	out, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "reputation sign: %v\n", err)
		return 1
	}
	if err := os.WriteFile(values["--out"], append(out, '\n'), 0o644); err != nil {
		fmt.Fprintf(stderr, "reputation sign: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "reputation file signed (kid %s) -> %s\n", kid, values["--out"])
	return 0
}

// cmdDoctorAlerts is the pull-first R9 slice-(a) alert surface:
// drift + unmapped tools + mandate expiry + recert-due as JSON events
// for an operator scheduler. Exit 1 when any event fires.
func cmdDoctorAlerts(args []string, stdout, stderr io.Writer) int {
	values := map[string]string{}
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--config", "--registrations", "--mandate", "--role", "--out", "--sink", "--deny-spike-threshold", "--deny-spike-tail":
			if i+1 >= len(args) {
				fmt.Fprintf(stderr, "doctor --alerts: %s requires a value\n", args[i])
				return 2
			}
			values[args[i]] = args[i+1]
			i++
		default:
			fmt.Fprintf(stderr, "doctor --alerts: unknown argument %q\n", args[i])
			return 2
		}
	}
	if values["--config"] == "" {
		fmt.Fprintln(stderr, "usage: agentid doctor --alerts --config mcp.json [--registrations DIR] [--mandate mandate.json] [--role NAME] [--out FILE] [--sink DIR --deny-spike-threshold N [--deny-spike-tail N]]")
		return 2
	}
	wrapper, err := LoadMCPWrapper(values["--config"])
	if err != nil {
		fmt.Fprintf(stderr, "doctor --alerts: %v\n", err)
		return 1
	}
	var mandate *Mandate
	if path := values["--mandate"]; path != "" {
		data, err := readBoundedFile(path, maxBundleBytes)
		if err != nil {
			fmt.Fprintf(stderr, "doctor --alerts: %v\n", err)
			return 1
		}
		parsed := &Mandate{}
		if err := DecodeJSONInto(data, parsed); err != nil {
			fmt.Fprintf(stderr, "doctor --alerts: mandate: %v\n", err)
			return 1
		}
		mandate = parsed
	}
	var store *RegistrationStore
	if dir := values["--registrations"]; dir != "" {
		store = NewRegistrationStore(dir)
	}
	var tools []ToolMapping
	for _, t := range wrapper.config.Tools {
		tools = append(tools, t)
	}
	now := time.Now()
	report := BuildStewardReport(store, tools, mandate, now)
	events := ComputeAlerts(report, wrapper.recertificationDue(), values["--role"], now)
	if thresholdStr := values["--deny-spike-threshold"]; thresholdStr != "" {
		threshold, terr := strconv.Atoi(thresholdStr)
		if terr != nil || threshold < 0 {
			fmt.Fprintf(stderr, "doctor --alerts: invalid --deny-spike-threshold %q\n", thresholdStr)
			return 2
		}
		tail := 100
		if tailStr := values["--deny-spike-tail"]; tailStr != "" {
			parsed, terr := strconv.Atoi(tailStr)
			if terr != nil || parsed <= 0 {
				fmt.Fprintf(stderr, "doctor --alerts: invalid --deny-spike-tail %q\n", tailStr)
				return 2
			}
			tail = parsed
		}
		if values["--sink"] == "" {
			fmt.Fprintln(stderr, "doctor --alerts: --deny-spike-threshold requires --sink DIR")
			return 2
		}
		ledger, lerr := LoadLedgerFromSinkDir(values["--sink"])
		if lerr != nil {
			fmt.Fprintf(stderr, "doctor --alerts: sink: %v\n", lerr)
			return 1
		}
		if event, fired := DenySpikeEvent(ledger, tail, threshold, values["--role"], now); fired {
			events = append(events, event)
		}
	}
	// R3 slice (d): aged pending approvals escalate to deputy roles
	// (listed here; pushed below only if they survive dedupe).
	roleBySubject := map[string]string{}
	if wf := wrapper.config.ApprovalWorkflow; wf != nil && len(wrapper.config.ApprovalEscalation) > 0 {
		pendings := wf.List("pending")
		for _, r := range pendings {
			roleBySubject[r.ID] = r.ApproverRole
		}
		events = append(events, AgedPendingAlerts(pendings, wrapper.config.ApprovalEscalation, now)...)
	}
	// R9 slice (c): dedupe via <sink>/alert-state.json when a sink is
	// configured. A corrupt state file re-emits everything (never
	// suppresses silently) and says so on stderr.
	if sinkDir := values["--sink"]; sinkDir != "" {
		state, corrupt := LoadAlertState(sinkDir)
		if corrupt {
			fmt.Fprintln(stderr, "doctor --alerts: alert-state.json corrupt — re-emitting all alerts")
		}
		events = FilterNewAlerts(events, state)
		if err := state.Save(sinkDir); err != nil {
			fmt.Fprintf(stderr, "doctor --alerts: save alert state: %v\n", err)
			return 1
		}
	}
	// Deputy push for aged approvals that survived dedupe (best-effort;
	// pull-first listing above remains authoritative).
	for _, ev := range events {
		if ev.Kind != "approval_aged" {
			continue
		}
		envName := wrapper.config.ApprovalEscalationWebhookEnv[roleBySubject[ev.Subject]]
		if envName == "" {
			continue
		}
		url := os.Getenv(envName)
		if url == "" {
			continue
		}
		notifier := &SlackAlertNotifier{URL: url}
		if err := notifier.NotifyAlert("agentid alert: "+ev.Kind, ev.Subject+" — "+ev.Detail+" (role: "+ev.Role+")"); err != nil {
			fmt.Fprintf(stderr, "doctor --alerts: deputy push failed: %v\n", err)
		}
	}
	if events == nil {
		events = []AlertEvent{}
	}
	data, err := json.MarshalIndent(events, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "doctor --alerts: %v\n", err)
		return 1
	}
	if out := values["--out"]; out != "" {
		if err := os.WriteFile(out, append(data, '\n'), 0o600); err != nil {
			fmt.Fprintf(stderr, "doctor --alerts: %v\n", err)
			return 1
		}
	} else {
		fmt.Fprintln(stdout, string(data))
	}
	if len(events) > 0 {
		return 1
	}
	return 0
}

// stewardRecertAnchor reads mandate_issued_at from a gate config
// (mcp.json) for the steward recert-due computation.
func stewardRecertAnchor(configPath string) (time.Time, error) {
	data, err := readBoundedFile(configPath, maxBundleBytes)
	if err != nil {
		return time.Time{}, err
	}
	value, err := DecodeJSON(data)
	if err != nil {
		return time.Time{}, err
	}
	raw := stringField(AsMap(value), "mandate_issued_at")
	if raw == "" {
		return time.Time{}, nil
	}
	return time.Parse(time.RFC3339, raw)
}

func applyStewardRecertDue(report *StewardReport, mandate *Mandate, values map[string]string, stderr io.Writer, now time.Time) bool {
	if values["--config"] == "" || mandate == nil {
		return true
	}
	issuedAt, err := stewardRecertAnchor(values["--config"])
	if err != nil {
		fmt.Fprintf(stderr, "steward: config: %v\n", err)
		return false
	}
	every, perr := time.ParseDuration(mandate.RecertifyEvery)
	if perr != nil {
		return true // unparseable window: leave recert fields unset (doctor remains authoritative)
	}
	report.ApplyRecertDue(issuedAt, every, now)
	return true
}

// publishStagedDrafts copies staged steward drafts into the output
// dir. Any failure removes every file it published (including a
// partial target file) so a failed run leaves no partial draft set.
func publishStagedDrafts(stagingDir, outDir string) error {
	var published []string
	cleanup := func(extra string) {
		for _, name := range published {
			_ = os.Remove(filepath.Join(outDir, name))
		}
		if extra != "" {
			_ = os.Remove(filepath.Join(outDir, extra))
		}
	}
	for _, name := range []string{"mandate.draft.json", "tools.draft.json", "mandate.child.json", "report.json"} {
		data, err := os.ReadFile(filepath.Join(stagingDir, name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			cleanup("")
			return err
		}
		if err := os.WriteFile(filepath.Join(outDir, name), data, 0o600); err != nil {
			cleanup(name)
			return err
		}
		published = append(published, name)
	}
	return nil
}

// cmdSteward reports the weekly-change stewardship signals (R1 slice
// a): registry drift, unmapped new tools, mandate expiry. Report-only:
// it writes nothing and signs nothing.
func cmdSteward(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || (args[0] != "report" && args[0] != "draft") {
		fmt.Fprintln(stderr, "usage: agentid steward <report|draft> --registrations DIR [--tools tools.json] [--mandate mandate.json] [--out DIR]")
		return 2
	}
	draftMode := args[0] == "draft"
	values := map[string]string{}
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--registrations", "--tools", "--mandate", "--out", "--child-window", "--sink", "--config":
			if i+1 >= len(args) {
				fmt.Fprintf(stderr, "steward report: %s requires a value\n", args[i])
				return 2
			}
			values[args[i]] = args[i+1]
			i++
		default:
			fmt.Fprintf(stderr, "steward report: unknown argument %q\n", args[i])
			return 2
		}
	}
	if values["--registrations"] == "" {
		fmt.Fprintln(stderr, "usage: agentid steward report --registrations DIR [--tools tools.json] [--mandate mandate.json]")
		return 2
	}
	var tools []ToolMapping
	if path := values["--tools"]; path != "" {
		data, err := readBoundedFile(path, maxBundleBytes)
		if err != nil {
			fmt.Fprintf(stderr, "steward report: %v\n", err)
			return 1
		}
		if err := DecodeJSONInto(data, &tools); err != nil {
			fmt.Fprintf(stderr, "steward report: tools: %v\n", err)
			return 1
		}
	}
	var mandate *Mandate
	if path := values["--mandate"]; path != "" {
		data, err := readBoundedFile(path, maxBundleBytes)
		if err != nil {
			fmt.Fprintf(stderr, "steward report: %v\n", err)
			return 1
		}
		parsed := &Mandate{}
		if err := DecodeJSONInto(data, parsed); err != nil {
			fmt.Fprintf(stderr, "steward report: mandate: %v\n", err)
			return 1
		}
		mandate = parsed
	}
	store := NewRegistrationStore(values["--registrations"])
	now := time.Now()
	if draftMode {
		outDir := values["--out"]
		if outDir == "" || values["--mandate"] == "" || values["--tools"] == "" {
			fmt.Fprintln(stderr, "usage: agentid steward draft --registrations DIR --tools tools.json --mandate mandate.json --out DIR")
			return 2
		}
		if entries, err := os.ReadDir(outDir); err == nil && len(entries) > 0 {
			fmt.Fprintf(stderr, "steward draft: output dir %q is not empty\n", outDir)
			return 1
		}
		report, mandateDraft, toolsDraft, err := GenerateStewardDraft(store, tools, mandate, now)
		if err != nil {
			fmt.Fprintf(stderr, "steward draft: %v\n", err)
			return 1
		}
		if !applyStewardRecertDue(&report, mandate, values, stderr, now) {
			return 1
		}
		// Stage all drafts in a temp dir first (validation, child
		// generation, and sink simulation run there); the output dir
		// is touched only after every step succeeds, so a failed run
		// never poisons it (P3-11).
		stagingDir, err := os.MkdirTemp("", "agentid-steward-draft-")
		if err != nil {
			fmt.Fprintf(stderr, "steward draft: %v\n", err)
			return 1
		}
		defer os.RemoveAll(stagingDir)
		writeDraft := func(name string, v any) error {
			data, err := json.MarshalIndent(v, "", "  ")
			if err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(stagingDir, name), append(data, '\n'), 0o600)
		}
		if err := writeDraft("mandate.draft.json", mandateDraft); err != nil {
			fmt.Fprintf(stderr, "steward draft: %v\n", err)
			return 1
		}
		if err := writeDraft("tools.draft.json", toolsDraft); err != nil {
			fmt.Fprintf(stderr, "steward draft: %v\n", err)
			return 1
		}
		if windowStr := values["--child-window"]; windowStr != "" {
			window, werr := time.ParseDuration(windowStr)
			if werr != nil || window <= 0 {
				fmt.Fprintf(stderr, "steward draft: invalid --child-window %q\n", windowStr)
				return 2
			}
			_, child, cerr := GenerateStewardDraftChild(store, tools, mandate, now, window)
			if cerr != nil {
				fmt.Fprintf(stderr, "steward draft: child: %v\n", cerr)
				return 1
			}
			if err := writeDraft("mandate.child.json", child); err != nil {
				fmt.Fprintf(stderr, "steward draft: %v\n", err)
				return 1
			}
		}
		if sinkDir := values["--sink"]; sinkDir != "" {
			ledger, lerr := LoadLedgerFromSinkDir(sinkDir)
			if lerr != nil {
				fmt.Fprintf(stderr, "steward draft: sink: %v\n", lerr)
				return 1
			}
			if problems := ledger.VerifyHashes(); len(problems) > 0 {
				fmt.Fprintf(stderr, "steward draft: receipt chain invalid: %v\n", problems)
				return 1
			}
			summary, serr := simulateDraftFiles(ledger,
				filepath.Join(stagingDir, "mandate.draft.json"),
				filepath.Join(stagingDir, "tools.draft.json"))
			if serr != nil {
				fmt.Fprintf(stderr, "steward draft: simulate: %v\n", serr)
				return 1
			}
			report.Simulate = stewardSimulateSummary(summary)
		}
		if err := writeDraft("report.json", report); err != nil {
			fmt.Fprintf(stderr, "steward draft: %v\n", err)
			return 1
		}
		if err := os.MkdirAll(outDir, 0o700); err != nil {
			fmt.Fprintf(stderr, "steward draft: %v\n", err)
			return 1
		}
		if err := publishStagedDrafts(stagingDir, outDir); err != nil {
			fmt.Fprintf(stderr, "steward draft: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "steward draft: wrote report.json, mandate.draft.json, tools.draft.json to %s (unsigned)\n", outDir)
		return 0
	}
	report := BuildStewardReport(store, tools, mandate, now)
	if !applyStewardRecertDue(&report, mandate, values, stderr, now) {
		return 1
	}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "steward report: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, string(data))
	if len(report.Drifted) > 0 || len(report.NewTools) > 0 || report.MandateExpired || (report.RecertDue != nil && *report.RecertDue) {
		return 1
	}
	return 0
}

// cmdClassify derives effect-stage proposals from receipt evidence
// (propose), signs them (sign), and applies a signed report to a tools
// registry (apply). Lowering a stage needs an explicit --confirm-lower.
func cmdClassify(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: agentid classify <propose|sign|apply>")
		return 2
	}
	values := map[string]string{}
	var confirmLower []string
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--sink", "--tools", "--out", "--file", "--key", "--kid", "--trusted-signer":
			if i+1 >= len(args) {
				fmt.Fprintf(stderr, "classify %s: %s requires a value\n", args[0], args[i])
				return 2
			}
			values[args[i]] = args[i+1]
			i++
		case "--confirm-lower":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "classify apply: --confirm-lower requires a tool name")
				return 2
			}
			confirmLower = append(confirmLower, args[i+1])
			i++
		default:
			fmt.Fprintf(stderr, "classify %s: unknown argument %q\n", args[0], args[i])
			return 2
		}
	}
	readTools := func() ([]ToolMapping, error) {
		data, err := os.ReadFile(values["--tools"])
		if err != nil {
			return nil, err
		}
		var tools []ToolMapping
		if err := DecodeJSONInto(data, &tools); err != nil {
			return nil, fmt.Errorf("tools: %w", err)
		}
		return tools, nil
	}
	switch args[0] {
	case "propose":
		if values["--sink"] == "" || values["--tools"] == "" || values["--out"] == "" {
			fmt.Fprintln(stderr, "usage: agentid classify propose --sink DIR --tools tools.json --out proposals.json")
			return 2
		}
		ledger, err := LoadLedgerFromSinkDir(values["--sink"])
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		// Classification evidence must be an intact chain, not just rows.
		if problems := ledger.VerifyHashes(); len(problems) > 0 {
			fmt.Fprintf(stderr, "receipt chain invalid: %v\n", problems)
			return 1
		}
		tools, err := readTools()
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		report := ClassifyProposals(ledger, tools)
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if err := os.WriteFile(values["--out"], append(data, '\n'), 0o644); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		raised := 0
		for _, proposal := range report.Proposals {
			if proposal.ProposedStage != proposal.DeclaredStage {
				raised++
			}
		}
		fmt.Fprintf(stdout, "classified %d tools from %d receipts (%d stage changes proposed) -> %s\n", len(report.Proposals), report.Receipts, raised, values["--out"])
		return 0
	case "sign":
		if values["--file"] == "" || values["--key"] == "" || values["--out"] == "" {
			fmt.Fprintln(stderr, "usage: agentid classify sign --file proposals.json --key signer.pem [--kid K] --out signed.json")
			return 2
		}
		data, err := os.ReadFile(values["--file"])
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		var report ClassificationReport
		if err := DecodeJSONInto(data, &report); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		privData, err := os.ReadFile(values["--key"])
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		priv, err := ParsePrivatePEM(privData)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		pubPEM, err := PublicPEMFromPrivate(priv)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		kid := values["--kid"]
		if kid == "" {
			kid = KeyFingerprint(pubPEM)
		}
		signer, err := NewDevSigner(privData, pubPEM, kid)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if err := SignClassification(&report, signer); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		signed, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if err := os.WriteFile(values["--out"], append(signed, '\n'), 0o644); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintf(stdout, "signed classification report (kid %s) -> %s\n", kid, values["--out"])
		return 0
	case "apply":
		if values["--file"] == "" || values["--trusted-signer"] == "" || values["--tools"] == "" || values["--out"] == "" {
			fmt.Fprintln(stderr, "usage: agentid classify apply --file signed.json --trusted-signer pub.pem --tools tools.json --out tools.new.json [--confirm-lower TOOL]")
			return 2
		}
		data, err := os.ReadFile(values["--file"])
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		var report ClassificationReport
		if err := DecodeJSONInto(data, &report); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		trustedPEM, err := os.ReadFile(values["--trusted-signer"])
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		tools, err := readTools()
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		confirm := map[string]bool{}
		for _, name := range confirmLower {
			confirm[name] = true
		}
		updated, err := ApplyClassification(report, string(trustedPEM), tools, confirm)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		updatedData, err := json.MarshalIndent(updated, "", "  ")
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if err := os.WriteFile(values["--out"], append(updatedData, '\n'), 0o644); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintf(stdout, "applied %d proposals -> %s\n", len(report.Proposals), values["--out"])
		return 0
	default:
		fmt.Fprintf(stderr, "unknown classify command %q\n", args[0])
		return 2
	}
}

// cmdPack builds, verifies and applies the single signed mandate pack
// (target-completion-design.md §4.1). Exit: 0 ok, 1 invalid, 2 usage.
func cmdPack(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: agentid pack <build|verify|apply>")
		return 2
	}
	flags := map[string]string{}
	var rest []string
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--mandate", "--tools", "--profile", "--projections", "--import-dir", "--signer", "--kid", "--out", "--file", "--trusted-signer", "--harness", "--control-plane", "--agent":
			if i+1 >= len(args) {
				fmt.Fprintf(stderr, "pack %s: %s requires a value\n", args[0], args[i])
				return 2
			}
			flags[args[i]] = args[i+1]
			i++
		default:
			rest = append(rest, args[i])
		}
	}
	require := func(keys ...string) bool {
		for _, key := range keys {
			if flags[key] == "" {
				return false
			}
		}
		return true
	}
	switch args[0] {
	case "build":
		if !require("--mandate", "--tools", "--signer", "--out") {
			fmt.Fprintln(stderr, "usage: agentid pack build --mandate M --tools T [--profile P] [--projections J] --signer key.pem [--kid K] --out PACK.json")
			return 2
		}
		var pack MandatePack
		var err error
		if flags["--import-dir"] != "" && flags["--projections"] != "" {
			fmt.Fprintln(stderr, "usage: agentid pack build --mandate M --tools T [--profile P] (--projections J | --import-dir DIR) --signer key.pem [--kid K] --out PACK.json")
			return 2
		} else if flags["--import-dir"] != "" {
			pack, err = BuildMandatePackFromImportDir(flags["--mandate"], flags["--tools"], flags["--profile"], flags["--import-dir"])
		} else {
			pack, err = BuildMandatePack(flags["--mandate"], flags["--tools"], flags["--profile"], flags["--projections"])
		}
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		privData, err := os.ReadFile(flags["--signer"])
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		priv, err := ParsePrivatePEM(privData)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		pubPEM, err := PublicPEMFromPrivate(priv)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		kid := flags["--kid"]
		if kid == "" {
			kid = KeyFingerprint(pubPEM)
		}
		signer, err := NewDevSigner(privData, pubPEM, kid)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if err := SignMandatePack(&pack, signer); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		digest, err := pack.Digest()
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		data, err := json.MarshalIndent(pack, "", "  ")
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if err := os.WriteFile(flags["--out"], append(data, '\n'), 0o644); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintf(stdout, "pack %s signed (kid %s, digest %s) -> %s\n", pack.Mandate["agent_id"], kid, digest, flags["--out"])
		return 0
	case "fetch":
		if !require("--control-plane", "--agent", "--trusted-signer", "--out") {
			fmt.Fprintln(stderr, "usage: agentid pack fetch --control-plane URL --agent ID --trusted-signer pub.pem --out PACK.json")
			return 2
		}
		trustedPEM, err := os.ReadFile(flags["--trusted-signer"])
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		client, err := NewControlPlaneClient(flags["--control-plane"], string(trustedPEM))
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		pack, err := client.Pack(context.Background(), flags["--agent"])
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		digest, err := pack.Digest()
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		data, err := json.MarshalIndent(pack, "", "  ")
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if err := os.WriteFile(flags["--out"], append(data, '\n'), 0o644); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintf(stdout, "fetched pack for %s (digest %s) -> %s\n", flags["--agent"], digest, flags["--out"])
		return 0
	case "verify", "apply":
		if !require("--file", "--trusted-signer") {
			fmt.Fprintf(stderr, "usage: agentid pack %s --file PACK.json --trusted-signer pub.pem", args[0])
			return 2
		}
		data, err := os.ReadFile(flags["--file"])
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		var pack MandatePack
		if err := decodeStrictJSON(data, &pack); err != nil {
			fmt.Fprintf(stderr, "pack: %v\n", err)
			return 1
		}
		trustedPEM, err := os.ReadFile(flags["--trusted-signer"])
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if err := VerifyMandatePack(pack, string(trustedPEM)); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		digest, _ := pack.Digest()
		if args[0] == "verify" {
			fmt.Fprintf(stdout, "pack %s: valid (kid %s, digest %s)\n", pack.Mandate["agent_id"], pack.Signature.Kid, digest)
			return 0
		}
		if flags["--out"] == "" || flags["--harness"] == "" {
			fmt.Fprintln(stderr, "usage: agentid pack apply --file PACK.json --harness NAME --trusted-signer pub.pem --out DIR")
			return 2
		}
		written, err := ApplyMandatePack(pack, flags["--harness"], flags["--out"])
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintf(stdout, "applied pack %s to %s -> %s (%s)\n", digest, flags["--harness"], flags["--out"], strings.Join(written, ", "))
		return 0
	default:
		fmt.Fprintf(stderr, "unknown pack command %q\n", args[0])
		return 2
	}
}

// cmdTemplate manages the signed template library: sign (create),
// verify (trusted key required), use (verify then materialize
// mandate.json + tools.json). Exit: 0 ok, 1 invalid, 2 usage.
func cmdTemplate(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: agentid template <sign|verify|use>")
		return 2
	}
	switch args[0] {
	case "sign":
		templatePath, signerPath, kid, outPath := "", "", "template_signer", ""
		for i := 1; i < len(args); i++ {
			switch args[i] {
			case "--template", "--signer", "--kid", "--out":
				if i+1 >= len(args) {
					fmt.Fprintln(stderr, "usage: agentid template sign --template T.json --signer key.pem [--kid K] --out SIGNED.json")
					return 2
				}
				switch args[i] {
				case "--template":
					templatePath = args[i+1]
				case "--signer":
					signerPath = args[i+1]
				case "--kid":
					kid = args[i+1]
				case "--out":
					outPath = args[i+1]
				}
				i++
			default:
				fmt.Fprintf(stderr, "template sign: unknown argument %q\n", args[i])
				return 2
			}
		}
		if templatePath == "" || signerPath == "" || outPath == "" {
			fmt.Fprintln(stderr, "usage: agentid template sign --template T.json --signer key.pem [--kid K] --out SIGNED.json")
			return 2
		}
		template, err := LoadTemplate(templatePath)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		privData, err := os.ReadFile(signerPath)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		priv, err := ParsePrivatePEM(privData)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		pubPEM, err := PublicPEMFromPrivate(priv)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		signer, err := NewDevSigner(privData, pubPEM, kid)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if err := SignTemplate(&template, signer); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		data, err := json.MarshalIndent(template, "", "  ")
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if err := os.WriteFile(outPath, append(data, '\n'), 0o644); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintf(stdout, "signed template %s (kid %s) -> %s\n", template.Name, kid, outPath)
		return 0
	case "fetch":
		rawURL, trustedPath, outDir := "", "", ""
		for i := 1; i < len(args); i++ {
			switch args[i] {
			case "--url", "--trusted-signer", "--out":
				if i+1 >= len(args) {
					fmt.Fprintln(stderr, "usage: agentid template fetch --url URL --trusted-signer pub.pem --out DIR")
					return 2
				}
				switch args[i] {
				case "--url":
					rawURL = args[i+1]
				case "--trusted-signer":
					trustedPath = args[i+1]
				case "--out":
					outDir = args[i+1]
				}
				i++
			default:
				fmt.Fprintf(stderr, "template fetch: unknown argument %q\n", args[i])
				return 2
			}
		}
		if rawURL == "" || trustedPath == "" || outDir == "" {
			fmt.Fprintln(stderr, "usage: agentid template fetch --url URL --trusted-signer pub.pem --out DIR")
			return 2
		}
		trustedPEM, err := os.ReadFile(trustedPath)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		template, err := FetchTemplate(rawURL, string(trustedPEM), nil)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if err := UseTemplate(template, string(trustedPEM), outDir); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintf(stdout, "template %s fetched and applied -> %s (mandate.json, tools.json)\n", template.Name, outDir)
		return 0
	case "verify", "use":
		templatePath, trustedPath, outDir := "", "", ""
		for i := 1; i < len(args); i++ {
			switch args[i] {
			case "--file", "--trusted-signer", "--out":
				if i+1 >= len(args) {
					fmt.Fprintf(stderr, "usage: agentid template %s --file T.json --trusted-signer pub.pem%s\n", args[0], map[string]string{"verify": "", "use": " --out DIR"}[args[0]])
					return 2
				}
				switch args[i] {
				case "--file":
					templatePath = args[i+1]
				case "--trusted-signer":
					trustedPath = args[i+1]
				case "--out":
					outDir = args[i+1]
				}
				i++
			default:
				fmt.Fprintf(stderr, "template %s: unknown argument %q\n", args[0], args[i])
				return 2
			}
		}
		if templatePath == "" || trustedPath == "" || (args[0] == "use" && outDir == "") {
			fmt.Fprintf(stderr, "usage: agentid template %s --file T.json --trusted-signer pub.pem%s\n", args[0], map[string]string{"verify": "", "use": " --out DIR"}[args[0]])
			return 2
		}
		template, err := LoadTemplate(templatePath)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		trustedPEM, err := os.ReadFile(trustedPath)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if args[0] == "verify" {
			if err := VerifyTemplate(template, string(trustedPEM)); err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			fmt.Fprintf(stdout, "template %s: valid (kid %s)\n", template.Name, template.Signature.Kid)
			return 0
		}
		if err := UseTemplate(template, string(trustedPEM), outDir); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintf(stdout, "template %s applied -> %s (mandate.json, tools.json)\n", template.Name, outDir)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown template command %q\n", args[0])
		return 2
	}
}

// cmdReceiptsSimulate replays recent sink receipts against a draft
// mandate (compiled in a temp dir) and reports would-deny diffs. Exit:
// 0 no breaking diffs, 1 breaking diffs or errors, 2 usage.
// simulateDraftFiles compiles a draft mandate+tools pair in a temp
// dir, loads it as a gate, and replays sink receipts against it
// (shared by receipts simulate and steward draft --sink).
func simulateDraftFiles(ledger *Ledger, mandatePath, toolsPath string) (SimulateSummary, error) {
	// The shadow step is forbidden on irreversible effect classes (P8-R06,
	// conflict C1): refuse the trial before compiling it.
	mandateData, err := os.ReadFile(mandatePath)
	if err != nil {
		return SimulateSummary{}, err
	}
	mandate, _, err := readMandateFile(mandatePath, mandateData)
	if err != nil {
		return SimulateSummary{}, err
	}
	if err := refuseIrreversibleShadow(&mandate, "receipts simulate"); err != nil {
		return SimulateSummary{}, err
	}
	tmpDir, err := os.MkdirTemp("", "agentid-simulate-")
	if err != nil {
		return SimulateSummary{}, err
	}
	defer os.RemoveAll(tmpDir)
	if _, _, err := CompileMandateWithOptions(mandatePath, toolsPath, tmpDir, CompileOptions{}); err != nil {
		return SimulateSummary{}, err
	}
	wrapper, err := LoadMCPWrapper(filepath.Join(tmpDir, "mcp.json"))
	if err != nil {
		return SimulateSummary{}, err
	}
	return SimulateReceipts(ledger, wrapper.config.Chain, wrapper.config.Profile, wrapper.config.RootKeyPEM), nil
}

func cmdReceiptsSimulate(args []string, stdout, stderr io.Writer) int {
	sinkDir, mandatePath, toolsPath := "", "", ""
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--sink", "--mandate", "--tools":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "usage: agentid receipts simulate --sink DIR --mandate DRAFT.json [--tools tools.json]")
				return 2
			}
			switch args[i] {
			case "--sink":
				sinkDir = args[i+1]
			case "--mandate":
				mandatePath = args[i+1]
			case "--tools":
				toolsPath = args[i+1]
			}
			i++
		default:
			fmt.Fprintf(stderr, "receipts simulate: unknown argument %q\n", args[i])
			return 2
		}
	}
	if sinkDir == "" || mandatePath == "" {
		fmt.Fprintln(stderr, "usage: agentid receipts simulate --sink DIR --mandate DRAFT.json [--tools tools.json]")
		return 2
	}
	ledger, err := LoadLedgerFromSinkDir(sinkDir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if problems := ledger.VerifyHashes(); len(problems) > 0 {
		fmt.Fprintf(stderr, "receipt chain invalid: %v\n", problems)
		return 1
	}
	summary, err := simulateDraftFiles(ledger, mandatePath, toolsPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "replayed %d of %d receipts (%d skipped: envelope not reconstructible, %d result receipts excluded)\n",
		summary.Replayed, summary.Receipts, summary.Skipped, summary.Excluded)
	fmt.Fprintf(stdout, "matched %d · would-deny %d · would-allow %d · would-deny (approval-dependent) %d\n",
		summary.Matched, summary.WouldDeny, summary.WouldAllow, summary.WouldDenyApproval)
	for _, diff := range summary.Diffs {
		fmt.Fprintln(stdout, "  "+diff)
	}
	if summary.WouldDeny > 0 {
		return 1
	}
	return 0
}

// cmdPQ drains the async-PQ queue during signer-down recovery: attach the
// ML-DSA-65 leg to every queued receipt and append attestation records.
// Exit: 0 all clean, 1 some entries failed (kept for a later run), 2 usage.
func cmdPQ(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "drain" {
		fmt.Fprintln(stderr, "usage: agentid pq drain --queue DIR --key SEEDFILE [--kid K] [--out FILE]")
		return 2
	}
	queueDir, keyPath, kid, outPath := "", "", "", ""
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--queue", "--key", "--kid", "--out":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "usage: agentid pq drain --queue DIR --key SEEDFILE [--kid K] [--out FILE]")
				return 2
			}
			switch args[i] {
			case "--queue":
				queueDir = args[i+1]
			case "--key":
				keyPath = args[i+1]
			case "--kid":
				kid = args[i+1]
			case "--out":
				outPath = args[i+1]
			}
			i++
		default:
			fmt.Fprintf(stderr, "pq drain: unknown argument %q\n", args[i])
			return 2
		}
	}
	if queueDir == "" || keyPath == "" {
		fmt.Fprintln(stderr, "usage: agentid pq drain --queue DIR --key SEEDFILE [--kid K] [--out FILE]")
		return 2
	}
	seed, err := os.ReadFile(keyPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	signer, err := PQSignerFromSeed(seed, kid)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if outPath == "" {
		outPath = filepath.Join(queueDir, "attached.jsonl")
	}
	attached, skipped, failed, errs := DrainPQQueue(queueDir, signer, func(r Receipt, publicKey string) error {
		return AppendPQAttestation(outPath, r, publicKey)
	})
	for _, message := range errs {
		fmt.Fprintln(stderr, message)
	}
	fmt.Fprintf(stdout, "pq drain: attached %d, skipped %d, failed %d\n", attached, skipped, failed)
	if failed > 0 {
		return 1
	}
	return 0
}

// cmdVerifyTSA verifies an RFC 3161 TimeStampResp in-process against
// pinned root certificates (never system roots): status, imprint vs
// --head when given, messageDigest, CMS signature, signer chain.
// Exit: 0 valid, 1 verification/file errors, 2 usage.
func cmdVerifyTSA(args []string, stdout, stderr io.Writer) int {
	respPath, cacertPath, head := "", "", ""
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--resp", "--cacert", "--head":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "usage: agentid verify-tsa --resp RESP.der --cacert ROOT.pem [--head HEXSHA256]")
				return 2
			}
			switch args[i] {
			case "--resp":
				respPath = args[i+1]
			case "--cacert":
				cacertPath = args[i+1]
			case "--head":
				head = args[i+1]
			}
			i++
		default:
			fmt.Fprintf(stderr, "verify-tsa: unknown argument %q\n", args[i])
			return 2
		}
	}
	if respPath == "" || cacertPath == "" {
		fmt.Fprintln(stderr, "usage: agentid verify-tsa --resp RESP.der --cacert ROOT.pem [--head HEXSHA256]")
		return 2
	}
	der, err := os.ReadFile(respPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	pemData, err := os.ReadFile(cacertPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pemData) {
		fmt.Fprintln(stderr, "verify-tsa: pinned roots contain no certificates")
		return 1
	}
	if problems := VerifyTimestampRespCMS(der, roots, head); len(problems) > 0 {
		for _, p := range problems {
			fmt.Fprintln(stderr, p)
		}
		return 1
	}
	headNote := "head: not checked (--head omitted)"
	if head != "" {
		headNote = "head: imprint matched"
	}
	fmt.Fprintf(stdout, "tsa: valid (chain to pinned root; %s)\n", headNote)
	return 0
}

func cmdVerifySigned(args []string, stdout, stderr io.Writer) int {
	path := ""
	for i := 0; i < len(args); i++ {
		if args[i] == "--artifact" && i+1 < len(args) {
			i++
			path = args[i]
		}
	}
	if path == "" {
		fmt.Fprintln(stderr, "verify-signed requires --artifact <file>")
		return 2
	}
	algorithms, err := VerifySignedArtifact(path)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "FULLY VERIFIED: %v\n", algorithms)
	return 0
}

func cmdFlowDemo(args []string, stdout, stderr io.Writer) int {
	mode := "allow"
	for i := 0; i < len(args); i++ {
		if args[i] == "--mode" && i+1 < len(args) {
			i++
			mode = args[i]
		}
	}
	if mode != "allow" && mode != "deny" {
		fmt.Fprintln(stderr, "flow-demo --mode must be allow or deny")
		return 2
	}
	trace, err := FlowDemoTrace(mode)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	data, _ := json.Marshal(trace)
	fmt.Fprintln(stdout, string(data))
	return 0
}

func cmdWrap(args []string, stdout, stderr io.Writer) int {
	configPath := ""
	separator := -1
	for i, arg := range args {
		if arg == "--config" && i+1 < len(args) {
			i++
			configPath = args[i]
		}
		if arg == "--" {
			separator = i
			break
		}
	}
	if configPath == "" || separator < 0 || separator+1 >= len(args) {
		fmt.Fprintln(stderr, "usage: agentid wrap --config <file> -- <mcp-server-command> [args...]")
		return 2
	}
	wrapper, err := LoadMCPWrapper(configPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if !writeInitialShadowReport(wrapper, stderr) {
		return 1
	}
	startShadowExpiryTimer(wrapper, stderr, shadowTimerInterval)
	proxy := NewMCPProxy(wrapper)
	command := exec.Command(args[separator+1], args[separator+2:]...)
	// P8-R08: the wrapped child never inherits downstream credential material.
	command.Env = ScrubChildEnv(os.Environ(), wrapper.credentialEnvNames())
	command.Stderr = stderr
	childIn, err := command.StdinPipe()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	childOut, err := command.StdoutPipe()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if err := command.Start(); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	var outMu sync.Mutex
	writeOut := func(data []byte) {
		outMu.Lock()
		defer outMu.Unlock()
		fmt.Fprintln(stdout, string(data))
	}
	done := make(chan struct{}, 2)

	go func() {
		defer func() { done <- struct{}{} }()
		scanner := bufio.NewScanner(os.Stdin)
		scanner.Buffer(make([]byte, 64*1024), 1<<20)
		for scanner.Scan() {
			forward, response := proxy.ProcessClient(context.Background(), scanner.Bytes())
			if response != nil {
				writeOut(response)
				continue
			}
			if forward {
				childIn.Write(append(scanner.Bytes(), '\n'))
			}
		}
		childIn.Close()
	}()

	go func() {
		defer func() { done <- struct{}{} }()
		scanner := bufio.NewScanner(childOut)
		scanner.Buffer(make([]byte, 64*1024), 1<<20)
		for scanner.Scan() {
			response, err := proxy.ProcessServerResponse(scanner.Bytes())
			if err != nil {
				continue
			}
			writeOut(response)
		}
	}()

	<-done
	<-done
	if err := command.Wait(); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func cmdClaudeHook(args []string, stdout, stderr io.Writer) int {
	configPath := ""
	for i := 0; i < len(args); i++ {
		if args[i] == "--config" && i+1 < len(args) {
			i++
			configPath = args[i]
		}
	}
	if configPath == "" {
		fmt.Fprintln(stderr, "claude-hook requires --config <file>")
		return 2
	}
	wrapper, err := LoadMCPWrapper(configPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	// One-shot hook processes persist their trial record too. Every error
	// path below exits 2: at the Claude Code boundary exit 2 is the blocking
	// error (the tool call is stopped) whereas exit 1 lets the call proceed
	// under normal permissions — fail closed means blocking here, not just
	// refusing to decide in-process.
	if !writeInitialShadowReport(wrapper, stderr) {
		return 2
	}
	input, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	output, err := NewClaudeHookAdapter(wrapper).ProcessHook(context.Background(), input)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if len(output) > 0 {
		fmt.Fprintln(stdout, string(output))
	}
	return 0
}

func cmdRotate(args []string, stdout, stderr io.Writer) int {
	dir := "./keys"
	overlap := 3600
	operator, reason := "", ""
	if len(args) > 0 && (args[0] == "request" || args[0] == "approve") {
		sub := args[0]
		flags := map[string]string{}
		for i := 1; i < len(args); i++ {
			switch args[i] {
			case "--dir", "--key", "--operator", "--reason", "--overlap", "--out", "--request":
				if i+1 >= len(args) {
					fmt.Fprintf(stderr, "rotate %s: %s requires a value\n", sub, args[i])
					return 2
				}
				flags[args[i]] = args[i+1]
				i++
			default:
				fmt.Fprintf(stderr, "rotate %s: unknown argument %q\n", sub, args[i])
				return 2
			}
		}
		if flags["--dir"] != "" {
			dir = flags["--dir"]
		}
		if sub == "request" {
			if flags["--key"] == "" || flags["--operator"] == "" || flags["--out"] == "" {
				fmt.Fprintln(stderr, "usage: agentid rotate request --dir KEYS --key operator.pem --operator ID [--reason TEXT] [--overlap S] --out REQ.json")
				return 2
			}
			overlap := 3600
			if raw, ok := flags["--overlap"]; ok {
				var v int
				if _, err := fmt.Sscanf(raw, "%d", &v); err != nil {
					fmt.Fprintln(stderr, "overlap must be seconds (integer)")
					return 2
				}
				overlap = v
			}
			if err := CreateRotationRequest(dir, flags["--key"], flags["--operator"], flags["--reason"], overlap, flags["--out"]); err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			fmt.Fprintf(stdout, "rotation request written -> %s (no rotation performed; a distinct operator must approve)\n", flags["--out"])
			return 0
		}
		if flags["--request"] == "" || flags["--key"] == "" || flags["--operator"] == "" {
			fmt.Fprintln(stderr, "usage: agentid rotate approve --dir KEYS --request REQ.json --key approver.pem --operator ID")
			return 2
		}
		if err := ApproveRotationRequest(dir, flags["--request"], flags["--key"], flags["--operator"]); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintf(stdout, "rotation approved by %s -> %s\n", flags["--operator"], dir)
		return 0
	}
	if len(args) > 0 && args[0] == "status" {
		for i := 1; i < len(args); i++ {
			if args[i] == "--dir" && i+1 < len(args) {
				i++
				dir = args[i]
			} else {
				fmt.Fprintf(stderr, "rotate status: unknown argument %q\n", args[i])
				return 2
			}
		}
		report, err := RotationStatus(dir)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintf(stdout, "current: %s\n", report.CurrentKid)
		fmt.Fprintf(stdout, "retired: %d\n", len(report.Retired))
		for _, retired := range report.Retired {
			overlapState := "overlap expired"
			if retired.OverlapActive {
				overlapState = "overlap active"
				if retired.OverlapUntil != "" {
					overlapState += " (until " + retired.OverlapUntil + ")"
				}
			}
			recordState := "record missing"
			switch {
			case retired.RecordVerified:
				recordState = "record verified (successor " + retired.SuccessorKid + ")"
			case retired.RecordError != "":
				recordState = "record unverified: " + retired.RecordError
			}
			fmt.Fprintf(stdout, "  %s: %s · %s\n", retired.Kid, overlapState, recordState)
		}
		return 0
	}
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--dir", "--overlap", "--operator", "--reason":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "rotate: flags require a value")
				return 2
			}
			switch args[i] {
			case "--dir":
				dir = args[i+1]
			case "--operator":
				operator = args[i+1]
			case "--reason":
				reason = args[i+1]
			case "--overlap":
				var v int
				if _, err := fmt.Sscanf(args[i+1], "%d", &v); err != nil {
					fmt.Fprintln(stderr, "overlap must be seconds (integer)")
					return 2
				}
				overlap = v
			}
			i++
		case "--help", "-h":
			fmt.Fprintln(stdout, "usage: agentid rotate [--dir <keys-dir>] [--overlap <seconds>] [--operator ID] [--reason TEXT] | agentid rotate status [--dir <keys-dir>]")
			return 0
		default:
			fmt.Fprintf(stderr, "unknown flag %q\n", args[i])
			return 2
		}
	}
	if err := RotateLocalKeysWithRecord(dir, overlap, operator, reason); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	signer, err := LoadRotatingSigner(dir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "rotated %s current %s keys %d\n", dir, signer.Kid(), len(signer.PublicKeys()))
	return 0
}

func cmdAuditExport(args []string, stdout, stderr io.Writer) int {
	outDir := "./audit"
	for i := 0; i < len(args); i++ {
		if args[i] == "--out" && i+1 < len(args) {
			i++
			outDir = args[i]
		} else if args[i] == "--help" || args[i] == "-h" {
			fmt.Fprintln(stdout, "usage: agentid audit-export [--out <directory>]")
			return 0
		} else {
			fmt.Fprintf(stderr, "unknown flag %q\n", args[i])
			return 2
		}
	}
	if err := ExportAuditBundle(outDir); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "audit bundle written to %s (offline verify: agentid evidence verify --file %s/evidence-bundle.json)\n", outDir, outDir)
	return 0
}

func cmdHookServe(args []string, stdout, stderr io.Writer) int {
	configPath, addr := "", "127.0.0.1:8092"
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--config":
			if i+1 < len(args) {
				i++
				configPath = args[i]
			}
		case "--addr":
			if i+1 < len(args) {
				i++
				addr = args[i]
			}
		}
	}
	if configPath == "" {
		fmt.Fprintln(stderr, "hook-serve requires --config <file>")
		return 2
	}
	wrapper, err := LoadMCPWrapper(configPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if !writeInitialShadowReport(wrapper, stderr) {
		return 1
	}
	startShadowExpiryTimer(wrapper, stderr, shadowTimerInterval)
	fmt.Fprintf(stdout, "agentid pre-tool decisions on %s/v1/pre-tool\n", addr)
	return serveError(gateHTTPServer(addr, HTTPHookHandler(NewClaudeHookAdapter(wrapper))).ListenAndServe())
}

// evidenceVerifyExitCode: 0 fully verified, 3 primary verified but PQ leg
// pending (never success for automation), 1 any failure.
// evidenceVerifyExitCode implements P14-R07 precedence:
// INVALID(1) > UNVERIFIED(2) > VERIFIED_PRIMARY_PQ_PENDING(3) > VERIFIED(0).
func evidenceVerifyExitCode(hasFailure bool, pqPending int, unverified bool) int {
	if hasFailure {
		return 1
	}
	if unverified {
		return 2
	}
	if pqPending > 0 {
		return 3
	}
	return 0
}

// cmdBudget operates the hierarchical budget store (P2-R05): read the
// reservation ledger, or resolve one abandoned reservation with a recorded
// evidence reference. It never changes a row silently.
func cmdBudget(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: agentid budget <status|reconcile> --store DIR ...")
		return 2
	}
	switch args[0] {
	case "status":
		return cmdBudgetStatus(args[1:], stdout, stderr)
	case "reconcile":
		return cmdBudgetReconcile(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown budget command %q\n", args[0])
		return 2
	}
}

// cmdBudgetStatus lists every reservation: agentid budget status --store DIR.
func cmdBudgetStatus(args []string, stdout, stderr io.Writer) int {
	storeDir := ""
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--store":
			if i+1 < len(args) {
				i++
				storeDir = args[i]
			}
		default:
			fmt.Fprintf(stderr, "unknown argument %q\n", args[i])
			return 2
		}
	}
	if storeDir == "" {
		fmt.Fprintln(stderr, "budget status requires --store <dir>")
		return 2
	}
	store, err := OpenBudgetStore(storeDir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer store.Close()
	rows, err := store.ReservationStatuses()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	for _, row := range rows {
		fmt.Fprintf(stdout, "%s\t%s\t%s\t%d\t%s", row.Token, row.State, row.BudgetKey, row.Amount,
			row.ExpiresAt.Format(timeLayout))
		if row.Evidence != "" {
			fmt.Fprintf(stdout, "\tevidence=%s", row.Evidence)
		}
		if row.ResolvedBy != "" {
			fmt.Fprintf(stdout, "\tby=%s", row.ResolvedBy)
		}
		if row.ResolutionReason != "" {
			fmt.Fprintf(stdout, "\treason=%s", row.ResolutionReason)
		}
		fmt.Fprintln(stdout)
	}
	count, err := store.UnresolvedCount()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "unresolved: %d (charged until resolved with evidence)\n", count)
	return 0
}

// cmdBudgetReconcile resolves one abandoned reservation:
// agentid budget reconcile --store DIR --token ID --outcome committed|released
// --evidence REF [--operator WHO] [--reason TEXT].
func cmdBudgetReconcile(args []string, stdout, stderr io.Writer) int {
	values := map[string]string{}
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--store", "--token", "--outcome", "--evidence", "--operator", "--reason":
			if i+1 >= len(args) {
				fmt.Fprintf(stderr, "%s requires a value\n", args[i])
				return 2
			}
			i++
			values[args[i-1]] = args[i]
		default:
			fmt.Fprintf(stderr, "unknown argument %q\n", args[i])
			return 2
		}
	}
	if values["--store"] == "" || values["--token"] == "" || values["--outcome"] == "" {
		fmt.Fprintln(stderr, "budget reconcile requires --store, --token and --outcome")
		return 2
	}
	operator := values["--operator"]
	if operator == "" {
		operator = os.Getenv("USER")
	}
	store, err := OpenBudgetStore(values["--store"])
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer store.Close()
	if err := store.ResolveReservation(BudgetResolution{
		Token: values["--token"], Outcome: values["--outcome"],
		Evidence: values["--evidence"], Operator: operator, Reason: values["--reason"],
	}); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "reservation %s resolved %s (evidence %s)\n",
		values["--token"], values["--outcome"], values["--evidence"])
	return 0
}

// cmdDoctorCoverageArgs parses: doctor coverage --config <mcp.json>
// [--owner NAME] [--egress-evidence-file FILE] [--os-evidence-file FILE].
func cmdDoctorCoverageArgs(args []string, stdout, stderr io.Writer) int {
	path, owner, egress, osConf := "", "", "", ""
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--config", "--file":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "usage: agentid doctor coverage --config <mcp.json> [--owner NAME] [--egress-evidence-file FILE] [--os-evidence-file FILE]")
				return 2
			}
			path = args[i+1]
			i++
		case "--owner":
			if i+1 >= len(args) {
				return 2
			}
			owner = args[i+1]
			i++
		case "--egress-evidence-file":
			if i+1 >= len(args) {
				return 2
			}
			content, rerr := os.ReadFile(args[i+1])
			if rerr != nil {
				fmt.Fprintf(stderr, "egress evidence file: %v\n", rerr)
				return 1
			}
			if verr := ValidateEgressEvidenceContent(content); verr != nil {
				fmt.Fprintf(stderr, "egress evidence invalid: %v\n", verr)
				return 1
			}
			egress = "sha256:" + DigestSHA256(content)
			i++
		case "--os-evidence-file":
			if i+1 >= len(args) {
				return 2
			}
			content, rerr := os.ReadFile(args[i+1])
			if rerr != nil {
				fmt.Fprintf(stderr, "os evidence file: %v\n", rerr)
				return 1
			}
			if verr := ValidateOSConfEvidenceContent(content); verr != nil {
				fmt.Fprintf(stderr, "os evidence invalid: %v\n", verr)
				return 1
			}
			osConf = "sha256:" + DigestSHA256(content)
			i++
		default:
			fmt.Fprintln(stderr, "usage: agentid doctor coverage --config <mcp.json> [--owner NAME] [--egress-evidence-file FILE] [--os-evidence-file FILE]")
			return 2
		}
	}
	if path == "" {
		fmt.Fprintln(stderr, "usage: agentid doctor coverage --config <mcp.json> [--owner NAME] [--egress-evidence-file FILE] [--os-evidence-file FILE]")
		return 2
	}
	return cmdDoctorCoverage(path, owner, egress, osConf, stdout, stderr)
}

// cmdDoctorCoverage generates the P8 coverage report from the gate config.
// Exit 1 when any consequential path is UNCOVERED (a defect, not a caveat).
func cmdDoctorCoverage(path, owner, egressDigest, osDigest string, stdout, stderr io.Writer) int {
	// Load first (no separate check pass): a refused config must still yield
	// a generated UNCOVERED record, not a bare stderr exit (P8-R05).
	wrapper, err := LoadMCPWrapper(path)
	if err != nil {
		// P8-R05: a refused config still yields a generated UNCOVERED record.
		report := CoverageReport{
			Grade: "UNCOVERED", Scope: CoverageScopeStatement, GradeBasis: "gate config refused to load",
			Paths: []PathCoverage{}, Uncovered: []UncoveredPath{{
				Harness: "mcp", Tool: "(config)", Owner: owner,
				Reason: sanitizeApprovalReason(err.Error()), Missing: []string{"config_integrity"},
			}}, Excluded: []ExcludedPath{}, GeneratedAt: time.Now().UTC().Format(timeLayout),
		}
		if report.Uncovered[0].Owner == "" {
			report.Uncovered[0].Owner = "operator"
		}
		report.EvidenceDigest = coverageEvidenceDigest(report)
		data, merr := json.MarshalIndent(report, "", "  ")
		if merr == nil {
			fmt.Fprintln(stdout, string(data))
		}
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	_ = wrapper.config
	homeDir, _ := os.UserHomeDir()
	agentHomeUnresolved := false
	if wrapper.config.AgentUIDSet {
		if u, err := user.LookupId(strconv.Itoa(wrapper.config.AgentUID)); err == nil {
			homeDir = u.HomeDir
		} else {
			agentHomeUnresolved = true
		}
	}
	findings := InspectCredentialChecklist(os.Environ(), homeDir, wrapper.credentialEnvNames())
	if agentHomeUnresolved {
		// Never scan the doctor operator's home as a substitute for the
		// agent home: env-shape findings also come from the gate env, so
		// drop file-scan results by re-running env-only.
		findings = InspectCredentialChecklist(os.Environ(), "", wrapper.credentialEnvNames())
	}
	if agentHomeUnresolved {
		findings = append(findings, "agent_home_unresolved")
	}
	evidence := CoverageEvidence{
		AlternateFindings: findings,
		Owner:             owner,
		// Resolved = credentials present in the gate (doctor) environment.
		// Alternate-credential inspection targets the AGENT process env,
		// which a single-process doctor run cannot observe; callers with
		// agent-env access pass it via the library API (P8-R10 partial).
		ResolvedCredentialNames: InspectEnvironmentForSecrets(os.Environ(), wrapper.credentialEnvNames()),
		EgressDigest:            egressDigest,
		OSConfDigest:            osDigest,
	}
	// P8-R05: auto-registered tools appear in the report too.
	report := wrapper.CoverageReportForWrapper(evidence)
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, string(data))
	if len(report.Uncovered) > 0 || len(report.Paths) == 0 {
		return 1
	}
	return 0
}

// cmdShadow implements `agentid shadow report --config M --out FILE`:
// loads the gate config and writes its shadow trial report (P8-B).
func cmdShadow(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "report" {
		fmt.Fprintln(stderr, "usage: agentid shadow report --config <mcp.json> --out <file>")
		return 2
	}
	configPath, outPath := "", ""
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--config", "--file":
			if i+1 >= len(args) {
				return 2
			}
			configPath = args[i+1]
			i++
		case "--out":
			if i+1 >= len(args) {
				return 2
			}
			outPath = args[i+1]
			i++
		default:
			fmt.Fprintln(stderr, "usage: agentid shadow report --config <mcp.json> --out <file>")
			return 2
		}
	}
	if configPath == "" || outPath == "" {
		fmt.Fprintln(stderr, "usage: agentid shadow report --config <mcp.json> --out <file>")
		return 2
	}
	wrapper, err := LoadMCPWrapper(configPath)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	digest, err := wrapper.WriteShadowTrialReport(outPath)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "shadow trial report: %s -> %s\n", outPath, digest)
	return 0
}

// writeShadowReportOnExpiry writes the shadow trial report once the
// clock has passed shadow expiry (R6/D-16: pure time passage, no
// reload or call). Returns true when a report was written now (or had
// already been written). A write failure is reported and false is
// returned so the next tick retries.
func writeShadowReportOnExpiry(wrapper *MCPWrapper, stderr io.Writer, alreadyWritten bool) bool {
	if alreadyWritten {
		return false
	}
	if wrapper.config.ShadowReportPath == "" || wrapper.config.ShadowExpiresAt == "" {
		return false
	}
	expiry, err := time.Parse(time.RFC3339, wrapper.config.ShadowExpiresAt)
	if err != nil || !wrapper.now().UTC().After(expiry) {
		return false
	}
	if _, err := wrapper.WriteShadowTrialReport(wrapper.config.ShadowReportPath); err != nil {
		fmt.Fprintf(stderr, "write shadow trial report on expiry: %v\n", err)
		return false
	}
	return true
}

// shadowTimerInterval is the production expiry poll period; tests
// pass a shorter interval explicitly (no mutable global).
const shadowTimerInterval = 30 * time.Second

// startShadowExpiryTimer polls on a tick and writes the shadow
// report when expiry passes (serve entrypoints only; the library
// constructor deliberately writes nothing).
func startShadowExpiryTimer(wrapper *MCPWrapper, stderr io.Writer, interval time.Duration) {
	if interval <= 0 {
		interval = shadowTimerInterval
	}
	if wrapper.config.ShadowReportPath == "" || wrapper.config.ShadowExpiresAt == "" {
		return
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		written := false
		for range ticker.C {
			if written {
				return
			}
			written = writeShadowReportOnExpiry(wrapper, stderr, written)
		}
	}()
}

// writeInitialShadowReport persists the shadow trial report at serve
// startup when shadow_report_path is configured (fail closed on error).
func writeInitialShadowReport(wrapper *MCPWrapper, stderr io.Writer) bool {
	if wrapper.config.ShadowReportPath == "" {
		return true
	}
	if _, err := wrapper.WriteShadowTrialReport(wrapper.config.ShadowReportPath); err != nil {
		fmt.Fprintf(stderr, "write shadow trial report: %v\n", err)
		return false
	}
	return true
}

// cmdExplain prints a receipt explanation: coarse by default (agent-facing
// fields only), --full includes evaluated constraints and obligations
// (P11-R11 separated surfaces).
func cmdExplain(args []string, stdout, stderr io.Writer) int {
	path := ""
	full := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--file":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "usage: agentid explain --file <receipt.json> [--full]")
				return 2
			}
			path = args[i+1]
			i++
		case "--full":
			full = true
		default:
			if path == "" && !strings.HasPrefix(args[i], "-") {
				path = args[i]
			} else {
				fmt.Fprintln(stderr, "usage: agentid explain --file <receipt.json> [--full]")
				return 2
			}
		}
	}
	if path == "" {
		fmt.Fprintln(stderr, "usage: agentid explain --file <receipt.json> [--full]")
		return 2
	}
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	value, err := DecodeJSON(data)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	receipt := ReceiptFromMap(AsMap(value))
	decision := receipt.Decision
	coarse := map[string]any{
		"receipt_id":      receipt.ID,
		"result":          stringField(decision, "result"),
		"reason_code":     stringField(decision, "reason_code"),
		"envelope_digest": stringField(decision, "envelope_digest"),
		"profile_digest":  stringField(decision, "profile_digest"),
		"policy_digest":   stringField(decision, "policy_digest"),
	}
	if full {
		coarse["explanation"] = stringField(decision, "explanation")
		coarse["constraints_evaluated"] = decision["constraints_evaluated"]
		coarse["obligations"] = decision["obligations"]
		coarse["reason"] = stringField(decision, "reason")
	}
	out, err := json.MarshalIndent(coarse, "", "  ")
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintln(stdout, string(out))
	return 0
}

// classifyVerifyProblems splits verification problems into hard failures
// (INVALID) and missing-key problems (not_checked -> UNVERIFIED, P14-R09).
func classifyVerifyProblems(problems []string) (hard, keyMissing []string) {
	for _, problem := range problems {
		lower := strings.ToLower(problem)
		if strings.Contains(lower, "no public keys supplied") || strings.Contains(lower, "kid not published") ||
			strings.Contains(lower, "signer key missing") || strings.Contains(lower, "unknown status signing key") ||
			(strings.Contains(lower, "key unknown") && !strings.Contains(lower, "signature invalid or kid unknown")) {
			keyMissing = append(keyMissing, problem)
			continue
		}
		hard = append(hard, problem)
	}
	return hard, keyMissing
}

// cmdReceiptsDisclosure implements `agentid receipts disclosure --sink DIR
// --principal ID [--from T] [--to T]`: plain-language per-principal
// disclosure (P15-R06). Read-only; prints no payloads or amounts.
func cmdReceiptsDisclosure(args []string, stdout, stderr io.Writer) int {
	sinkDir, principal := "", ""
	var from, to time.Time
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--sink":
			if i+1 < len(args) {
				i++
				sinkDir = args[i]
			}
		case "--principal":
			if i+1 < len(args) {
				i++
				principal = args[i]
			}
		case "--from":
			if i+1 < len(args) {
				i++
				parsed, err := time.Parse(timeLayout, args[i])
				if err != nil {
					fmt.Fprintln(stderr, "--from must be RFC3339")
					return 2
				}
				from = parsed
			}
		case "--to":
			if i+1 < len(args) {
				i++
				parsed, err := time.Parse(timeLayout, args[i])
				if err != nil {
					fmt.Fprintln(stderr, "--to must be RFC3339")
					return 2
				}
				to = parsed
			}
		}
	}
	if sinkDir == "" || principal == "" {
		fmt.Fprintln(stderr, "usage: agentid receipts disclosure --sink DIR --principal ID [--from T] [--to T]")
		return 2
	}
	ledger, err := LoadLedgerFromSinkDir(sinkDir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	entries := DisclosureEntries(ledger, PseudonymousID(principal), from, to)
	if len(entries) == 0 {
		fmt.Fprintln(stdout, "no recorded actions for this principal in the period")
		return 0
	}
	for _, entry := range entries {
		fmt.Fprintf(stdout, "%s %s on %s: %s\n", entry.At, entry.Action, entry.System, entry.Outcome)
	}
	return 0
}
