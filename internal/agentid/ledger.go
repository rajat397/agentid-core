package agentid

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Ledger is an append-only, hash-chained receipt trail.
type Ledger struct {
	mu         sync.Mutex
	Receipts   []*Receipt
	SignerKeys map[string]string
	// UsedApprovals tracks consumed approval replay keys; ApprovalStoreDir persists durable O_EXCL markers.
	UsedApprovals    map[string]bool
	ApprovalStoreDir string
	// SinkDir, when set, appends each receipt (canonical JSON line) to
	// <SinkDir>/receipts.jsonl BEFORE the in-memory append: a sink write
	// failure fails the mint and leaves the chain untouched (§4.7 ack =
	// fsynced spool append). Empty = in-memory only.
	SinkDir string
	// SinkMaxBytes, when >0, bounds the local spool: appends beyond the
	// bound fail closed (RC-E004) instead of growing without limit.
	SinkMaxBytes int64
	// WebhookURL, when set, POSTs each receipt JSON to this endpoint
	// after spooling. With a spool the webhook is best-effort (spool is
	// the durable record); webhook-only failure fails the mint.
	WebhookURL string
	// ObjectSinkURL, when set, PUTs each receipt as one object at
	// <url>/<receipt_id>.json. Same durability rule as the webhook:
	// best-effort beside a spool, fatal when it is the only record.
	// ObjectSinkToken is sent as a Bearer credential when set.
	ObjectSinkURL   string
	ObjectSinkToken string
	// ObjectLockMode/ObjectLockRetainUntil, when both set, add S3
	// Object Lock headers to S3 PUTs (WORM retention): mode is
	// GOVERNANCE or COMPLIANCE, retain-until is RFC3339. S3 path only;
	// the generic HTTP object sink ignores them.
	ObjectLockMode        string
	ObjectLockRetainUntil string
	// SIEMURL, when set, POSTs each receipt as a Splunk HEC event
	// ({"time": unix, "sourcetype": ..., "event": receipt}) with an
	// "Authorization: Splunk <SIEMToken>" header. Same durability rule
	// as the webhook/object sinks: best-effort beside a spool, fatal
	// when it is the only record.
	SIEMURL   string
	SIEMToken string
}

// validateObjectLock checks the S3 object-lock pair: both fields together,
// a known mode, and an RFC3339 retain-until date.
func validateObjectLock(mode, retainUntil string) error {
	if mode == "" && retainUntil == "" {
		return nil
	}
	if mode == "" || retainUntil == "" {
		return fmt.Errorf("evidence object lock requires both mode and retain-until")
	}
	if mode != "GOVERNANCE" && mode != "COMPLIANCE" {
		return fmt.Errorf("evidence_object_lock_mode must be GOVERNANCE or COMPLIANCE, got %q", mode)
	}
	if _, err := time.Parse(time.RFC3339, retainUntil); err != nil {
		return fmt.Errorf("evidence_object_lock_retain_until must be RFC3339: %w", err)
	}
	return nil
}

// RegisterKeys records public key material used to sign receipts in this ledger.
func (l *Ledger) RegisterKeys(keys map[string]string) {
	if l.SignerKeys == nil {
		l.SignerKeys = map[string]string{}
	}
	for kid, material := range keys {
		l.SignerKeys[kid] = material
	}
}

// Append links a receipt to the current chain head and assigns its id.
func (l *Ledger) Append(receipt *Receipt) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	// Sink-backed ledgers serialize across processes: hold an exclusive
	// file lock and adopt any receipts another process appended since
	// this ledger's in-memory head (P12-R09/CN-E006).
	var unlockSink func()
	if l.SinkDir != "" {
		unlock, err := l.lockSink()
		if err != nil {
			return err
		}
		unlockSink = unlock
		// Defer-style release: no return path can leak the flock.
		defer func() {
			if unlockSink != nil {
				unlockSink()
			}
		}()
		if err := l.syncFromSinkLocked(); err != nil {
			return err
		}
	}
	expected := stringsRepeatedZero
	if len(l.Receipts) > 0 {
		hash, err := l.Receipts[len(l.Receipts)-1].Hash()
		if err != nil {
			return err
		}
		expected = hash
	}
	if receipt.PrevHash != expected {
		if receipt.ID == "" && receipt.Signature == nil && l.SinkDir != "" {
			// Stale in-memory head from a concurrent writer: adopt the
			// synced head (unsigned receipt: no signed body to invalidate;
			// id recomputed below). Signed stale appends conflict-explode
			// instead of forking (CN-E006; callers retry append only).
			receipt.PrevHash = expected
		} else {
			return fmt.Errorf("CN-E006: prev_hash does not match the current chain head (append conflict; retry append only)")
		}
	}
	data, err := CanonicalJSON(receipt.Body())
	if err != nil {
		return err
	}
	if hit := scanReceiptSecrets(data); hit != "" {
		return fmt.Errorf("RC-E007: receipt body contains secret-like material (%s); refusing mint", hit)
	}
	wantID := "rcp_" + DigestSHA256(data)
	if receipt.ID == "" {
		receipt.ID = wantID
	} else if receipt.ID != wantID {
		// S2-04 full-digest id; reject wrong/truncated id.
		return fmt.Errorf("receipt id must be full body digest %q", wantID)
	}
	durable := false
	if l.SinkDir != "" {
		if err := l.appendToSink(receipt); err != nil {
			return err
		}
		durable = true
		// Durable point reached: release the cross-process lock before
		// best-effort network sinks so other writers never stall on them.
		unlockSink()
		unlockSink = nil
	}
	if l.ObjectSinkURL != "" {
		if err := l.putObject(receipt); err != nil {
			if !durable {
				return err
			}
			// Spool already durable: object sink is best-effort (§4.7).
		} else {
			durable = true
		}
	}
	if l.WebhookURL != "" {
		if err := l.postToWebhook(receipt); err != nil && !durable {
			return err
		}
	}
	if l.SIEMURL != "" {
		if err := l.postToSIEM(receipt); err != nil && !durable {
			return err
		}
	}
	l.Receipts = append(l.Receipts, receipt)
	return nil
}

// lockSink takes the exclusive cross-process sink lock (CN-E006).
func (l *Ledger) lockSink() (func(), error) {
	if err := os.MkdirAll(l.SinkDir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(l.SinkDir, "receipts.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

// syncFromSinkLocked adopts sink lines appended by other processes since
// this ledger's in-memory head. Caller holds the sink lock and l.mu.
func (l *Ledger) syncFromSinkLocked() error {
	data, err := os.ReadFile(filepath.Join(l.SinkDir, "receipts.jsonl"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(lines) == 1 && lines[0] == "" {
		lines = []string{}
	}
	if len(lines) < len(l.Receipts) {
		return fmt.Errorf("CN-E006: sink diverged (file has %d receipts, memory has %d)", len(lines), len(l.Receipts))
	}
	if len(l.Receipts) > 0 {
		// Prefix identity: the file line at our head position must hash to
		// our in-memory head (same-count divergence is never adopted).
		value, err := DecodeJSON([]byte(lines[len(l.Receipts)-1]))
		if err != nil {
			return fmt.Errorf("CN-E006: sink prefix unreadable: %w", err)
		}
		fileHead := ReceiptFromMap(AsMap(value))
		fileHash, err := fileHead.Hash()
		if err != nil {
			return err
		}
		memHash, err := l.Receipts[len(l.Receipts)-1].Hash()
		if err != nil {
			return err
		}
		if fileHash != memHash {
			return fmt.Errorf("CN-E006: sink prefix diverged at receipt %d", len(l.Receipts)-1)
		}
	}
	head := stringsRepeatedZero
	if len(l.Receipts) > 0 {
		hash, err := l.Receipts[len(l.Receipts)-1].Hash()
		if err != nil {
			return err
		}
		head = hash
	}
	for _, line := range lines[len(l.Receipts):] {
		value, err := DecodeJSON([]byte(line))
		if err != nil {
			return fmt.Errorf("CN-E006: sink tail unreadable: %w", err)
		}
		adopted := ReceiptFromMap(AsMap(value))
		if adopted.PrevHash != head {
			return fmt.Errorf("CN-E006: sink tail linkage broken (adopted prev %q, want head %q)", adopted.PrevHash, head)
		}
		hash, err := adopted.Hash()
		if err != nil {
			return err
		}
		head = hash
		l.Receipts = append(l.Receipts, &adopted)
	}
	return nil
}

func (l *Ledger) appendToSink(receipt *Receipt) error {
	line, err := CanonicalJSON(receipt.ToMap())
	if err != nil {
		return err
	}
	if err := os.MkdirAll(l.SinkDir, 0o700); err != nil {
		return err
	}
	if l.SinkMaxBytes > 0 {
		var size int64
		if info, serr := os.Stat(filepath.Join(l.SinkDir, "receipts.jsonl")); serr == nil {
			size = info.Size()
		} else if !os.IsNotExist(serr) {
			return serr
		}
		if size+int64(len(line))+1 > l.SinkMaxBytes {
			return fmt.Errorf("RC-E004: sink spool full (%d+%d > %d bytes)", size, len(line)+1, l.SinkMaxBytes)
		}
	}
	f, err := os.OpenFile(filepath.Join(l.SinkDir, "receipts.jsonl"),
		os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		return err
	}
	return f.Sync()
}

// LoadLedgerFromSinkDir reloads receipts written by a sink into a fresh
// ledger with chain validation (Append enforces prev_hash + full ids).
// The returned ledger keeps the same SinkDir so appends continue the chain.
// maxSinkBytes bounds untrusted sink reads (P14-R04).
const maxSinkBytes = 256 << 20

func LoadLedgerFromSinkDir(dir string) (*Ledger, error) {
	data, err := readBoundedFile(filepath.Join(dir, "receipts.jsonl"), maxSinkBytes)
	if err != nil {
		return nil, err
	}
	ledger := &Ledger{SinkDir: dir}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		value, err := DecodeJSON([]byte(line))
		if err != nil {
			return nil, err
		}
		receipt := ReceiptFromMap(AsMap(value))
		// Append would re-write to the sink; append in-memory only here.
		saved := ledger.SinkDir
		ledger.SinkDir = ""
		appendErr := ledger.Append(&receipt)
		ledger.SinkDir = saved
		if appendErr != nil {
			return nil, appendErr
		}
	}
	return ledger, nil
}

// checkReceiptID enforces S2-04 id integrity: id == "rcp_" + Hash(Body-without-id), full digest.
func checkReceiptID(receipt *Receipt, hash string, i int) []string {
	want := "rcp_" + hash
	if receipt.ID == "" {
		return []string{fmt.Sprintf("receipt[%d] id missing: want %q", i, want)}
	}
	if receipt.ID != want {
		return []string{fmt.Sprintf("receipt[%d] id %q != %q (full body digest)", i, receipt.ID, want)}
	}
	return nil
}

const stringsRepeatedZero = "0000000000000000000000000000000000000000000000000000000000000000"

const ZeroHash = stringsRepeatedZero

// VerifyHashes checks hash-chain links without requiring signature keys.
func (l *Ledger) VerifyHashes() []string {
	problems := []string{}
	expected := stringsRepeatedZero
	for i, receipt := range l.Receipts {
		if receipt.PrevHash != expected {
			problems = append(problems, fmt.Sprintf(
				"receipt[%d] prev_hash broken: expected %s… got %s…",
				i, expected[:12], receipt.PrevHash[:min(12, len(receipt.PrevHash))]))
			break
		}
		hash, err := receipt.Hash()
		if err != nil {
			problems = append(problems, fmt.Sprintf("receipt[%d] hash failed: %v", i, err))
			break
		}
		if problems2 := checkReceiptID(receipt, hash, i); len(problems2) > 0 {
			problems = append(problems, problems2...)
			break
		}
		if receipt.SchemaVersion < 0 || receipt.SchemaVersion > 2 {
			problems = append(problems, fmt.Sprintf("receipt[%d] unsupported schema_version %d", i, receipt.SchemaVersion))
		}
		// Hash-only gate: legacy receipts predating the executed field are
		// tolerated here; strict succeeded=>executed lives in VerifyChain /
		// VerifyReceiptExternal.
		if stringField(receipt.Outcome, "status") == "succeeded" {
			if exec, present := receipt.Outcome["executed"]; present && exec != true {
				problems = append(problems, fmt.Sprintf("receipt[%d] succeeded without executed=true (P13-R09)", i))
			}
		}
		expected = hash
	}
	if len(l.Receipts) == 0 {
		problems = append(problems, "ledger is empty")
	}
	return problems
}

// VerifyChain checks hash links and all available signatures by algorithm.
func (l *Ledger) VerifyChain(publicKeys map[string]string) []string {
	problems := []string{}
	expected := stringsRepeatedZero
	for i, receipt := range l.Receipts {
		if receipt.PrevHash != expected {
			problems = append(problems, fmt.Sprintf(
				"receipt[%d] prev_hash broken: expected %s… got %s…",
				i, expected[:12], receipt.PrevHash[:min(12, len(receipt.PrevHash))]))
			break
		}
		keys := publicKeys
		if keys == nil {
			keys = l.SignerKeys
		}
		hash, err := receipt.Hash()
		if err != nil {
			problems = append(problems, fmt.Sprintf("receipt[%d] hash failed: %v", i, err))
			break
		}
		if receipt.SchemaVersion < 0 || receipt.SchemaVersion > 2 {
			problems = append(problems, fmt.Sprintf("receipt[%d] unsupported schema_version %d", i, receipt.SchemaVersion))
		}
		if stringField(receipt.Outcome, "status") == "succeeded" && receipt.Outcome["executed"] != true {
			problems = append(problems, fmt.Sprintf("receipt[%d] succeeded without executed=true (P13-R09)", i))
		}
		// S2-04: id integrity — id == "rcp_" + Hash(Body-without-id), full digest.
		problems = append(problems, checkReceiptID(receipt, hash, i)...)
		// S2-04: signature_alg consistency — signed `signature_alg` must be
		// non-empty and match unsigned `signature.alg` for the primary signature.
		if receipt.SignatureAlg == "" {
			problems = append(problems, fmt.Sprintf("receipt[%d] signature_alg empty", i))
		}
		if receipt.Signature == nil {
			problems = append(problems, fmt.Sprintf("receipt[%d] missing primary signature", i))
		} else {
			if receipt.Signature.Alg != receipt.SignatureAlg {
				problems = append(problems, fmt.Sprintf(
					"receipt[%d] signature_alg %q != signature.alg %q",
					i, receipt.SignatureAlg, receipt.Signature.Alg))
			}
			material, ok := keys[receipt.Signature.Kid]
			if !ok {
				problems = append(problems, fmt.Sprintf(
					"receipt[%d] signature not verified: no public keys supplied", i))
			} else if !VerifySignature(receipt.Signature.Alg, material,
				receipt.Body(), receipt.Signature.Value) {
				problems = append(problems, fmt.Sprintf(
					"receipt[%d] signature invalid or kid unknown", i))
			}
		}
		for j, signature := range receipt.Signatures {
			material, ok := keys[signature.Kid]
			if !ok {
				problems = append(problems, fmt.Sprintf(
					"receipt[%d] additional signature[%d] not verified: key unknown", i, j))
			} else if !VerifySignature(signature.Alg, material,
				receipt.Body(), signature.Value) {
				problems = append(problems, fmt.Sprintf(
					"receipt[%d] additional signature[%d] invalid", i, j))
			}
		}
		expected = hash
	}
	if len(l.Receipts) == 0 {
		problems = append(problems, "ledger is empty")
	}
	return problems
}

// TotalFor sums one numeric attribute path for a root key within a period.
func (l *Ledger) TotalFor(path, key, periodStart string, currency *string,
	audience ...string) (string, error) {
	aud := ""
	if len(audience) > 0 {
		aud = audience[0]
	}
	total := new(big.Rat)
	for _, receipt := range l.Receipts {
		if stringField(receipt.Decision, "result") != "allowed" {
			continue
		}
		// S2-03/P1: result receipts (appendDownstreamResult) are not extra spend.
		if _, hasDownstreamStatus := receipt.Outcome["downstream_status"]; hasDownstreamStatus {
			continue
		}
		attributes := AsMap(AsMap(receipt.Resource)["attributes"])
		if stringValue(attributes["budget_key"]) != key {
			continue
		}
		if stringValue(attributes["aud"]) != aud {
			continue
		}
		if currency != nil && stringValue(attributes["currency"]) != *currency {
			continue
		}
		if periodStart != "" {
			if ps, err := parseRFC3339UTC(periodStart); err == nil {
				if issued, err2 := parseRFC3339UTC(receipt.IssuedAt); err2 == nil {
					if issued.Before(ps) {
						continue
					}
				} else {
					continue
				}
			} else if receipt.IssuedAt < periodStart {
				continue
			} // legacy honesty; invalid timestamps not counted
		}
		observed, err := Resolve(map[string]any{"attributes": attributes}, path)
		if err != nil {
			continue
		}
		value, err := decimalOfObserved(observed)
		if err != nil {
			continue
		}
		total.Add(total, value)
	}
	return total.FloatString(2), nil
}

// TotalSpend is the legacy money-shaped wrapper over TotalFor.
func (l *Ledger) TotalSpend(rootBudget, periodStart, currency string) (string, error) {
	return l.TotalFor("/attributes/amount", rootBudget, periodStart, &currency)
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// IsApprovalUsed reports whether an approval replay key was consumed.
func (l *Ledger) IsApprovalUsed(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.UsedApprovals != nil && l.UsedApprovals[key] {
		return true
	}
	if l.ApprovalStoreDir != "" {
		marker := filepath.Join(l.ApprovalStoreDir, DigestSHA256([]byte(key))+".used")
		if _, err := os.Stat(marker); err == nil {
			return true
		}
	}
	return false
}

// MarkApprovalUsed routes through ConsumeApproval; returns true iff newly consumed; not exactly-once downstream.
func (l *Ledger) MarkApprovalUsed(key string) bool { return l.ConsumeApproval(key) }

// ConsumeApproval marks key used once (single-use replay rejection); atomic in-process
// Mutex + durable O_EXCL marker on a shared atomic FS; file Sync; fail-closed on error;
// no directory sync / network absolute / crash absolute / exactly-once downstream.
func (l *Ledger) ConsumeApproval(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if key == "" {
		return false
	}
	if l.UsedApprovals != nil && l.UsedApprovals[key] {
		return false
	}
	if l.ApprovalStoreDir != "" {
		ok := durableConsume(l.ApprovalStoreDir, key)
		if !ok {
			return false
		}
	}
	if l.UsedApprovals == nil {
		l.UsedApprovals = map[string]bool{}
	}
	l.UsedApprovals[key] = true
	return true
}

func durableConsume(dir, key string) bool {
	if dir == "" {
		return true
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return false
	}
	marker := filepath.Join(dir, DigestSHA256([]byte(key))+".used")
	f, err := os.OpenFile(marker, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return false
	} // already exists => replay
	if syncErr := f.Sync(); syncErr != nil {
		_ = f.Close()
		return false
	}
	if closeErr := f.Close(); closeErr != nil {
		return false
	}
	return true
}

// VerifyChainSkew verifies chain + issued_at not in future beyond maxClockSkew seconds
// + issued_at valid + issued_at order. Every receipt time is normalized to UTC
// (an offset or fractional spelling is the same instant, not an invalid one)
// and the declared skew bounds both the future check and the ordering check
// (P3-R04), the same skew band the predicate evaluator uses. Additive (no
// schema change).
func (l *Ledger) VerifyChainSkew(publicKeys map[string]string, maxClockSkew int) []string {
	problems := l.VerifyChain(publicKeys)
	now := time.Now().UTC()
	skew := time.Duration(maxClockSkew) * time.Second
	var last time.Time
	for i, receipt := range l.Receipts {
		ts, err := parseRFC3339UTC(receipt.IssuedAt)
		if err != nil {
			problems = append(problems, fmt.Sprintf("receipt[%d] invalid issued_at %q", i, receipt.IssuedAt))
			continue
		}
		if ts.After(now.Add(skew)) {
			problems = append(problems, fmt.Sprintf("receipt[%d] issued_at too far in future", i))
		}
		// Within the skew two clocks are indistinguishable, so a reordering
		// inside the band is not a problem; only a receipt earlier than the
		// previous one beyond the band is.
		if !last.IsZero() && ts.Add(skew).Before(last) {
			problems = append(problems, fmt.Sprintf("receipt[%d] issued_at before previous", i))
		}
		last = ts
	}
	return problems
}

// postToWebhook POSTs one receipt (canonical JSON) to the configured
// webhook endpoint. Non-2xx is an error; callers decide fatality by
// whether a durable spool exists (§4.7).
func (l *Ledger) postToWebhook(receipt *Receipt) error {
	line, err := CanonicalJSON(receipt.ToMap())
	if err != nil {
		return err
	}
	client := noRedirectClient(5 * time.Second)
	resp, err := client.Post(l.WebhookURL, "application/json", bytes.NewReader(line))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("evidence webhook HTTP %d", resp.StatusCode)
	}
	return nil
}

// postToSIEM sends one receipt as a Splunk HEC JSON event.
func (l *Ledger) postToSIEM(receipt *Receipt) error {
	payload, err := CanonicalJSON(map[string]any{
		"time":       time.Now().Unix(),
		"sourcetype": "agentid:receipt",
		"source":     "agentid",
		"event":      receipt.ToMap(),
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, l.SIEMURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if l.SIEMToken != "" {
		req.Header.Set("Authorization", "Splunk "+l.SIEMToken)
	}
	client := noRedirectClient(5 * time.Second)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("evidence siem sink HTTP %d", resp.StatusCode)
	}
	return nil
}

// putObject PUTs one receipt as a single object at
// <ObjectSinkURL>/<receipt_id>.json. s3:// URLs use S3 SigV4 signing
// (stdlib only; credentials from AWS_ACCESS_KEY_ID /
// AWS_SECRET_ACCESS_KEY, region from AWS_REGION/AWS_DEFAULT_REGION,
// endpoint override AGENTID_S3_ENDPOINT for S3-compatible stores).
func (l *Ledger) putObject(receipt *Receipt) error {
	if strings.HasPrefix(l.ObjectSinkURL, "s3://") {
		return l.putS3Object(receipt)
	}
	line, err := CanonicalJSON(receipt.ToMap())
	if err != nil {
		return err
	}
	url := strings.TrimSuffix(l.ObjectSinkURL, "/") + "/" + receipt.ID + ".json"
	client := noRedirectClient(10 * time.Second)
	req, err := http.NewRequest(http.MethodPut, url, bytes.NewReader(line))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if l.ObjectSinkToken != "" {
		req.Header.Set("Authorization", "Bearer "+l.ObjectSinkToken)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("evidence object sink HTTP %d", resp.StatusCode)
	}
	return nil
}

// putS3Object PUTs one receipt to an S3-compatible endpoint with SigV4
// auth. Path-style addressing: <endpoint>/<bucket>/<prefix><id>.json.
func (l *Ledger) putS3Object(receipt *Receipt) error {
	rest := strings.TrimPrefix(l.ObjectSinkURL, "s3://")
	bucket, prefix, _ := strings.Cut(rest, "/")
	if bucket == "" {
		return fmt.Errorf("evidence object sink: s3 URL %q has no bucket", l.ObjectSinkURL)
	}
	if prefix != "" && !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	accessKey := os.Getenv("AWS_ACCESS_KEY_ID")
	secretKey := os.Getenv("AWS_SECRET_ACCESS_KEY")
	if accessKey == "" || secretKey == "" {
		return fmt.Errorf("evidence object sink: AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY not set")
	}
	region := os.Getenv("AWS_REGION")
	if region == "" {
		region = os.Getenv("AWS_DEFAULT_REGION")
	}
	if region == "" {
		region = "us-east-1"
	}
	body, err := CanonicalJSON(receipt.ToMap())
	if err != nil {
		return err
	}
	endpoint := strings.TrimSuffix(os.Getenv("AGENTID_S3_ENDPOINT"), "/")
	if endpoint == "" {
		endpoint = "https://s3." + region + ".amazonaws.com"
	}
	payloadHash := sha256.Sum256(body)
	payloadHashHex := hex.EncodeToString(payloadHash[:])
	objectPath := "/" + bucket + "/" + prefix + receipt.ID + ".json"
	req, err := http.NewRequest(http.MethodPut, endpoint+objectPath, bytes.NewReader(body))
	if err != nil {
		return err
	}
	now := dateTimeNow()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	req.Header.Set("x-amz-content-sha256", payloadHashHex)
	req.Header.Set("x-amz-date", amzDate)
	// STS temporary credentials: signed when present (same env
	// precedence as the AWS secret provider).
	if token := os.Getenv("AWS_SESSION_TOKEN"); token != "" {
		req.Header.Set("X-Amz-Security-Token", token)
	} else if token := os.Getenv("AWS_SECURITY_TOKEN"); token != "" {
		req.Header.Set("X-Amz-Security-Token", token)
	}
	if err := validateObjectLock(l.ObjectLockMode, l.ObjectLockRetainUntil); err != nil {
		return err
	}
	if l.ObjectLockMode != "" {
		req.Header.Set("X-Amz-Object-Lock-Mode", l.ObjectLockMode)
		req.Header.Set("X-Amz-Object-Lock-Retain-Until-Date", l.ObjectLockRetainUntil)
	}
	if l.ObjectSinkToken != "" {
		// Generic bearer token ignored in S3 mode (SigV4 is the auth);
		// kept unset to avoid leaking credentials to third parties.
		_ = l.ObjectSinkToken
	}
	signS3Request(req, accessKey, secretKey, region, dateStamp, amzDate, payloadHashHex)
	client := noRedirectClient(10 * time.Second)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("evidence object sink HTTP %d", resp.StatusCode)
	}
	return nil
}

func signS3Request(req *http.Request, accessKey, secretKey, region, dateStamp, amzDate, payloadHashHex string) {
	signSigV4Request(req, "s3", accessKey, secretKey, region, dateStamp, amzDate, payloadHashHex)
}

// secretPatterns are anchored, high-confidence credential shapes; a
// receipt body (canonical JSON) matching any is refused at mint
// (P13-R07). Near-miss prose ("task-42", "api_key rotation") must pass.
var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)bearer\s+[a-z0-9\-_\.=]{12,}`),
	regexp.MustCompile(`(?i)password\\?"?\s*[:=]`),
	regexp.MustCompile(`(?i)api[_-]?key\\?"?\s*[:=]`),
	regexp.MustCompile(`(?i)client[_-]?secret\\?"?\s*[:=]`),
	regexp.MustCompile(`(?i)secret\\?"?\s*[:=]\s*\S{6,}`),
	regexp.MustCompile(`(?i)sk-[a-z0-9_-]{16,}`),
	regexp.MustCompile(`-----begin`),
	regexp.MustCompile(`(?i)aws_access_key_id\s*[:=]`),
}

// scanReceiptSecrets returns the matched pattern, or "" when clean.
func scanReceiptSecrets(body []byte) string {
	for _, pattern := range secretPatterns {
		if pattern.Match(body) {
			return pattern.String()
		}
	}
	return ""
}
