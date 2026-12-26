package agentid

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

// Reload re-reads the configuration this wrapper was loaded from and swaps it
// in if - and only if - the new deployment passes every gate that guarded
// startup, plus freshness. It is the refresh path of P1-R12: without it a
// long-running gate can only be refreshed by recompile + restart.
//
// A reload is an authority change, so the new configuration must clear the
// exact startup gates (config parse, bundle signature against trusted keys,
// floor, version chain, approver-registry pin, deployment lineage, widening
// dual-sign) before it can serve. On any failure the last validated
// configuration keeps serving and nothing is applied.
func (w *MCPWrapper) Reload() error {
	if w.configPath == "" {
		return errors.New("reload: this wrapper has no configuration path (built programmatically)")
	}
	return w.ReloadFrom(w.configPath)
}

// ReloadFrom reloads the configuration at path. The path must be the one the
// wrapper was loaded from: the configuration file is an authority anchor, so a
// running gate is never silently re-pointed at another file. Replace the file
// at the same path instead (atomic rename or a symlink swap).
func (w *MCPWrapper) ReloadFrom(path string) error {
	if w.configPath == "" {
		return errors.New("reload: this wrapper has no configuration path (built programmatically)")
	}
	if filepath.Clean(path) != filepath.Clean(w.configPath) {
		return fmt.Errorf("reload: configuration path is fixed at load (%q), refusing %q", w.configPath, path)
	}
	// One reload at a time: a slower earlier load must never overwrite a
	// newer one after it.
	w.reloadSeq.Lock()
	defer w.reloadSeq.Unlock()

	candidate, err := LoadMCPWrapper(path)
	if err != nil {
		w.recordReload(false)
		return fmt.Errorf("reload refused: %w", err)
	}
	// A candidate load already reconciled the shared budget store with the
	// candidate chain (LoadMCPWrapper registers its caps), so from here on a
	// refusal must put the serving chain back before returning.
	refuse := func(err error) error {
		if restoreErr := w.discardCandidate(candidate); restoreErr != nil {
			return fmt.Errorf("reload refused: %w (restoring the serving chain's budget caps also failed: %v)", err, restoreErr)
		}
		w.recordReload(false)
		return fmt.Errorf("reload refused: %w", err)
	}
	// Freshness gate (P1-R12): within TTL the last-good bundle may decide;
	// a bundle already past its TTL would only serve denies, so it is not
	// installed as the new configuration at all.
	if bundleExpired(time.Now(), candidate.config.BundleIssuedAt, candidate.config.BundleTTL) {
		return refuse(fmt.Errorf("the new bundle (issued %s, ttl %s) is stale beyond its TTL",
			candidate.config.BundleIssuedAt.Format(time.RFC3339), candidate.config.BundleTTL))
	}
	// P4-R11/R04: a reload is a pull, and pull must not roll back a pushed or
	// pulled revocation. The candidate's status pin must not regress below
	// the serving pin (LC-E003), or a reloaded configuration carrying an
	// older valid list would resurrect revoked authority.
	if err := w.checkStatusPinNotRegressed(candidate); err != nil {
		return refuse(err)
	}
	if err := w.applyReload(candidate); err != nil {
		return refuse(err)
	}
	w.recordReload(true)
	return nil
}

// checkStatusPinNotRegressed refuses a reload whose status list regresses
// the serving monotonic pin (P4-R04/R11): older version, same version with
// different content, or no list at all when the serving gate has one.
// The pin is read under w.mu (the same lock RefreshStatus writes it under).
func (w *MCPWrapper) checkStatusPinNotRegressed(candidate *MCPWrapper) error {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.statusPinRegressionLocked(candidate)
}

// statusPinRegressionLocked is the pin regression check. Caller holds w.mu
// (read or write) so the check can be performed atomically with the swap in
// applyReload: a concurrent RefreshStatus/IngestStatusPush can never advance
// the pin between the check and the publication.
func (w *MCPWrapper) statusPinRegressionLocked(candidate *MCPWrapper) error {
	if !w.statusVersionSet {
		return nil
	}
	if !candidate.statusVersionSet {
		return fmt.Errorf("LC-E003: reload carries no status list; serving pin version %d would be erased", w.statusVersion)
	}
	if candidate.statusVersion < w.statusVersion {
		return fmt.Errorf("LC-E003: status version rollback on reload: version %d older than serving %d",
			candidate.statusVersion, w.statusVersion)
	}
	if candidate.statusVersion == w.statusVersion && candidate.statusDigest != w.statusDigest {
		return fmt.Errorf("LC-E003: status version %d with different content than the serving list on reload",
			candidate.statusVersion)
	}
	return nil
}

// discardCandidate undoes what loading a candidate did to shared state when
// the reload is then refused: the candidate's own budget store handle is
// closed, and the serving chain's caps are registered again so a refused
// reload never changes budget authority.
func (w *MCPWrapper) discardCandidate(candidate *MCPWrapper) error {
	if candidate == nil {
		return nil
	}
	if store := candidate.config.BudgetStore; store != nil && store != w.config.BudgetStore {
		_ = store.Close()
	}
	if w.config.BudgetStore != nil {
		return w.config.BudgetStore.RegisterChainCaps(w.config.Chain)
	}
	return nil
}

// applyReload publishes a fully validated configuration. The write side of
// reloadMu waits for every in-flight call, so a call decides entirely on the
// old configuration or entirely on the new one, never on a mixture.
func (w *MCPWrapper) applyReload(candidate *MCPWrapper) error {
	w.reloadMu.Lock()
	defer w.reloadMu.Unlock()

	if err := checkReloadableResources(w.config, candidate.config); err != nil {
		return err
	}
	// Process-owned state survives a reload: the receipt chain and its
	// evidence wiring, the metric surface, the runtime-attached policy
	// provider, and the broker/approval workflow holding live in-memory
	// state (their durable state is on disk and shared).
	candidate.config.Ledger = w.ledger
	candidate.config.Metrics = w.metrics
	candidate.config.PolicyProvider = w.config.PolicyProvider
	candidate.config.ApprovalWorkflow = w.config.ApprovalWorkflow
	candidate.config.Broker = w.config.Broker
	// Shadow report path survives reloads that omit it (fallback carry-forward).
	if candidate.config.ShadowReportPath == "" {
		candidate.config.ShadowReportPath = w.config.ShadowReportPath
	}
	// The budget store is durable shared state like the approval workflow:
	// keep the running handle (same directory, checked above) and register the
	// new chain's caps into it before the swap.
	if candidate.config.BudgetStore != w.config.BudgetStore {
		if candidate.config.BudgetStore != nil {
			_ = candidate.config.BudgetStore.Close()
		}
		candidate.config.BudgetStore = w.config.BudgetStore
	}
	if w.config.BudgetStore != nil {
		if err := w.config.BudgetStore.RegisterChainCaps(candidate.config.Chain); err != nil {
			return fmt.Errorf("budget store: %w", err)
		}
	}
	candidate.ledger = w.ledger

	w.mu.Lock()
	defer w.mu.Unlock()
	// Re-check the status pin under the lock that serializes RefreshStatus /
	// IngestStatusPush writes: a refresh that advanced the serving pin after
	// the early check must make this reload refuse rather than roll back.
	if err := w.statusPinRegressionLocked(candidate); err != nil {
		return err
	}
	// Trial history survives reload: prior active trials conclude, then the
	// candidate's trial (if any) is appended — never silently discarded.
	// All of this happens on a copy first: the persisted report is written
	// (temp+rename) BEFORE any serving state commits, so a write failure
	// refuses the reload with serving config and history untouched.
	mergedTrials := make([]ShadowTrial, len(w.shadowTrials))
	copy(mergedTrials, w.shadowTrials)
	for i := range mergedTrials {
		if mergedTrials[i].Status != "active" {
			continue
		}
		// A trial whose expiry already passed is expired, not concluded.
		if expiry, err := time.Parse(time.RFC3339, mergedTrials[i].ExpiresAt); err == nil && time.Now().UTC().After(expiry) {
			mergedTrials[i].Status = "expired"
		} else {
			mergedTrials[i].Status = "concluded"
		}
	}
	mergedTrials = append(mergedTrials, candidate.shadowTrials...)
	reportPath := candidate.config.ShadowReportPath
	if reportPath == "" {
		reportPath = w.config.ShadowReportPath // serving config fallback
	}
	if reportPath != "" && (len(mergedTrials) > 0) {
		if _, err := writeShadowReportTo(reportPath, mergedTrials); err != nil {
			return fmt.Errorf("write shadow trial report: %w", err)
		}
	}
	w.shadowTrials = mergedTrials
	w.config = candidate.config
	if w.approvalAuthTokenOverride != "" {
		w.config.ApprovalAuthToken = w.approvalAuthTokenOverride
	}
	// P8-R07: receipts and shadow guard must run on the candidate's effective
	// config identity, recomputed after preserved-component mutations.
	w.configDigest = EffectiveConfigDigest(w.config)
	integrityOK, _ := checkConfigIntegrity(w.config)
	w.configIntegrity = integrityOK
	w.setToolSnapshot(candidate.toolSnapshot())
	w.bundlePolicy = candidate.bundlePolicy
	w.statusLookup = candidate.statusLookup
	w.statusMod = candidate.statusMod
	w.statusSize = candidate.statusSize
	// P4-C (F4): advance the serving status pin on successful reload so an
	// older token/list cannot be replayed after a forward reload.
	w.statusVersion = candidate.statusVersion
	w.statusVersionSet = candidate.statusVersionSet
	w.statusDigest = candidate.statusDigest
	if w.config.OTelEndpoint != "" {
		w.otelExporter = candidate.otelExporter
	} else {
		w.otelExporter = nil
	}
	if w.config.BudgetStore != nil {
		if count, err := w.config.BudgetStore.UnresolvedCount(); err == nil {
			w.metrics.SetBudgetUnresolved(count)
		}
	}
	return nil
}

// checkReloadableResources refuses a reload that would change a resource the
// running process already owns. Applying only part of such a change would be a
// silent half-truth (old evidence wiring under a new config), so it is an
// explicit refusal: restart to move them.
func checkReloadableResources(current, next MCPWrapperConfig) error {
	if ledgerSinks(current.Ledger) != ledgerSinks(next.Ledger) {
		return errors.New("evidence sink settings changed; the running receipt chain keeps its wiring (restart to move evidence)")
	}
	if approvalWorkflowDir(current.ApprovalWorkflow) != approvalWorkflowDir(next.ApprovalWorkflow) {
		return errors.New("approval workflow settings changed; the running workflow keeps its in-memory state (restart to change it)")
	}
	if brokerDir(current.Broker) != brokerDir(next.Broker) {
		return errors.New("broker settings changed; the running broker keeps its leases (restart to change it)")
	}
	if budgetStoreDir(current.BudgetStore) != budgetStoreDir(next.BudgetStore) {
		return errors.New("budget store settings changed; the running store keeps its reservations (restart to move it)")
	}
	if killSwitchDir(current.KillSwitches) != killSwitchDir(next.KillSwitches) {
		return errors.New("kill switch settings changed; the running store keeps its state (restart to change it)")
	}
	if breakGlassDir(current.BreakGlass) != breakGlassDir(next.BreakGlass) {
		return errors.New("break-glass settings changed; the running store keeps its grants (restart to change it)")
	}
	if recertDir(current.Recerts) != recertDir(next.Recerts) {
		return errors.New("recertification settings changed; the running store keeps its records (restart to change it)")
	}
	return nil
}

// budgetStoreDir is the comparable identity of a budget store configuration.
func budgetStoreDir(s *BudgetStore) string {
	if s == nil {
		return ""
	}
	return s.Dir
}

// ledgerSinks is the comparable identity of an evidence sink configuration.
func ledgerSinks(l *Ledger) [8]string {
	if l == nil {
		return [8]string{}
	}
	return [8]string{l.SinkDir, l.WebhookURL, l.ObjectSinkURL, l.ObjectSinkToken,
		l.ObjectLockMode, l.ObjectLockRetainUntil, l.SIEMURL, l.SIEMToken}
}

func approvalWorkflowDir(wf *ApprovalWorkflow) string {
	if wf == nil || wf.durable == nil {
		return ""
	}
	return wf.durable.Dir
}

func brokerDir(b *LeaseBroker) string {
	if b == nil {
		return ""
	}
	return b.Dir
}

// recordReload accounts one reload outcome on the metric surface.
func (w *MCPWrapper) recordReload(success bool) {
	if w.metrics != nil {
		w.metrics.RecordReload(success)
	}
}

// watchReloadSignal reloads on every signal received on hup, keeping the
// serving configuration when a reload is refused and reporting the reason.
func watchReloadSignal(w *MCPWrapper, hup <-chan os.Signal, out io.Writer) {
	for range hup {
		if err := w.Reload(); err != nil {
			fmt.Fprintf(out, "%v\n", err)
			continue
		}
		fmt.Fprintln(out, "configuration reloaded")
	}
}

// installReloadSignal wires SIGHUP to a reload of w. The process owns signal
// handling here: no other handler is installed in these commands.
func installReloadSignal(w *MCPWrapper, out io.Writer) {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go watchReloadSignal(w, hup, out)
}
