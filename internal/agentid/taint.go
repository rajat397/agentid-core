package agentid

// R2 slice (a): per-principal taint state. Keys are principal-ref
// digests (the same pseudonymous principal identity receipts carry),
// never session ids — that is what makes a later session inherit an
// earlier session's labels. In-memory in this slice; durable replay is
// slice (b). Empty state (no observations) never triggers: only
// observed untrusted provenance blocks outward effects.

// taintPrincipalKey returns the pseudonymous digest of the leaf
// delegation's subject, or "" when no chain is configured.
func (w *MCPWrapper) taintPrincipalKey() string {
	if len(w.config.Chain) == 0 {
		return ""
	}
	leaf := w.config.Chain[len(w.config.Chain)-1]
	id := stringField(leaf.Subject, "id")
	if id == "" {
		return ""
	}
	return PseudonymousID(id)
}

func (w *MCPWrapper) observeTaint(key, provenance string) {
	if key == "" {
		return
	}
	w.taintMu.Lock()
	defer w.taintMu.Unlock()
	if w.taints == nil {
		w.taints = map[string]*ProvenanceTracker{}
	}
	tracker, ok := w.taints[key]
	if !ok {
		tracker = NewProvenanceTracker()
		w.taints[key] = tracker
	}
	tracker.Observe(provenance)
}

// taintUntrusted reports whether the principal has observed untrusted
// provenance. No observations -> false (trusted-only sequence passes).
func (w *MCPWrapper) taintUntrusted(key string) bool {
	if key == "" {
		return false
	}
	w.taintMu.Lock()
	defer w.taintMu.Unlock()
	tracker, ok := w.taints[key]
	if !ok || tracker == nil || !tracker.observed {
		return false
	}
	return tracker.Value() == ProvenanceUntrusted
}
