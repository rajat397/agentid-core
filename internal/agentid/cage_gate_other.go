//go:build !linux

package agentid

// Non-Linux gate/shim stubs: cage Phase 1 is Linux-only.

func cageGateMain() int       { return cageInfraExit }
func cageMCPShimMain() int    { return cageInfraExit }
func cageEgressShimMain() int { return cageInfraExit }
func cageEmbeddedMain() int   { return cageInfraExit }
func cageProbeMain() int      { return cageInfraExit }
