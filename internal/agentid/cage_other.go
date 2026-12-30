//go:build !linux

package agentid

// Non-Linux stub: cage Phase 1 is Linux-only (design OQ9). Refuses
// loudly with CG-E101 naming the platform; never falls back to
// running unconfined.

import (
	"context"
	"runtime"
)

func runCageImpl(ctx context.Context, spec CageSpec) (int, error) {
	return 0, &CageError{"CG-E101", "platform_unsupported: cage Phase 1 is Linux-only (host: " + runtime.GOOS + ")"}
}

func cageBootstrapMain() int { return cageInfraExit }

func cageShimMain() int { return cageInfraExit }
