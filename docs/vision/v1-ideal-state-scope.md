# Vision v1 — ideal-state scope (MCP-boundary product)

Status: **superseded by v2** (`v2-cage-confinement.md`). Retained as
the accurate record of the first ideal state and why it was judged
insufficient. Date: 2026-12-27.

## What v1 claimed as the ideal state

The P1–P21 ideal-state programme (`docs/ideal-state/`) plus the
real-world usability gaps R1–R10 (`docs/REAL-WORLD-GAPS.md`):
signed scoped mandates, deterministic per-call enforcement at the
MCP boundary, brokered credentials, offline-verifiable receipts,
and the operational loops around them (stewardship, approvals,
alerts, taint, reputation, pilot checker).

One-liner (v1): *We help teams deploying autonomous AI agents
replace ambient credentials with scoped, signed authority —
enforced before every tool call, provable offline afterward.*
Short form: *Give agents scoped authority, not your credentials.
Deny what exceeds it; prove the rest.*

## Pushback recorded at v1 close-out

"Spec-complete at partial labels" was explicitly **not** called
vision-complete: all evidence was synthetic/local, no real
deployment or auditor acceptance existed (R10 production pilot
external), coverage was MCP-routed paths only, and multi-host
shape was containment, not HA.

## Two challenges that ended v1

1. **Shadow mode:** established as an onboarding/measurement
   mechanism, not protection (production fleet rejects it;
   ordinary calls execute in shadow). Its honest value is
   mandate validation before enforce; offline simulate now
   covers much of that job.
2. **Bypass:** an agent with direct shell/API paths bypasses the
   gate entirely. Deterministic decisions ≠ exhaustive coverage.
   Agentid was a checkpoint on one road (MCP), cooperatively
   routed — not encapsulation. Selling it as exhaustive
   protection would have been an overclaim.

## Why v2 exists

v1 secures the MCP server — a real hero feature, kept — but
agents in the real world act through shells, networks,
filesystems, and ambient credentials. v2 redefines the boundary:
confinement by construction (the cage) so excess capability is
physically absent, with the gate as the only road out.
