# Google DeepMind — how they approach product development and design

*Deep dive #8 of 10 (see COMPANIES.md). Sources fetched 2026-12-12:
Gemini technical report, Training Infrastructure section (arXiv HTML,
**full-text fetched second pass** — goodput definition, SDC weekly
cadence, SuperPod/hot-standby and deterministic-replay passages verified
verbatim); Podracer architectures paper (ar5iv HTML, excerpted);
reproducibility literature (EMNLP 2022 experimental standards + PMC
reproducibility standards, search-excerpted — labeled). DeepMind
operates inside Google's infra (see Google dive); this dive covers what
is distinctive: research systems at frontier scale.*

## 1. Goodput is the metric of record

The Gemini report defines **goodput = time spent computing useful new
steps / elapsed time** of the training job, and reports raising it from
85% (PaLM-2 chaos at larger scale) to 97% (Gemini Ultra). The mechanism
that bought it is a design-tradeoff exemplar:

- Conventional periodic checkpointing to persistent storage could not
  sustain goodput at Gemini scale.
- Instead: **redundant in-memory replicas** of model state; on hardware
  failure, recover directly from an intact replica — "substantial speedup
  in recovery time" despite larger training resources.
- Scale corollary stated explicitly: more accelerators ⇒ proportionately
  lower mean-time-between-failure; genuine machine failures are
  "commonplace" — the system is designed for constant failure, with hot
  standbys and rolling maintenance (retaining fewer cubes per SuperPod
  deliberately).

## 2. Deterministic replay as the fault-isolation substrate

At Gemini scale, silent data corruption (SDC) events affect training
every week or two. Their answer chains directly from a design property
chosen earlier: a **fully deterministic infrastructure** allowed rapid
detective work — deterministic replay isolates incorrect computations,
proactive SDC scanners sweep idle machines, hot standbys absorb losses.
The transferable form: determinism is not academic hygiene; at scale it
is the debugging substrate that makes rare faults isolable at all.

## 3. Single-controller mental model at fleet scale

Gemini trained under JAX's "single controller" model (Pathways): one
Python process orchestrates the entire run across SuperPods and
datacenters; GSPMD partitions the step computation, MegaScale statically
schedules collectives to overlap communication with compute (very low
step-time variance). Podracer (RL at scale) makes the same bet: the
agent–environment loop compiles into one XLA program — environments as
pure JAX functions, no host↔device transfers, no actor/learner split in
the Anakin architecture; scaling is "change one configuration setting"
(vmap → pmap → whole pod). The stated research-platform goal: debug an
idea at small scale, run the identical program reproducibly at massive
scale — determinism and self-containment as platform properties, not
user discipline.

## 4. Reproducibility standards (research engineering)

The ML reproducibility literature DeepMind operates within (EMNLP 2022
experimental standards; life-sciences standards, PMC) defines tiers the
design agent should adopt verbatim:

- **Replicable:** same data/code/tooling reruns to same evidence within
  small error — requires full component availability (code repo,
  scripts, docs, licensing).
- **Reproducible:** independent reaffirmation of findings from the paper
  alone (patterns equivalent, details may differ).
- **Practice checklist:** publish code+docs; report hyperparameter search
  fully; specify hyperparameters; publish predictions + evaluation
  scripts; seeds + multiple initializations for statistical tests;
  versioned container environments (dependencies as code).
- **Silver/gold automation ladder:** dependencies installable in one
  command + documented run order (silver) → single-command full rerun
  (gold). Reproduction effort is a designed quantity, not luck.

## 5. End-to-end pipeline (extracted)

1. Choose the programming model for determinism + single-controller
   simplicity before scale demands it.
2. Design failure-in as steady state: replicas, hot standbys, rolling
   maintenance; measure goodput, not utilization.
3. Build SDC/fault isolation via replay + scanners; determinism pays
   for itself in debugging speed.
4. Publish reproducibility tiers with every result (code, seeds,
   hyperparams, eval scripts, containers).
5. Scale by configuration change, not rewrites (same program, pod-wide).

## 6. Transferable invariants contributed (→ INVARIANTS.md)

- **DM1 Goodput over utilization.** Measure useful-work/elapsed; invest
  in recovery-from-replica over checkpoint-to-storage when failure is
  constant. [Gemini report]
- **DM2 Deterministic replay substrate.** Determinism converts rare,
  silent faults into isolable, debuggable events.
- **DM3 Single-controller mental model.** One logical program over the
  fleet; push partitioning/scheduling to compilers and frameworks.
- **DM4 Reproducibility tiers.** Replicable (same artifacts) vs
  reproducible (same findings) — publish both bars explicitly.
- **DM5 Scale changes failure math.** MTBF shrinks with fleet size;
  design for constant failure (standbys, rolling maintenance).
- **DM6 Same program, every scale.** Research code that debug-runs small
  must run unchanged at pod scale (configuration change only).

*Unverified this pass: current DeepMind (post-Google-integration)
internal review mechanics; AlphaFold3/Gemma release-engineering detail;
frontier-safety framework operations.*
