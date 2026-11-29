// Pure helpers shared by the UI and its tests. No DOM side effects here.

export type Artifact = { label: string; value: unknown };
export type Step = {
  id: string;
  actor: string;
  node: string;
  title: string;
  detail: string;
  artifacts: Artifact[];
};
export type Branch = { title: string; detail: string; artifacts: Artifact[] };
export type Journey = { mode: string; outcome: string; steps: Step[]; branch?: Branch };

export function escapeHtml(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

/** The 3D scene is opt-in: wide viewport, WebGL, and motion allowed. */
export function shouldInit3d(opts: { width: number; reducedMotion: boolean; webgl: boolean }): boolean {
  return opts.width > 980 && !opts.reducedMotion && opts.webgl;
}

/** Probe a canvas factory rather than the global document, so it stays testable. */
export function supportsWebGL(factory: () => unknown): boolean {
  try {
    const canvas = factory() as { getContext?: (kind: string) => unknown } | null;
    if (!canvas?.getContext) return false;
    const gl = canvas.getContext("webgl2") || canvas.getContext("webgl");
    if (!gl) return false;
    const lose = (gl as { getExtension?: (name: string) => { loseContext?: () => void } | null })
      .getExtension?.("WEBGL_lose_context");
    lose?.loseContext?.();
    return true;
  } catch {
    return false;
  }
}

/**
 * The blocked branch hangs off the decision step: the step whose artifact
 * label is also part of a branch artifact label (e.g. "Decision" ->
 * "Blocked decision"). This keeps the UI free of a hardcoded step id and
 * keeps working when the Go CLI regenerates the captured journey.
 */
export function branchStepIndex(journey: Journey | null): number {
  if (!journey?.branch) return -1;
  const branchLabels = journey.branch.artifacts.map((a) => a.label.toLowerCase());
  return journey.steps.findIndex((step) =>
    step.artifacts.some((artifact) => {
      const label = artifact.label.toLowerCase();
      return label.length > 0 && branchLabels.some((branchLabel) => branchLabel.includes(label));
    }),
  );
}
