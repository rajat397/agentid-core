import { describe, expect, it } from "vitest";
import { branchStepIndex, shouldInit3d, supportsWebGL } from "./journey-model";

describe("3D capability gate", () => {
  it("skips 3D below the 980px breakpoint and for reduced motion", () => {
    expect(shouldInit3d({ width: 390, reducedMotion: false, webgl: true })).toBe(false);
    expect(shouldInit3d({ width: 768, reducedMotion: false, webgl: true })).toBe(false);
    expect(shouldInit3d({ width: 980, reducedMotion: false, webgl: true })).toBe(false);
    expect(shouldInit3d({ width: 981, reducedMotion: false, webgl: true })).toBe(true);
    expect(shouldInit3d({ width: 1440, reducedMotion: true, webgl: true })).toBe(false);
    expect(shouldInit3d({ width: 1440, reducedMotion: false, webgl: false })).toBe(false);
  });

  it("loads 3D only on a wide viewport with WebGL", () => {
    expect(shouldInit3d({ width: 1440, reducedMotion: false, webgl: true })).toBe(true);
  });

  it("detects WebGL from an injected canvas factory", () => {
    expect(supportsWebGL(() => ({ getContext: () => ({}) }) as never)).toBe(true);
    expect(supportsWebGL(() => ({ getContext: () => null }) as never)).toBe(false);
    expect(supportsWebGL(() => { throw new Error("no canvas"); })).toBe(false);
  });
});

describe("branch placement", () => {
  const journey = {
    mode: "allow",
    outcome: "ALLOWED",
    steps: [
      { id: "principal", actor: "Principal", node: "p", title: "Start", detail: "", artifacts: [{ label: "Request", value: {} }] },
      { id: "validate", actor: "Validator", node: "v", title: "Decision", detail: "", artifacts: [{ label: "Decision", value: {} }] },
    ],
    branch: { title: "Blocked", detail: "", artifacts: [{ label: "Blocked decision", value: {} }] },
  };

  it("derives the branch step from the decision artifact, not a hardcoded id", () => {
    expect(branchStepIndex(journey)).toBe(1);
  });

  it("returns -1 when no branch exists", () => {
    expect(branchStepIndex({ ...journey, branch: undefined as never })).toBe(-1);
  });
});
