// @vitest-environment jsdom
import { describe, expect, it, vi } from "vitest";
import sourceHtml from "../index.html?raw";
import { branchStepIndex, type Journey } from "./journey-model";

vi.mock("gsap", () => ({ gsap: { fromTo: vi.fn() } }));

describe("live-page critique regressions", () => {
  it("keeps the review harness out of the shipped page", () => {
    expect(sourceHtml).not.toContain("__variant");
  });

  it("keeps generated-capture claims honest", () => {
    // Repin (approved rebuild D1/D2): the old ledger/OTEL honesty pins are
    // replaced by the frozen-local cage capture label — the capture is
    // labelled with host kernel/date and per-run-varying ids, never
    // presented as regenerated on deploy.
    expect(sourceHtml).toContain("Frozen local capture");
    expect(sourceHtml).toContain("scope-unit ids vary per run");
    expect(sourceHtml).toContain("The evidence and signature outputs below are regenerated");
    expect(sourceHtml).toContain("Every step comes from a real Go run on deploy");
    expect(sourceHtml).toContain("regenerated from the Go CLI on every deploy");
    expect(sourceHtml).not.toContain("Everything on this page is regenerated");
  });

  it("keeps hero copy first and removes the AI-tell eyebrow", () => {
    expect(sourceHtml.indexOf('class="hero-copy"')).toBeLessThan(sourceHtml.indexOf('class="hero-diagram"'));
    expect(sourceHtml).not.toContain('class="eyebrow"');
  });

  it("keeps the generated denial data reachable", () => {
    const match = sourceHtml.match(/<script type="application\/json" id="flow-allow-data">([\s\S]*?)<\/script>/);
    expect(match).not.toBeNull();
    const raw = (match?.[1] ?? "").replace(/<!--.*?-->/g, "");
    const journey = JSON.parse(raw) as Journey;
    expect(journey.mode).toBe("allow");
    expect(journey.branch).toBeDefined();
    expect(branchStepIndex(journey)).toBeGreaterThanOrEqual(0);
  });

  it("keeps the investor lens grounded in repository evidence", () => {
    // Repin: thesis/moat sections are cut by the approved brief; their
    // evidence pins are replaced by the shipped-cage pins.
    expect(sourceHtml).toContain('id="cage"');
    expect(sourceHtml).toContain("Outside the gate, there is no road out.");
    expect(sourceHtml).toContain("An agent acted. Prove who authorized it.");
    expect(sourceHtml).toContain("agentid quickstart --out ./quickstart");
    expect(sourceHtml).toContain("9 harnesses, 8 adapters");
    expect(sourceHtml).toContain('id="denial-cta"');
    expect(sourceHtml).toContain("From cold clone to a verified receipt");
    expect(sourceHtml).toContain("Honest limits");
    expect(sourceHtml).toContain("Verify a receipt without our service");
    expect(sourceHtml).not.toContain("customer logos");
  });

  it("keeps the approved hero routes and cage diagram in the first viewport", () => {
    const hero = sourceHtml.slice(
      sourceHtml.indexOf('class="hero-split"'),
      sourceHtml.indexOf('<section id="loop"'),
    );
    expect(hero).toContain("agentid quickstart --out ./quickstart");
    expect(hero).toContain('href="#cage"');
    expect(hero).toContain("Linux cage S0–S7");
    expect(hero).toContain('role="img"');
    expect(hero).toContain("gate.sock");
  });

  it("keeps hero copy honest under the README wording", () => {
    expect(sourceHtml).toContain("Give agents scoped authority, not your credentials");
    expect(sourceHtml).toContain("Deny what exceeds it (enforce mode); prove the rest");
    expect(sourceHtml).toContain("on every call routed through the gate");
    const visibleHero = sourceHtml.slice(
      sourceHtml.indexOf('<h1'),
      sourceHtml.indexOf('</h1>'),
    );
    expect(visibleHero).toContain("An agent acted. Prove who authorized it.");
    expect(visibleHero).not.toContain("on every call routed through the gate");
    expect(sourceHtml).toContain("Unwired paths stay uncovered");
    expect(sourceHtml).toContain("Outside the gate, there is no road out.");
    expect(sourceHtml).toContain("Tamper-evident evidence, rather than tamper-proof storage");
    expect(sourceHtml).not.toContain("SOC 2 certified");
    expect(sourceHtml).toContain("short-lived lease downstream itself");
    expect(sourceHtml).toContain("signer outage receipts unsigned");
    expect(sourceHtml).toContain("denylist-first");
    expect(sourceHtml).toContain("Kernel-silent denials unreceipted");
    expect(sourceHtml).toContain("never reaches downstream");
    expect(sourceHtml).toContain("pending PQ leg");
  });

  it("keeps the loop, cage proof and limits present and honest", () => {
    expect(sourceHtml).toContain('id="loop"');
    expect(sourceHtml).toContain("Define once");
    expect(sourceHtml).toContain("Decide deterministically");
    expect(sourceHtml).toContain("Broker the credential");
    expect(sourceHtml).toContain("Receipt everything");
    expect(sourceHtml).toContain("Verify offline");
    expect(sourceHtml).toContain('id="mandate-code"');
    expect(sourceHtml).toContain("agentid compile --mandate mandate.yaml --tools tools.json --out bundle/");
    expect(sourceHtml).toContain("Widening takes two signatures in a predecessor-supplied signed compile");
    expect(sourceHtml).toContain("agentid cage run");
    expect(sourceHtml).toContain("6.8.0-163-generic");
    expect(sourceHtml).toContain("2027-01-01");
    expect(sourceHtml).toContain("RVhFQy1PSw==");
    expect(sourceHtml).toContain("stdout_b64");
    expect(sourceHtml).toContain("p50 4.0ms, p95 8.4ms");
    // Repin (2027-01-01 rebuild): perf numbers now carry their machine denominator.
    expect(sourceHtml).toContain("AMD Ryzen 3 3250U");
    expect(sourceHtml).toContain("n=200");
    expect(sourceHtml).toContain("Stop the agent action you never approved. Prove everything you did.");
    expect(sourceHtml).toContain("sandbox → read-only → local writes");
    expect(sourceHtml).toContain("Linux cage S0–S7");
    expect(sourceHtml).toContain('href="#loop"');
    expect(sourceHtml).toContain('href="#faq"');
    expect(sourceHtml).toContain("decision-only for mapped tools");
    expect(sourceHtml).toContain("not exactly-once");
    expect(sourceHtml).toContain("One signed mandate per agent");
    expect(sourceHtml).toContain("already meet your needs, hooks may be enough");
  });

  it("keeps the walkthrough video addressable by its own section link", () => {
    const videoFigure = sourceHtml.match(/<figure[^>]*id="video"[^>]*>([\s\S]*?)<\/figure>/);
    expect(videoFigure).not.toBeNull();
    expect(videoFigure?.[1]).toContain('src="flow-demo.mp4"');
    expect(videoFigure?.[1]).toContain('poster="flow-preview.gif"');
    expect((sourceHtml.match(/href="#video"/g) ?? []).length).toBeGreaterThanOrEqual(1);
  });

  it("keeps the signed-release download section present", () => {
    expect(sourceHtml).toContain('id="download"');
    expect(sourceHtml).toContain("DOWNLOAD_CAPTURE_START");
    expect(sourceHtml).toContain("DOWNLOAD_CAPTURE_END");
    expect(sourceHtml).toContain("releases/tag/");
    expect(sourceHtml).toContain("INSTALL_DIR=");
  });

  it("keeps the footer deduplicated and the verify CTA present", () => {
    expect(sourceHtml).not.toContain("<b>Review</b>");
    expect(sourceHtml).toContain("Verify a receipt without our service");
    expect(sourceHtml).toContain('data-copy-source="quickstart-code"');
    expect(sourceHtml).not.toContain("flow-deny-data");
    expect(sourceHtml).toContain("cd agentid-core");
  });
});
