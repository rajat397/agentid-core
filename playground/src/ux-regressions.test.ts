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
    expect(sourceHtml).toContain("Illustrative decision ledger");
    expect(sourceHtml).toContain("Static example — not regenerated on deploy");
    expect(sourceHtml).toContain("The evidence and signature outputs below are regenerated");
    expect(sourceHtml).toContain("Every step comes from a real Go run on deploy");
    expect(sourceHtml).toContain("Generated outputs are refreshed from the Go CLI");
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
    expect(sourceHtml).toContain('id="thesis"');
    expect(sourceHtml).toContain("February 2026");
    expect(sourceHtml).toContain("NIST NCCoE");
    expect(sourceHtml).toContain("no NIST endorsement");
    expect(sourceHtml).toContain("Verification does not call a vendor service");
    expect(sourceHtml).toContain("quickstart --out ./quickstart");
    expect(sourceHtml).toContain("<b>9</b> harnesses");
    expect(sourceHtml).toContain("harnesses, 8 adapters");
    expect(sourceHtml).toContain('id="denial-cta"');
    expect(sourceHtml).toContain('id="moat"');
    expect(sourceHtml).toContain("From cold clone to a verified receipt");
    expect(sourceHtml).toContain("What we do not claim");
    expect(sourceHtml).not.toContain("customer logos");
  });

  it("keeps three equal audience routes in the first viewport", () => {
    const hero = sourceHtml.slice(
      sourceHtml.indexOf('class="hero-split"'),
      sourceHtml.indexOf('<section class="stats-band"'),
    );
    expect(hero).toContain('class="audience-tabs"');
    expect((hero.match(/class="audience-tab"/g) ?? []).length).toBe(3);
    expect(hero).toContain("href=\"#run\"");
    expect(hero).toContain("docs/reference/standards-matrix.md");
    expect(hero).toContain("docs/security/threat-model.md");
  });

  it("keeps incident-led value proposition honest", () => {
    expect(sourceHtml).toContain("Stop the agent action you never approved");
    expect(sourceHtml).toContain("Prove everything you did");
    expect(sourceHtml).toContain("You wire one tool path through the gate");
    expect(sourceHtml).toContain("Unwired paths stay uncovered");
    expect(sourceHtml).toContain("Pilot proves it on your tools");
    expect(sourceHtml).toContain("Human approval, bound to the exact action");
    expect(sourceHtml).toContain("No invented customers");
    expect(sourceHtml).not.toContain("SOC 2 certified");
  });

  it("keeps the start-here answers present and honest", () => {
    expect(sourceHtml).toContain('id="start"');
    expect(sourceHtml).toContain("Start here. Six answers, each under thirty words.");
    expect(sourceHtml).toContain("A gate that denies bad tool calls first");
    expect(sourceHtml).toContain("Platform teams shipping agents that spend or change prod");
    expect(sourceHtml).toContain("Map tools to envelopes");
    expect(sourceHtml).toContain("One receipt per decision");
    expect(sourceHtml).toContain("A signed receipt naming agent, principal, key, approval");
    expect(sourceHtml).toContain("Only gated paths are covered");
    expect(sourceHtml).toContain("Wire a live tool path. Read verdicts for a week. Then enforce");
    expect(sourceHtml).toContain("Consequential calls still block in shadow");
    expect(sourceHtml).toContain("enterprise agent policy is being set");
    expect(sourceHtml).toContain("bundle an auditor re-derives offline");
  });

  it("keeps the signed-release download section present", () => {
    expect(sourceHtml).toContain('id="download"');
    expect(sourceHtml).toContain("DOWNLOAD_CAPTURE_START");
    expect(sourceHtml).toContain("DOWNLOAD_CAPTURE_END");
    expect(sourceHtml).toContain("releases/download");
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
