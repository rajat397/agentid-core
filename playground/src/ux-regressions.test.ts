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
    expect(sourceHtml).toContain("Give agents scoped authority, not your credentials");
    expect(sourceHtml).toContain("Deny what exceeds it (enforce mode); prove the rest");
    expect(sourceHtml).toContain("on every call routed through the gate");
    const visibleHero = sourceHtml.slice(
      sourceHtml.indexOf('<h1'),
      sourceHtml.indexOf('</h1>'),
    );
    expect(visibleHero).toContain("on every call routed through the gate");
    expect(visibleHero).toContain("Deny what exceeds it (enforce mode); prove the rest");
    expect(sourceHtml).toContain("Target: one mandate per agent");
    expect(sourceHtml).not.toContain("one mandate for every routed tool");
    expect(sourceHtml).toContain("compiled mandate bundle, a credential-holding gate and signed receipts");
    expect(sourceHtml).toContain("Unwired paths stay uncovered");
    expect(sourceHtml).toContain("Human approval, bound to the exact action");
    expect(sourceHtml).toContain("We invent no customers, claim no certification");
    expect(sourceHtml).not.toContain("SOC 2 certified");
    // Batch-2 body claims stay pinned with their qualifiers.
    expect(sourceHtml).toContain("short-lived lease downstream itself");
    expect(sourceHtml).toContain("signer outage receipts unsigned");
    expect(sourceHtml).toContain("WEEKLY CHANGE");
    expect(sourceHtml).toContain("widening takes two signatures in a predecessor-supplied signed compile");
    expect(sourceHtml).toContain("UNTRUSTED READ");
    expect(sourceHtml).toContain("Blocked in enforce mode, across sessions for the same principal");
    expect(sourceHtml).toContain("repeat call with the same approval never reaches downstream");
    expect(sourceHtml).toContain("sharing durable stores");
    expect(sourceHtml).toContain("makes excess reach physically absent");
    expect(sourceHtml).toContain("pending PQ leg");
  });

  it("keeps the start-here answers present and honest", () => {
    expect(sourceHtml).toContain('id="start"');
    expect(sourceHtml).toContain("Start here. Six answers, each under thirty words.");
    expect(sourceHtml).toContain("An authority broker for your agents");
    expect(sourceHtml).toContain("Your agent gets a signed mandate with scoped, expiring authority");
    expect(sourceHtml).toContain("Platform teams shipping agents that spend or change prod");
    expect(sourceHtml).toContain("produces one signed mandate with per-harness projections");
    expect(sourceHtml).toContain("Autonomy you can hand over");
    expect(sourceHtml).toContain("Every verdict leaves a signed receipt your auditor verifies offline");
    expect(sourceHtml).toContain("Only gated paths are covered");
    expect(sourceHtml).toContain("Run the local demo — no account, no card");
    expect(sourceHtml).toContain("simulate the mandate against real receipts");
    expect(sourceHtml).toContain("Consequential calls still block in shadow");
    expect(sourceHtml).toContain("enterprise agent policy is being set");
    expect(sourceHtml).toContain("bundle an auditor re-derives offline");
    expect(sourceHtml).toContain('id="start-code"');
    expect(sourceHtml).toContain("go run ./cmd/agentid quickstart --out ./quickstart");
    expect(sourceHtml).toContain("hooks are decision-only for mapped tools");
    expect(sourceHtml).toContain("Why not hooks alone?");
    expect(sourceHtml).toContain("Possessing the token becomes permission");
    expect(sourceHtml).toContain("Define once. Broker authority. Prove offline.");
    expect(sourceHtml).toContain('id="mandate-code"');
    expect(sourceHtml).toContain("Where agents already act unattended.");
    expect(sourceHtml).toContain("The questions every technical reviewer asks.");
    expect(sourceHtml).toContain("fully autonomous merged PRs are still under 0.2%");
    expect(sourceHtml).toContain("p50 4.0ms, p95 8.4ms");
    expect(sourceHtml).toContain("n=200");
    expect(sourceHtml).toContain("Stop the agent action you never approved. Prove everything you did.");
    expect(sourceHtml).toContain("guarded path to start");
    expect(sourceHtml).toContain("100 enterprise CXOs");
    expect(sourceHtml).toContain("~20M merged PRs");
    expect(sourceHtml).toContain("TARGET · FINAL STATE");
    expect(sourceHtml).toContain('href="#loop"');
    expect(sourceHtml).toContain('href="#faq"');
    expect(sourceHtml).toContain("Replit");
    expect(sourceHtml).toContain("sandbox → read-only → local writes");
    expect(sourceHtml).toContain("Intercom Fin");
    expect(sourceHtml).toContain("On routed MCP/PEP paths, Agentid adds brokered credentials");
    expect(sourceHtml).toContain("central enforcement across harnesses is the target");
    expect(sourceHtml).toContain("If hooks plus PR review plus SIEM already suffice, hooks may be enough");
  });

  it("keeps the walkthrough video addressable by its own section link", () => {
    const videoFigure = sourceHtml.match(/<figure[^>]*id="video"[^>]*>([\s\S]*?)<\/figure>/);
    expect(videoFigure).not.toBeNull();
    expect(videoFigure?.[1]).toContain('src="flow-demo.mp4"');
    // The #video anchor is reachable from both the desktop and mobile navigation.
    expect((sourceHtml.match(/href="#video"/g) ?? []).length).toBeGreaterThanOrEqual(2);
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
