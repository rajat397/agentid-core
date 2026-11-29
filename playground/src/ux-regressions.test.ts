// @vitest-environment jsdom
import { describe, expect, it, vi } from "vitest";
import sourceHtml from "../index.html?raw";

vi.mock("gsap", () => ({ gsap: { fromTo: vi.fn() } }));

describe("live-page critique regressions", () => {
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

  it("keeps the footer deduplicated and the verify CTA present", () => {
    expect(sourceHtml).not.toContain("<b>Review</b>");
    expect(sourceHtml).toContain("Verify a receipt without our service");
    expect(sourceHtml).toContain('data-copy-source="quickstart-code"');
    expect(sourceHtml).not.toContain("flow-deny-data");
    expect(sourceHtml).toContain("cd agentid-core");
  });
});
