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
    // Repin (v2, approved synthesis): honesty pins carried over unchanged —
    // frozen-local cage/install captures are labelled with host kernel/date
    // and per-run-varying ids, never presented as regenerated on deploy,
    // while demo/evidence/PQ outputs are regenerated from the Go CLI.
    expect(sourceHtml).toContain("Frozen local capture");
    expect(sourceHtml).toContain("scope-unit ids vary per run");
    expect(sourceHtml).toContain("The evidence and signature outputs below are regenerated");
    expect(sourceHtml).toContain("Every step comes from a real Go run on deploy");
    expect(sourceHtml).toContain("regenerated from the Go CLI on every deploy");
    expect(sourceHtml).not.toContain("Everything on this page is regenerated");
  });

  it("keeps the review harness and eyebrow out; receipt pane follows hero copy", () => {
    // Repin (v2): hero right pane is now the static denial-receipt card
    // (no hero-diagram / cage SVG in the hero path); hero copy still first.
    expect(sourceHtml.indexOf('class="hero-copy"')).toBeLessThan(sourceHtml.indexOf('class="receipt-pane'));
    expect(sourceHtml).not.toContain('class="eyebrow"');
    expect(sourceHtml).not.toContain('class="hero-diagram"');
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
    // Repin (v2): new H1/subline replace the v1 hero thesis; thesis/moat
    // standalone sections are cut and their evidence folds into §Why/§Cage.
    // denial-cta is retained on the receipt-pane deny-step link because the
    // (untouchable) main.ts/main.test.ts journey handler is bound to that id.
    expect(sourceHtml).toContain('id="cage"');
    expect(sourceHtml).toContain("Outside the gate, there is no road out.");
    expect(sourceHtml).toContain("Stop the refund nobody approved. Prove the ones you did.");
    expect(sourceHtml).not.toContain("An agent acted. Prove who authorized it.");
    expect(sourceHtml).toContain("agentid quickstart --out ./quickstart");
    expect(sourceHtml).toContain("9 harnesses, 8 adapters");
    expect(sourceHtml).toContain('id="denial-cta"');
    expect(sourceHtml).toContain("From cold clone to a verified receipt");
    expect(sourceHtml).toContain("Honest limits");
    expect(sourceHtml).toContain("Verify a receipt without our service");
    expect(sourceHtml).not.toContain("customer logos");
  });

  it("keeps the approved hero install, receipt pane and cage diagram reachable", () => {
    // Repin (v2): hero slice now ends at §Why (loop section cut); install
    // shape is tag-agnostic here (sync script pins the concrete tag), the
    // concrete v0.5.0 form is pinned in the download cluster below.
    const hero = sourceHtml.slice(
      sourceHtml.indexOf('class="hero-split"'),
      sourceHtml.indexOf('<section id="why"'),
    );
    expect(hero).toContain("HERO_INSTALL_START");
    expect(hero).toContain("HERO_INSTALL_END");
    expect(hero).toMatch(/brew install https:\/\/github\.com\/rajat397\/agentid-core\/releases\/download\/v0\.5\.0\/agentid\.rb/);
    expect(hero).toContain("agentid quickstart --out ./quickstart");
    expect(hero).toContain('data-copy-source="hero-install-code"');
    expect(hero).toContain('href="#run"');
    expect(hero).toContain("Signed installer (needs cosign)");
    expect(hero).toContain("Homebrew hosts");
    expect(hero).toContain("no clone, no Go");
    expect(hero).toContain("checksum-verified formula");
    // Denial-receipt pane: real demo reason line, abbreviated receipt id so
    // the pane cannot go stale when deploy-time sync regenerates DEMO_CAPTURE.
    expect(hero).toContain("receipt-pane");
    expect(hero).toContain("/attributes/amount 4500.00 exceeds approval threshold 500.00; no approval supplied");
    expect(hero).toContain("rcp_…");
    expect(hero).toContain("the deny step from the demo below");
    // Cage SVG moved to §Cage (full-width); hero path must not need it or JS.
    expect(hero).not.toContain("gate.sock");
    const cage = sourceHtml.slice(sourceHtml.indexOf('<section id="cage"'), sourceHtml.indexOf('<section id="run"'));
    expect(cage).toContain("gate.sock");
    expect(cage).toContain('role="img"');
    expect(cage).toContain("Linux cage S0–S7");
  });

  it("keeps hero copy honest under the README wording", () => {
    // Repin (v2 subline): enforce-mode qualifier moves inside the first
    // sentence; unwired-paths concession stays verbatim.
    expect(sourceHtml).toContain("Give agents scoped authority, not your credentials — on every call routed through the gate (enforce mode). Deny what exceeds it; prove the rest. Unwired paths stay uncovered.");
    expect(sourceHtml).toContain("Unwired paths stay uncovered");
    const visibleHero = sourceHtml.slice(
      sourceHtml.indexOf('<h1'),
      sourceHtml.indexOf('</h1>'),
    );
    expect(visibleHero).toContain("Stop the refund nobody approved. Prove the ones you did.");
    expect(sourceHtml).toContain("Outside the gate, there is no road out.");
    expect(sourceHtml).toContain("Tamper-evident evidence, rather than tamper-proof storage");
    expect(sourceHtml).not.toContain("SOC 2 certified");
    expect(sourceHtml).toContain("short-lived lease downstream itself");
    expect(sourceHtml).toContain("signer outage receipts unsigned");
    expect(sourceHtml).toContain("denylist-first");
    expect(sourceHtml).toContain("Kernel-silent denials unreceipted");
    expect(sourceHtml).toContain("never reaches downstream");
    expect(sourceHtml).toContain("pending PQ leg");
    expect(sourceHtml).not.toContain("target, not shipped");
  });

  it("keeps why/proof/cage/run/limits present and honest in v2 order", () => {
    // Repin (v2): loop section cut to a caption strip in §Proof; mandate +
    // compile move to §Run. Section order is hero→why→proof→cage→run→limits→faq.
    const order = ['id="top"', 'id="why"', 'id="proof"', 'id="cage"', 'id="run"', 'id="limits"', 'id="faq"'];
    const idx = order.map((s) => sourceHtml.indexOf(s));
    expect(idx.every((n) => n >= 0)).toBe(true);
    expect(idx).toEqual([...idx].sort((a, b) => a - b));
    expect(sourceHtml).not.toContain('id="loop"');
    expect(sourceHtml).not.toContain('href="#loop"');
    // §Why: pains → outcomes + condensed hooks table (v1 lines kept).
    expect(sourceHtml).toContain("ambient keys");
    expect(sourceHtml).toContain("standing credential");
    expect(sourceHtml).toContain("pre-authorization");
    expect(sourceHtml).toContain("denied before execution");
    expect(sourceHtml).toContain("offline proof");
    expect(sourceHtml).toContain("Agentid on routed paths");
    expect(sourceHtml).toContain("already meet your needs, hooks may be enough");
    expect(sourceHtml).toContain("One signed mandate per agent");
    // §Proof: loop caption strip (replaces loop cards), latency denominator,
    // Python verifier pending leg, falsifier with (Linux) qualifier.
    expect(sourceHtml).toContain("Define → Decide → Broker → Receipt → Verify");
    expect(sourceHtml).toContain("p50 4.0ms, p95 8.4ms");
    expect(sourceHtml).toContain("AMD Ryzen 3 3250U");
    expect(sourceHtml).toContain("n=200");
    expect(sourceHtml).toContain("2026-12-12");
    expect(sourceHtml).toContain("# Linux");
    // §Run: mandate YAML + compile (mandate.yaml), cage-spec pilot note.
    expect(sourceHtml).toContain('id="mandate-code"');
    expect(sourceHtml).toContain("agentid compile --mandate mandate.yaml --tools tools.json --out bundle/");
    expect(sourceHtml).toContain("Widening takes two signatures in a predecessor-supplied signed compile");
    expect(sourceHtml).toContain("agentid cage run");
    expect(sourceHtml).toContain("sandbox → read-only → local writes");
    expect(sourceHtml).toContain("pilot-scope");
    // §Cage frozen capture (fresh run): kernel/date pins, real mandate
    // digest from sha256sum, trimmed-line notes, exec receipt payload.
    expect(sourceHtml).toContain("6.8.0-163-generic");
    expect(sourceHtml).toContain("2027-01-01");
    expect(sourceHtml).toContain("cage-s3-test-mandate");
    expect(sourceHtml).toContain("45fbc112b6c5aa2ff3e95245cdd9a98e32f1faa1041b348c9f2d4ae10e38e330");
    expect(sourceHtml).toContain("mint-dev banner lines trimmed");
    expect(sourceHtml).toContain("cage-gate peer pid lines trimmed");
    expect(sourceHtml).toContain("RVhFQy1PSw==");
    expect(sourceHtml).toContain("stdout_b64");
    // §Cage residuals strip (v1 wording, bounds the claim).
    const cage = sourceHtml.slice(sourceHtml.indexOf('<section id="cage"'), sourceHtml.indexOf('<section id="run"'));
    expect(cage).toContain("Loader residual");
    expect(cage).toContain("Denylist-first");
    expect(cage).toContain("Kernel-silent denials unreceipted");
    expect(cage).toContain("Linux-only");
    expect(cage).toContain("agentid cage run");
    // Nav: final 6 desktop links; FAQ honesty pins (§FAQ + limits).
    expect(sourceHtml).toContain('<a href="#why">Why</a>');
    expect(sourceHtml).toContain('<a href="#proof">Proof</a>');
    expect(sourceHtml).toContain('<a href="#cage">Cage</a>');
    expect(sourceHtml).toContain('<a href="#run">Run</a>');
    expect(sourceHtml).toContain('<a href="#limits">Limits</a>');
    expect(sourceHtml).toContain('<a href="#faq">FAQ</a>');
    expect(sourceHtml).toContain("decision-only for mapped tools");
    expect(sourceHtml).toContain("not exactly-once");
    expect(sourceHtml).toContain("Stop the agent action you never approved. Prove everything you did.");
  });

  it("demotes the walkthrough to a single link but keeps video + journey addressable", () => {
    // Repin (v2): standalone Video section cut; the narrated walkthrough is
    // one link to the retained figure inside §Proof (FLOW_ALLOW_DATA and the
    // journey widget code path stay intact for the screenshot harness).
    // Mobile Demo points at §Proof; a separate Walkthrough (#video) mobile
    // link is retained because untouchable main.test.ts requires an
    // a[href="#video"] inside .mobile-nav.
    expect(sourceHtml).toContain("Watch the narrated walkthrough ↓");
    const videoFigure = sourceHtml.match(/<figure[^>]*id="video"[^>]*>([\s\S]*?)<\/figure>/);
    expect(videoFigure).not.toBeNull();
    expect(videoFigure?.[1]).toContain('src="flow-demo.mp4"');
    expect(videoFigure?.[1]).toContain('poster="flow-preview.gif"');
    expect((sourceHtml.match(/href="#video"/g) ?? []).length).toBeGreaterThanOrEqual(1);
    expect(sourceHtml).toContain('<a href="#proof">Demo</a>');
    expect(sourceHtml).not.toContain('<a href="#video">Demo</a>');
    expect(sourceHtml).toContain('<a href="#video">Walkthrough</a>');
  });

  it("keeps the signed-release download section and frozen install capture present", () => {
    // Repin (v2): DOWNLOAD_CAPTURE now emits pinned brew-primary + signed-
    // installer secondary + docker forms for the sync tag (INSTALL_DIR form
    // superseded); HERO_INSTALL carries the primary lines in the hero.
    expect(sourceHtml).toContain('id="download"');
    expect(sourceHtml).toContain("DOWNLOAD_CAPTURE_START");
    expect(sourceHtml).toContain("DOWNLOAD_CAPTURE_END");
    expect(sourceHtml).toContain("HERO_INSTALL_START");
    expect(sourceHtml).toContain("HERO_INSTALL_END");
    expect(sourceHtml).toContain("releases/tag/");
    expect(sourceHtml).toMatch(/brew install https:\/\/github\.com\/rajat397\/agentid-core\/releases\/download\/v0\.5\.0\/agentid\.rb/);
    expect(sourceHtml).toMatch(/AGENTID_VERSION=v0.5.0 bash &lt;\(curl -fsSL https:\/\/github\.com\/rajat397\/agentid-core\/releases\/download\/v[^/]+\/install\.sh\)/);
    expect(sourceHtml).toContain('export PATH="$HOME/.agentid/bin:$PATH"');
    expect(sourceHtml).toContain("docker pull ghcr.io/rajat397/agentid-core:");
    // Frozen install capture: direct release-binary path actually run on
    // this host (no brew/cosign present) — never a fabricated brew run.
    expect(sourceHtml).toContain("direct release-binary path");
    expect(sourceHtml).toContain("agentid_v0.5.0_linux_amd64: OK");
    expect(sourceHtml).toContain("verify: offline VERIFIED");
  });

  it("keeps the footer deduplicated, versions column and verify CTA present", () => {
    // Repin (v2): footer gains a Versions column (v2 current, v1 snapshot);
    // root canonical/og stay at the site root (snapshot owns versions/v1/).
    expect(sourceHtml).not.toContain("<b>Review</b>");
    expect(sourceHtml).toContain("Verify a receipt without our service");
    expect(sourceHtml).toContain('data-copy-source="quickstart-code"');
    expect(sourceHtml).not.toContain("flow-deny-data");
    expect(sourceHtml).toContain("cd agentid-core");
    expect(sourceHtml).toContain("Versions");
    expect(sourceHtml).toContain("v2 — current");
    expect(sourceHtml).toContain('href="/agentid-core/versions/v1/"');
    expect(sourceHtml).toContain("v1 ↗");
    expect(sourceHtml).toContain('<link rel="canonical" href="https://rajat397.github.io/agentid-core/" />');
    expect(sourceHtml).toContain('content="https://rajat397.github.io/agentid-core/og.png"');
  });
});
