// @vitest-environment jsdom
import { describe, expect, it } from "vitest";
import sourceHtml from "../index.html?raw";
import v1Html from "../public/versions/v1/index.html?raw";
import v2Html from "../public/versions/v2/index.html?raw";

// Repin (2027-01-01, landing v3 FINAL per BUILD-SPEC): seven-section arc
// top<why<mechanism<cage<proof<limits<try; v2 surfaces (FAQ, adapters,
// journey/video, demo/PQ trio, cage A/B, frozen install, docker rung, stats)
// retired to the frozen versions/v2 snapshot. Honesty pins carried over:
// signer outage unsigned+labelled, denylist-first seccomp, kernel-silent
// denials unreceipted, loader equivalence, PQ leg pending.
const H1 = "Every serious agent needs scoped authority, not master keys.";
const SUB =
  "Replace the standing token with scoped, signed authority checked outside the agent before every routed tool call in enforce mode; unwired paths stay uncovered.";
const CATEGORY =
  "AgentID is an agent execution authorization and control layer: a signed mandate decides each routed call outside the agent — and leaves a receipt.";
const OLD_CATEGORY =
  "AgentID — the runtime intent-based authorization layer every serious agent will need.";
const OLD_CAGE_H2 = "Outside the gate, there is no road out.";
const CAGE_NOTE =
  "On Linux, the cage narrows reach further — gate as the only road out; loader residual remains and kernel-silent denials are unreceipted. Signer outage: receipts unsigned, labelled.";

// Normalised visible text (tags stripped) for sections where the spec
// allows inline splits (S2 label/colon, S6 items, linked cross-refs).
function normalised(html: string): string {
  return html
    .replace(/<[^>]+>/g, " ")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&")
    .replace(/\s+/g, " ")
    .replace(/\s+([,;:])/g, "$1")
    .replace(/\s+\.(?=\s|$)/g, ".")
    .trim();
}

function section(from: string, to?: string): string {
  const start = sourceHtml.indexOf(from);
  const end = to ? sourceHtml.indexOf(to, start) : sourceHtml.length;
  return sourceHtml.slice(start, end);
}

function metaContent(selector: string): string {
  const m = sourceHtml.match(new RegExp(selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + '[^>]*content="([^"]*)"'));
  const m2 = m ?? sourceHtml.match(new RegExp('content="([^"]*)"[^>]*' + selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
  return m2?.[1] ?? "";
}

describe("live-page critique regressions (v3 final)", () => {
  it("keeps the review harness out of the shipped page", () => {
    expect(sourceHtml).not.toContain("__variant");
  });

  it("pins new H1/sub/category/cage-note verbatim and contiguous", () => {
    // AgntID reskin: H1 carries a mint accent span; normalised text must
    // still equal the full pinned H1 (normalised() strips tags first).
    const h1m = sourceHtml.match(/<h1>([\s\S]*?)<\/h1>/);
    expect(h1m).not.toBeNull();
    expect(normalised(h1m?.[1] ?? "")).toBe(H1);
    expect(h1m?.[1]).toContain('<span class="agn-h1-accent">scoped authority,</span>');
    expect((sourceHtml.match(/<h1>/g) ?? []).length).toBe(1);
    expect(sourceHtml).toContain(SUB);
    expect(sourceHtml).toContain(CATEGORY);
    // Superseded category phrase must not survive anywhere on the main page.
    expect(sourceHtml).not.toContain(OLD_CATEGORY);
    expect(sourceHtml).toContain(CAGE_NOTE);
    // Superseded draft + v2 H1 must not survive on the root page.
    expect(sourceHtml).not.toContain("Your agents hold your master keys.");
    expect(sourceHtml).not.toContain("leases them single-use");
    expect(sourceHtml).not.toContain("Stop the refund nobody approved. Prove the ones you did.");
  });

  it("pins meta: description = og:description = twitter:description = S1 sub", () => {
    expect(sourceHtml).toContain("<title>agentid — scoped authority, not master keys</title>");
    expect(sourceHtml).toContain('name="description" content="' + SUB + '"');
    expect(sourceHtml).toContain('property="og:description" content="' + SUB + '"');
    expect(sourceHtml).toContain('name="twitter:description" content="' + SUB + '"');
    expect(sourceHtml).toContain('name="theme-color" content="#0C0E10"');
    expect(sourceHtml).toContain('property="og:image:alt" content="' + CATEGORY + '"');
    expect(sourceHtml).toContain('<link rel="canonical" href="https://rajat397.github.io/agentid-core/" />');
    expect(sourceHtml).toContain('property="og:url" content="https://rajat397.github.io/agentid-core/"');
    expect(metaContent('property="og:description"')).toBe(SUB);
    // Meta budget: hero sub is 159 chars, so all three descriptions carry
    // it verbatim and each extracted value must fit <=160 chars.
    expect(SUB.length).toBeLessThanOrEqual(160);
    for (const sel of ['name="description"', 'property="og:description"', 'name="twitter:description"']) {
      expect(metaContent(sel)).toBe(SUB);
      expect(metaContent(sel).length).toBeLessThanOrEqual(160);
    }
    expect(sourceHtml).not.toContain(OLD_CATEGORY);
  });

  it("keeps section order top<why<mechanism<cage<proof<limits<try", () => {
    const order = [
      'id="top"',
      'id="why"',
      'id="mechanism"',
      'id="cage"',
      'id="proof"',
      'id="limits"',
      'id="try"',
    ];
    const idx = order.map((s) => sourceHtml.indexOf(s));
    expect(idx.every((n) => n >= 0)).toBe(true);
    expect(idx).toEqual([...idx].sort((a, b) => a - b));
    // #download alias retained on the same try wrapper.
    expect(sourceHtml).toContain('id="download"');
    expect(sourceHtml.indexOf('id="try"')).toBeLessThan(sourceHtml.indexOf('id="download"'));
  });

  it("retires v2 surfaces: no faq/adapters/journey/video ids or stale claims", () => {
    for (const banned of [
      'id="faq"',
      'id="adapters"',
      'id="journey',
      'id="flow',
      'id="video"',
      'id="adapter-',
      "flow-allow-data",
      "flow-demo.mp4",
      "From cold clone",
      "9 harnesses",
      "p50 4.0ms",
      "customer logos",
    ]) {
      expect(sourceHtml).not.toContain(banned);
    }
    expect(sourceHtml).not.toContain("journey-begin");
    expect(sourceHtml).not.toContain("adapter-tab");
  });

  it("pins S2 problem cards and handoff line (normalised)", () => {
    const why = normalised(section('<section id="why"', '<section id="mechanism"'));
    expect(why).toContain("Accountability stops at the account. Harm does not.");
    expect(why).toContain(
      "An agent token permits whatever it can reach, not what its principal intended for this action.",
    );
    expect(why).toContain("01 Ambient authority intent in a prompt, authority in a token permitting everything reachable — producing an unapproved action.");
    expect(why).toContain("02 Guard inside the agent a hook sharing agent authority can be bypassed, disabled, or rewritten — ending in a disabled guard.");
    expect(why).toContain("03 Logs as testimony a record written by the actor names the account, not approval — leaving an unverifiable aftermath.");
    expect(why).toContain(
      "If intent has to bind to this exact action, where can that decision live so the agent cannot reach around it?",
    );
  });

  it("pins S3 mechanism steps, table, microline and signer footnote", () => {
    const mech = normalised(section('<section id="mechanism"', '<section id="cage"'));
    expect(mech).toContain("At the MCP boundary, outside your agent.");
    expect(mech).toContain(
      "Every routed tool call your agent makes is checked deterministically against a signed, scoped, expiring mandate before execution (enforce mode). Only after an allow does the broker present a scoped, expiring credential — the real key never enters the agent.",
    );
    expect(mech).toContain("Mandate signed before call scoped, expiring; delegation only narrows.");
    expect(mech).toContain("Gate outside, before execution allow / deny / approval; deterministic — no model infers intent.");
    expect(mech).toContain("Approval-binding where configured transplanted approval fails.");
    expect(mech).toContain("Broker only after allow per-call by default.");
    expect(mech).toContain(
      "Per-call by default; session-scoped reuse where configured reuses one broker lease per system (5m TTL, scope-checked per action).",
    );
    expect(mech).toContain("Receipt hash-chained, offline-verifiable.");
    expect(mech).toContain("Signer outage: receipts unsigned, labelled — never silently upgraded.");
    expect(mech).toContain("Standing token per agent Scoped, expiring authority per action");
    expect(mech).toContain("Guardrails inside the agent Enforcement outside the agent's trust domain");
    expect(mech).toContain("Vendor logs after the fact Signed receipts verified offline*");
    expect(mech).toContain("Routed MCP paths only in this section — unwired paths stay uncovered.");
    expect(mech).toContain("* Signed receipts: signer-outage receipts are unsigned, labelled — see step 5 note above.");
  });

  it("pins S4 cage lead, beats, diagram labels (each <=6 words) and residuals", () => {
    const cage = section('<section id="cage"', '<section id="proof"');
    const cageText = normalised(cage);
    expect(cageText).toContain("On Linux, restrict the agent's execution paths — not just its tool calls.");
    expect(cageText).not.toContain(OLD_CAGE_H2);
    expect(cageText).toContain(
      "On Linux, agentid cage run confines the agent itself — fenced read-only root, masked credential paths, scrubbed environment, no direct network — so direct routes beyond the mandate are absent — exec, calls, and egress leave only through the gate. The allowlisted loader/interpreter residual is labelled below, not hidden.",
    );
    for (const beat of [
      "Fenced jail",
      "Listed execution only (signed token)",
      "No direct network route",
      "Killswitch + chained receipts",
    ]) {
      expect(cageText).toContain(beat);
    }
    expect(cage).toContain('viewBox="0 0 800 480"');
    expect(cage).toContain('role="img"');
    expect(cage).toContain("<title");
    expect(cage).toContain("<desc");
    expect(cage).toContain('tabindex="0"');
    const labels = [
      "CAGE — Linux only",
      "Agent (untrusted)",
      "Workspace jail — writable",
      "Credential paths: masked/absent",
      "Environment: scrubbed",
      "Egress shim (loopback only)",
      "Supervisor — killswitch + chained log",
      "Gate — outside cage",
      "Gate-signed receipts + supervisor log",
      "MCP/exec/network request",
      "request only",
      "signed token",
      "→ Internet: direct dial absent",
      "→ Host files: credential read absent",
      "→ Unlisted binary: direct exec absent",
      "→ Cloud metadata: no route exists",
    ];
    for (const label of labels) {
      expect(label.split(/\s+/).length).toBeLessThanOrEqual(6);
      expect(cage).toContain(label);
    }
    expect(cageText).toContain("Residuals — they bound the claim above");
    expect(cageText).toContain("Loader equivalence.");
    expect(cageText).toContain("Kernel-silent denials are unreceipted.");
    expect(cageText).toContain("Denylist-first seccomp (interim).");
    expect(cageText).toContain(
      "Receipt logs persist to a directory: CLI default is the user cache (agentid/cages); override with --receipt-dir. Library runs with no receipt dir are ephemeral.",
    );
    expect(cageText).not.toContain("Ephemeral logs unless --receipt-dir.");
    expect(cageText).not.toContain("Cage receipts persist only where the operator configures a receipt directory.");
    expect(cageText).toContain("Synthetic / local proof.");
    expect(cage).not.toContain("Operator-uid");
    expect(cage).not.toContain("CAGE_RUN rung");
  });

  it("pins S5 proof beats, honest notes and capture markers", () => {
    const proof = section('<section id="proof"', '<section id="limits"');
    const proofText = normalised(proof);
    expect(proofText).toContain("Check the denial yourself.");
    expect(proofText).toContain(
      "One signed gate receipt, verifiable offline with pinned keys — no vendor or operator trust. This proves gate decisions only; kernel-silent denials leave no receipt.",
    );
    expect(proofText).toContain("Witnessed deny");
    expect(proofText).toContain("agentid quickstart --out ./quickstart");
    expect(proofText).toContain("Regenerated at build");
    expect(proofText).toContain("source: agentid quickstart — rerun to reproduce; receipt ids and timings vary per run");
    expect(proofText).toContain(
      "$4,500 over-mandate call denied; downstream_calls_denied=0 (printed token, scoped to denied call; allowed call executes once — downstream_calls_allowed=1 also printed).",
    );
    expect(proofText).toContain("Verify");
    expect(proofText).toContain("agentid evidence verify --file ./quickstart/quickstart-bundle.json --self-consistent");
    expect(proofText).toContain(
      "--self-consistent verifies chain+signatures against bundle-carried keys; without it, standalone verify prints UNVERIFIED (signer keys not pinned) until you pin keys with --keys.",
    );
    // Trust-modes visual block beside the QS_VERIFY capture.
    expect(proof).toContain("trust-modes");
    expect(proofText).toContain(
      "Self-consistency — limited trust: checks chain + signatures against keys carried in the bundle.",
    );
    expect(proofText).toContain(
      "Pinned-key verification — stronger trust: checks against keys you supply independently (--keys); self-crafted bundle keys rejected.",
    );
    expect(proofText).toContain("Default (no keys pinned) on a valid bundle prints UNVERIFIED — expected; a tampered bundle prints INVALID.");
    expect(proofText).toContain("Rerun");
    expect(proofText).toContain("python3 tools/second-verifier/verify.py");
    expect(proofText).toContain("second-verifier: 4 entries, 0 mismatches, 1 pending-pq");
    expect(proofText).toContain("Synthetic data, pinned demo key. Published vectors replay.");
    expect(proofText).toContain("ES256-only; ML-DSA-65 leg pending — exit 3, never counted as verified.");
    expect(proof).not.toContain("p50 4.0ms");
    for (const marker of [
      "QUICKSTART_CAPTURE_START",
      "QUICKSTART_CAPTURE_END",
      "QS_VERIFY_CAPTURE_START",
      "QS_VERIFY_CAPTURE_END",
      "SECOND_VERIFIER_CAPTURE_START",
      "SECOND_VERIFIER_CAPTURE_END",
    ]) {
      expect(proof).toContain(marker);
    }
    const qs = proof.match(/<!-- QUICKSTART_CAPTURE_START -->([\s\S]*?)<!-- QUICKSTART_CAPTURE_END -->/);
    expect(qs?.[1]).toContain("downstream_calls_denied=0");
    expect(qs?.[1]).toContain("downstream_calls_allowed=1");
    const verify = proof.match(/<!-- QS_VERIFY_CAPTURE_START -->([\s\S]*?)<!-- QS_VERIFY_CAPTURE_END -->/);
    expect(verify?.[1]).toContain("evidence bundle VERIFIED (3 receipts, 1 delegations, 0 anchors, 0 status tokens; pq legs: 2 complete, 0 pending)");
  });

  it("pins S1 pane + hero install and S6 limits items (normalised)", () => {
    const hero = section('<section class="hero-split" id="top">', '<section id="why"');
    const heroText = normalised(hero);
    expect(hero).toContain("HERO_INSTALL_START");
    expect(hero).toContain('data-copy-source="hero-install-code"');
    expect(heroText).toContain(
      "Homebrew hosts · no clone, no Go · checksum-verified formula · No Homebrew? signed installer ↓",
    );
    expect(hero).toContain('href="#try"');
    // AgntID hero CTA row: mint pill to #try, ghost to #proof.
    expect(hero).toContain('<a class="btn primary" href="#try">Install with Homebrew</a>');
    expect(hero).toContain('<a class="btn ghost" href="#proof">Verify a receipt</a>');
    expect(hero).toContain('href="#proof"');
    // Proposition cards row under the hero sub, before the install block.
    for (const prop of [
      "Enforce authority — allow only actions within the signed mandate.",
      "Broker credentials — configured production credentials stay outside the agent on routed paths.",
      "Produce evidence — decisions recorded for independent offline verification.",
      "Restrict execution — process-level containment on Linux (see Cage).",
    ]) {
      expect(heroText).toContain(prop);
    }
    expect((hero.match(/class="hero-prop"/g) ?? []).length).toBe(4);
    expect(hero.indexOf(SUB)).toBeLessThan(hero.indexOf("Enforce authority"));
    // AgntID reskin: principle-cards row sits under the hero (after the
    // hero install block), full-width below the centered hero stack.
    expect(hero.indexOf("hero-install")).toBeLessThan(hero.indexOf("Enforce authority"));
    expect(hero).toContain("receipt-pane");
    expect(hero).toContain("ad.credit.purchase · meta-ads");
    expect(hero).toContain("denied before downstream");
    expect(hero).toContain("downstream_calls_denied=0");
    // Pane id: placeholder pre-sync, rcp_<64hex> after a sync run.
    expect(hero).toMatch(/receipt (?:__PANE_RECEIPT_ID__|rcp_[0-9a-f]{64})/);
    expect(heroText).toContain("$4,500 over-mandate · bound $2,000");
    expect(heroText).toContain("the deny step from the quickstart below");
    // Category line renders below the pane in DOM/reading order.
    expect(hero.indexOf("receipt-pane")).toBeLessThan(hero.indexOf(CATEGORY));

    const limitsText = normalised(section('<section id="limits"', '<section id="try"'));
    expect(limitsText).toContain("Where the answers are still no.");
    for (const item of [
      "Only routed calls are covered; unwired paths stay uncovered.",
      "Receipts prove the recorded decision, not execution or total coverage.",
      "No production pilot or independent auditor acceptance yet.",
      "Shadow is a trial, not enforcement; denied calls may still forward.",
      "Single-host containment and shared-host locking; multi-host HA is not claimed.",
      "No external timestamp trust root yet; time anchors remain local.",
    ]) {
      expect(limitsText).toContain(item);
    }
    expect(limitsText).toContain("Cross-references: signer outage → Mechanism, Proof · session reuse → Mechanism · synthetic labels → Cage, Proof");
    expect(limitsText).toContain(
      "These limits change with evidence, not dates: a production pilot bundle, an ephemeral-runner CI proof, an S8 allowlist seccomp, and a real external timestamp anchor.",
    );
  });

  it("pins S7 try ladder: hero-install == try-brew, installer cosign, friction/close", () => {
    const heroInstall = sourceHtml.match(/<!-- HERO_INSTALL_START -->([\s\S]*?)<!-- HERO_INSTALL_END -->/)?.[1]?.trim();
    const tryBrew = sourceHtml.match(/<!-- TRY_BREW_START -->([\s\S]*?)<!-- TRY_BREW_END -->/)?.[1]?.trim();
    expect(heroInstall).toBeTruthy();
    expect(heroInstall).toBe(tryBrew);
    expect(heroInstall).toMatch(/brew install https:\/\/github\.com\/rajat397\/agentid-core\/releases\/download\/v[^/]+\/agentid\.rb/);
    const tryText = normalised(section('<section id="try"', "<footer"));
    expect(tryText).toContain("Install it. Run one call. Read the denial.");
    expect(tryText).toContain("First run: one witnessed denial — then verify the bundle offline.");
    expect(tryText).toContain("Brew host falsifier (fresh HOME, both forms at tag) owed — see LIMITATIONS; formula is checksum-verified against the release SHA256SUMS.");
    // Installer version must equal the hero tag (both marker-generated from
    // the same release tag; extracted here from the hero block, not typed).
    const heroTag = (heroInstall ?? "").match(/\/download\/(v[^/]+)\//)?.[1];
    expect(heroTag).toBeTruthy();
    const installerCapture =
      sourceHtml.match(/<!-- INSTALLER_CAPTURE_START -->([\s\S]*?)<!-- INSTALLER_CAPTURE_END -->/)?.[1] ?? "";
    expect(installerCapture).toContain(`/download/${heroTag}/`);
    expect(installerCapture).toContain(`AGENTID_VERSION=${heroTag}`);
    expect(installerCapture).toContain(`refs/tags/${heroTag}`);
    expect(tryText).toContain(
      `AGENTID_VERSION=${heroTag} bash <(curl -fsSL https://github.com/rajat397/agentid-core/releases/download/${heroTag}/install.sh)`,
    );
    expect(tryText).toContain('export PATH="$HOME/.agentid/bin:$PATH"');
    expect(tryText).toContain("cosign verify-blob");
    expect(tryText).toContain(`@refs/tags/${heroTag}$`);
    expect(tryText).toContain("# from a clone (developer path, Go 1.27)");
    expect(tryText).toContain("git clone https://github.com/rajat397/agentid-core.git");
    expect(tryText).toContain("go run ./cmd/agentid quickstart --out ./quickstart");
    expect(tryText).toContain("On Linux only: agentid cage run … — see Cage above.");
    expect(sourceHtml).toContain(
      "Not production enforcement: synthetic loopback downstream, development signer (quickstart kid quickstart_signer; demo capture kid demo_signer).",
    );
    expect(sourceHtml).toContain("Install, run, verify. Check the denial yourself.");
    expect(sourceHtml).not.toContain("docker pull");
  });

  it("keeps header/footer contracts and snapshot pins (v2/v1 frozen)", () => {
    for (const link of [
      '<a href="#why">Why</a>',
      '<a href="#mechanism">Mechanism</a>',
      '<a href="#cage">Cage</a>',
      '<a href="#proof">Proof</a>',
      '<a href="#limits">Limits</a>',
      '<a href="#try">Try</a>',
    ]) {
      expect(sourceHtml).toContain(link);
    }
    expect(sourceHtml).toContain('href="/agentid-core/versions/v2/" title="Previous page version">v2 ↗');
    expect(sourceHtml).toContain("GitHub ↗");
    expect(sourceHtml).toContain("Stop the agent action you never approved. Prove everything you did.");
    expect(sourceHtml).toContain("Apache-2.0");
    expect(sourceHtml).toContain("v3 — current");
    expect(sourceHtml).toContain('href="/agentid-core/versions/v1/"');
    // Snapshot pins: v2 has its refund H1 and lacks the v3 H1; v1 untouched
    // shape (its own H1, no v3 H1). Git-cleanliness of v1 is verified by
    // `git status` in the verify commands, not inside a unit test.
    const v2 = v2Html;
    expect(v2).toContain("Stop the refund nobody approved. Prove the ones you did.");
    expect(v2).not.toContain(H1);
    const v1 = v1Html;
    expect(v1).toContain("An agent acted. Prove who authorized it.");
    expect(v1).not.toContain(H1);
  });

  it("keeps honesty pins (signer outage / denylist-first / kernel-silent / PQ pending / loader)", () => {
    expect(sourceHtml).toContain("Signer outage: receipts unsigned, labelled");
    expect(sourceHtml).toContain("Denylist-first seccomp (interim)");
    expect(sourceHtml).toContain("kernel-silent denials are unreceipted");
    expect(sourceHtml).toContain("Loader equivalence.");
    expect(sourceHtml).toContain("loader residual remains");
    expect(sourceHtml).toContain("ML-DSA-65 leg pending");
    expect(sourceHtml).toContain("pending-pq");
    expect(sourceHtml).not.toContain("SOC 2 certified");
    expect(sourceHtml).not.toContain('class="eyebrow"');
    expect(sourceHtml.indexOf('class="hero-copy"')).toBeLessThan(sourceHtml.indexOf('class="receipt-pane'));
  });

  it("pins AgntID presentation layer: local fonts, theme scope, hero pattern", () => {
    expect(sourceHtml).toContain('data-theme="agnt"');
    expect(sourceHtml).toContain("@font-face");
    for (const f of [
      "0c89a48fa5027cee-s.p.4564287c.woff2",
      "83afe278b6a6bb3c-s.p.db206357.woff2",
      "70bc3e132a0a741e-s.p.15008bfb.woff2",
    ]) {
      expect(sourceHtml).toContain(`url(fonts/${f})`);
    }
    expect(sourceHtml).not.toContain("fonts.googleapis.com");
    const hero = section('<section class="hero-split" id="top">', '<section id="why"');
    const heroText = normalised(hero);
    expect(heroText).toContain(
      "EXECUTION-TIME · LEAST-PRIVILEGE · ROUTED MCP · OFFLINE-VERIFIABLE",
    );
    expect(hero).toContain("agn-attr");
    expect((hero.match(/agn-formula-token/g) ?? []).length).toBe(3);
    expect(heroText).toContain("Signed mandate + Routed action → Allow / Deny + receipt");
    expect(hero).toContain("agn-ctas");
    expect(sourceHtml).toContain("agn-logo-mark");
  });
});
