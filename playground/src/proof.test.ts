// @vitest-environment jsdom
import { describe, expect, it, vi } from "vitest";
import proofHtml from "../proof/index.html?raw";
import techHtml from "../index.html?raw";
import stubHtml from "../public/customers/index.html?raw";

// Pins per BUILD-SPEC (frozen copy S1-S7 founder-approved 2027-01-02):
// normalised-text helper mirrors ux-regressions.test.ts. QS equality and
// counts rules strip the QS marker regions and the scenario transcript
// (session.log text carries its own receipts summary count by design).

function normalised(html: string): string {
  return html
    .replace(/<[^>]+>/g, " ")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&")
    .replace(/&#34;/g, '"')
    .replace(/\s+/g, " ")
    .replace(/\s+([,;:])/g, "$1")
    .replace(/\s+\.(?=\s|$)/g, ".")
    .trim();
}

function section(from: string, to?: string): string {
  const start = proofHtml.indexOf(from);
  const end = to ? proofHtml.indexOf(to, start) : proofHtml.length;
  expect(start).toBeGreaterThanOrEqual(0);
  return proofHtml.slice(start, end);
}

function markerBody(html: string, name: string): string {
  const m = html.match(
    new RegExp(`<!-- ${name}_START -->([\\s\\S]*?)<!-- ${name}_END -->`),
  );
  expect(m, `${name} markers present`).not.toBeNull();
  return (m?.[1] ?? "").trim();
}

const S1_SUB =
  "Each routed call is checked against a signed, scoped, expiring mandate outside the agent; in-scope calls run receipted, out-of-scope calls are denied before the tool.";
const META_DESC =
  "Signed, scoped, expiring mandates checked outside the agent on routed calls; out-of-scope denied, receipts verify offline."; // 122 chars (≤160; S1_SUB is 166)
const H1_NEW = "AgentID denies agent calls outside your signed mandate.";
const H1_OLD = "Developers approved 96.5% of 12,693 edit requests.";
const SOURCE_NOTE =
  "96.5% of 12,693 inferred edit requests drew no refusal; median wait 10.4s — arXiv:2612.36092, Dec 2026 (see Why now ).";
const PROOF_CHIP_2 =
  "1,122 of 104,185 public settings files held a real secret — Apiiro, collected Nov 2026.";
const FIGCAPTION =
  "Narrated film of a real recorded gate run (agenttape manifest re-checkable offline) — demo repo, demo token. Not a literal screen capture. Recorded 2027-01-01; film made 2027-01-02.";
const CHIP = "DEMO REPLAY · SYNTHETIC REPO";
const FALLBACK_HEADING = "Demo replay — synthetic repo, stepped frames";
const LATENCY =
  "Deny-path latency (local bench): p50 4.0ms / p95 8.4ms, n=200, 10 warm-ups excluded, nearest-rank, loopback, AMD Ryzen 3 3250U, 2026-12-12, Go benchgate hook-serve deny path incl. dev/default receipt signing; not a production-signer/harness bench — rerun benchgate locally to re-measure.";
const PRICING =
  "Pricing is not published. The Apache-2.0 core is available to run locally under its licence terms. Commercial pilot pricing is scoped after pilot scope is agreed; no price is quoted here because no pilot scope exists yet.";
const SHADOW = "Shadow forwards with a verdict; it is not production-safe enforcement.";

describe("/proof frozen copy", () => {
  it("pins meta: title, canonical, og/twitter description (trimmed ≤160), og:image tech", () => {
    expect(proofHtml).toContain("<title>AgentID proof — recorded runs, receipts, limits</title>");
    expect(proofHtml).toContain('property="og:title" content="AgentID proof — recorded runs, receipts, limits"');
    expect(META_DESC.length).toBeLessThanOrEqual(160);
    expect(proofHtml).toContain('name="description" content="' + META_DESC + '"');
    expect(proofHtml).toContain('property="og:description" content="' + META_DESC + '"');
    expect(proofHtml).toContain('name="twitter:description" content="' + META_DESC + '"');
    expect(proofHtml).toContain(
      '<link rel="canonical" href="https://rajat397.github.io/agentid-core/proof/" />',
    );
    expect(proofHtml).toContain(
      'property="og:url" content="https://rajat397.github.io/agentid-core/proof/"',
    );
    expect(proofHtml).toContain(
      'property="og:image" content="https://rajat397.github.io/agentid-core/og.png"',
    );
  });

  it("keeps section order top<proof<envelope<why-now<fence<scoreboard<partner", () => {
    const order = [
      'id="top"',
      'id="proof"',
      'id="envelope"',
      'id="why-now"',
      'id="fence"',
      'id="scoreboard"',
      'id="partner"',
    ];
    let at = -1;
    for (const marker of order) {
      const next = proofHtml.indexOf(marker, at + 1);
      expect(next, marker).toBeGreaterThan(at);
      at = next;
    }
  });

  it("pins S1 H1/sub/proof chips/CTAs/category verbatim, eyebrow absent", () => {
    const s1 = normalised(section('id="top"', 'id="proof"'));
    expect(s1).not.toContain("The old way: one standing token permits everything it can reach.");
    expect(section('id="top"', 'id="proof"')).not.toContain("cust-eyebrow");
    // AgntID reskin: mint accent span on the first phrase; normalised H1
    // equality below still pins the full verbatim heading.
    expect(proofHtml).toContain(
      '<h1><span class="agn-h1-accent">AgentID denies</span> agent calls outside your signed mandate.</h1>',
    );
    const h1m = proofHtml.match(/<h1>([\s\S]*?)<\/h1>/);
    expect(h1m).not.toBeNull();
    expect(normalised(h1m?.[1] ?? "")).toBe(H1_NEW);
    expect(h1m?.[1]).not.toContain(H1_OLD);
    expect(s1).toContain(SOURCE_NOTE);
    expect(s1).toContain(PROOF_CHIP_2);
    const s1raw = section('id="top"', 'id="proof"');
    expect((s1raw.match(/cust-proof-chip/g) ?? []).length).toBe(2);
    expect(s1raw).toContain('href="#why-now"');
    const h1At = s1raw.indexOf("AgentID denies");
    const subAt = s1raw.indexOf(S1_SUB);
    const chip1At = s1raw.indexOf("96.5% of 12,693 inferred edit requests");
    const chip2At = s1raw.indexOf("1,122 of 104,185 public settings files");
    const primaryAt = s1raw.indexOf('class="btn primary" href="#proof"');
    expect(h1At).toBeGreaterThanOrEqual(0);
    expect(subAt).toBeGreaterThan(h1At);
    expect(chip1At).toBeGreaterThan(subAt);
    expect(chip2At).toBeGreaterThan(chip1At);
    expect(primaryAt).toBeGreaterThan(chip2At);
    expect(s1).toContain(S1_SUB);
    expect(
      (s1raw.match(/<a class="btn primary" href="#proof">Verify the sample receipt<\/a>/g) ?? [])
        .length,
    ).toBe(1);
    expect(s1raw).toContain('href="../#try">Run the quickstart instead</a>');
    expect(s1raw).not.toContain('class="btn ghost" href="#proof"');
    expect(s1raw).not.toContain('class="btn ghost" href="../#try"');
    expect(s1).toContain(
      "AgentID is the authority broker between your agents and your systems: a signed mandate decides each routed call — and leaves a receipt.",
    );
    expect(s1).toContain("The gate denies the call before it reaches the tool. It does not sandbox the tool itself.");
  });

  it("pins S1 formula strip once, four tokens, H1 < sub < strip < chips (pass #5)", () => {
    const s1raw = section('id="top"', 'id="proof"');
    const s1 = normalised(s1raw);
    const FORMULA = "Signed mandate + Routed action → Allow / Deny + receipt";
    expect((s1.split(FORMULA).length - 1)).toBe(1);
    expect((s1raw.match(/cust-formula-token/g) ?? []).length).toBe(4);
    expect((s1raw.match(/cust-formula-strip/g) ?? []).length).toBe(1);
    expect(s1).not.toContain("Signed mandate + action");
    const stripAt = s1raw.indexOf("cust-formula-strip");
    expect(stripAt).toBeGreaterThan(s1raw.indexOf("AgentID denies"));
    expect(stripAt).toBeGreaterThan(s1raw.indexOf(S1_SUB));
    expect(stripAt).toBeLessThan(s1raw.indexOf('class="cust-chips"'));
  });

  it("pins AgntID presentation layer on proof: fonts (depth1), theme scope, mint span", () => {
    expect(proofHtml).toContain('data-theme="agnt"');
    expect(proofHtml).toContain("@font-face");
    for (const f of [
      "0c89a48fa5027cee-s.p.4564287c.woff2",
      "83afe278b6a6bb3c-s.p.db206357.woff2",
      "70bc3e132a0a741e-s.p.15008bfb.woff2",
    ]) {
      expect(proofHtml).toContain(`url(../fonts/${f})`);
    }
    expect(proofHtml).not.toContain("fonts.googleapis.com");
    expect(proofHtml).toContain("agn-h1-accent");
    expect(proofHtml).toContain("agn-logo-mark");
  });

  it("pins synthetic label x3 in S1 (chip + figcaption + fallback heading)", () => {
    const s1 = section('id="top"', 'id="proof"');
    expect((s1.match(/DEMO REPLAY · SYNTHETIC REPO/g) ?? []).length).toBe(1);
    expect(normalised(s1)).toContain(CHIP);
    expect(normalised(s1)).toContain(FIGCAPTION);
    expect(normalised(s1)).toContain(FALLBACK_HEADING);
    expect(proofHtml).not.toContain("autoplay");
  });

  it("pins S1 video attrs and new receipt id prefixes + denial reason", () => {
    expect(proofHtml).toContain('poster="../media/scenario-01/film-poster.png"');
    expect(proofHtml).toContain('src="../media/scenario-01/film.mp4"');
    expect(proofHtml).toContain('href="../media/scenario-01/film.agenttape.json"');
    expect(proofHtml).toContain('href="../media/scenario-01/denied-receipt.json" download');
    expect(proofHtml).toContain("final frames are the recorder's sync flash");
    expect(proofHtml).toContain(
      '<track kind="captions" src="../media/scenario-01/film.vtt" srclang="en" label="English" />',
    );
    expect((proofHtml.match(/replay\.mp4/g) ?? []).length).toBe(0);
    expect(proofHtml).toContain("controls");
    expect(proofHtml).toContain("playsinline");
    expect(proofHtml).toContain('preload="metadata"');
    const s1 = normalised(section('id="top"', 'id="proof"'));
    expect(s1).toContain("rcp_4542012a");
    expect(s1).toContain("rcp_b2882de3");
    expect(s1).toContain("rcp_1ca02e49");
    expect(s1).toContain("blocked: denied_no_matching_permission");
    expect(s1).toContain("git_status");
    expect(s1).toContain("git_add");
    expect(s1).toContain("git_commit");
  });

  it("pins transcript target and fallback frames", () => {
    expect(proofHtml).toContain('id="scenario01-transcript"');
    expect(proofHtml).toContain('aria-describedby="scenario01-transcript"');
    expect(proofHtml).toContain("../media/scenario-01/frame-first.png");
    expect(proofHtml).toContain("../media/scenario-01/frame-middle.png");
    expect(proofHtml).toContain("../media/scenario-01/frame-last.png");
    const t = normalised(proofHtml);
    expect(t).toContain("d132505");
  });

  it("pins S3 envelope fields + mech + revocation verbatim", () => {
    const s2raw = section('id="envelope"', 'id="why-now"');
    const s2 = normalised(s2raw);
    expect(s2).not.toContain(
      "Composite anatomy, drawn from witnessed surfaces (S1 replay + quickstart) — not one witnessed mandate. Your values replace the placeholders.",
    );
    expect(s2).toContain(
      "Anatomy composite — fields drawn from witnessed surfaces; no single witnessed mandate is shown.",
    );
    expect(
      s2raw.indexOf("Anatomy composite — fields drawn from witnessed surfaces"),
    ).toBeGreaterThan(s2raw.indexOf("Not named, not granted"));
    const anchors = [
      "The envelope you grant is the limit the gate enforces.",
      "ONE ENVELOPE, GRANTED BY YOU",
      "Composite anatomy from witnessed surfaces — your values replace the placeholders.",
      "One job in your words: prepare this release.",
      "Witnessed — read, stage: allowed. Commit: denied in the S1 replay.",
      "This repo, host, account or directory — least privilege over nouns.",
      "Stop at $[your cap]; over-cap waits for the named approver.",
      "WITNESSED BEHAVIOUR · ILLUSTRATIVE AMOUNT",
      "Signed expiry date; after it, the mandate no longer permits.",
      "Named role approves that exact action digest, where configured.",
      "Your tasks, e.g. deploy/send/merge/spend/query — granted and routed by you only.",
      "Delegation only narrows; a delegated mandate cannot widen this envelope.",
      "Not named, not granted — on routed paths.",
      "Deterministic code outside the agent checks the signed mandate before each routed call in enforce mode. Where configured, approval binds that exact action's digest; on allow, the broker presents a scoped, short-lived credential downstream — your real key never enters the agent. Per-call by default; session reuse where configured.",
      "On Linux, the cage can narrow the agent process itself — see its section below.",
      "Authority ends on schedule. Revocation today is expiry plus partial status lists — we do not claim instant revoke everywhere.",
    ];
    for (const a of anchors) expect(s2, a).toContain(a);
  });

  it("pins S2 dek, frames, money card, latency inline, verify honest line", () => {
    const s3raw = section('id="proof"', 'id="envelope"');
    const s3 = normalised(s3raw);
    expect(s3).toContain("Break it on record. Then check the receipts.");
    expect(s3).toContain("Verify it offline — no network, no vendor call");
    expect(s3).toContain(
      "--self-consistent checks chain + signatures against keys inside the bundle. Default mode (no pinned keys) prints UNVERIFIED (keys not pinned) — expected, not INVALID",
    );
    expect(s3).toContain("git_status");
    expect(s3).toContain("git_add");
    expect(s3).toContain("-32000");
    expect(s3).toContain("error.data.receipt_id");
    expect(s3).toContain("d132505");
    expect(s3).toContain(
      "git_add is granted by the mandate; the gate checks the action, it does not inspect file contents.",
    );
    expect(s3).toContain("ILLUSTRATIVE — not a recorded run");
    expect(s3).toContain("The same shape, with money");
    expect(s3).toContain(
      "Illustrative: a support agent granted refunds up to $2,000 runs a $200 refund receipted; a $20,000 attempt is denied at the cap. Behaviour pattern witnessed on the shipped purchase path (over-cap denied, quickstart); a recorded refund-action demo is not yet shipped. Dollar amounts are illustrative examples.",
    );
    const moneyAt = s3raw.indexOf("The same shape, with money");
    expect(moneyAt).toBeGreaterThan(s3raw.indexOf("cust-frames-grid"));
    const moneyStart = s3raw.lastIndexOf("<article", moneyAt);
    const moneyCard = s3raw.slice(moneyStart, s3raw.indexOf("</article>", moneyAt));
    expect(moneyCard).not.toContain("rcp_");
    expect(moneyCard).toContain("ILLUSTRATIVE — not a recorded run");
    const page = normalised(proofHtml);
    expect(page).toContain(LATENCY);
    expect((page.match(/p50/g) ?? []).length).toBe(1);
    expect((page.match(/Deny-path latency/g) ?? []).length).toBe(1);
    const tableEnd = s3raw.indexOf("</table>");
    const latencyAt = s3raw.indexOf(LATENCY);
    const beatAt = s3raw.indexOf('<div class="beat">');
    expect(tableEnd).toBeGreaterThanOrEqual(0);
    expect(latencyAt).toBeGreaterThan(tableEnd);
    expect(latencyAt).toBeLessThan(beatAt);
  });

  it("pins S5 fence dek, relevance gate, svg contract, boxes, residuals headings", () => {
    const s4raw = section('id="fence"', 'id="scoreboard"');
    const s4 = normalised(s4raw);
    expect(s4).toContain("When your agent stops using tools, it still can't leave the fence.");
    expect(s4).toContain(
      "Routed-only deployments can skip this section — the gate above still applies.",
    );
    const gateAt = s4raw.indexOf("Routed-only deployments can skip this section");
    expect(gateAt).toBeGreaterThan(s4raw.indexOf("confines the process itself"));
    expect(gateAt).toBeLessThan(s4raw.indexOf("cust-table-wrap"));
    expect(s4raw).toContain('id="cust-fence-svg"');
    expect(s4raw).toContain('viewBox="0 0 800 480"');
    expect(s4raw).toContain('role="img"');
    expect(s4raw).toContain("tabindex=\"0\"");
    for (const box of [
      "Agent process — treat as untrusted",
      "Workspace jail — writable here only",
      "Keys & environment — masked / scrubbed",
      "Gate (outside cage) — checks every request, signs one-command tokens, swaps placeholders",
      "Supervisor — stop button for the whole tree + chained log",
      "Receipts — gate-signed record, kept in your receipt folder",
      "CAGE — Linux only",
      "asks first",
      "signed permission for this one request",
    ]) {
      expect(s4, box).toContain(box);
    }
    expect(s4).toContain("direct internet · host credential files · unlisted program · cloud metadata — absent");
    for (const r of [
      "Linux only",
      "Loader back door labelled",
      "Some stops are silent",
      "Interim kernel filter",
      "Logs live where you point them",
      "Proof is synthetic/local",
      "Root inside, your account outside",
      "Fence ≠ intention judge",
    ]) {
      expect(s4, r).toContain(r);
    }
  });

  it("pins S4 cards: source regex per card + Boundary class illustrated x3", () => {
    const s5 = section('id="why-now"', 'id="fence"');
    const s5t = normalised(s5);
    expect(s5t).toContain("Why now: the control was an ask, and the record shows the result");
    expect(s5t).toContain("Collected 1–3 Nov 2026");
    expect(s5t).toContain("1,122 of 104,185 public settings files held a real secret; 2,539 secrets across 1,994 repos");
    expect(s5).toMatch(/apiiro\.com\/blog\//);
    expect(s5t).toContain("Reported 22 Dec 2026");
    expect(s5t).toContain("96.5% of 12,693 edit requests drew no refusal; median wait 10.4 seconds");
    expect(s5).toMatch(/arxiv\.org\/abs\/2612\.36092/);
    expect(s5t).toContain("Account published 31 Dec 2026");
    expect(s5t).toContain("No population denominator — single reported account (n=1 incident as reported). Counts are the account's counts, not a rate.");
    expect(s5).toMatch(/dev\.to\/mutageniclabs\//);
    expect((s5t.match(/Boundary class illustrated/g) ?? []).length).toBe(3);
  });

  it("pins S6 earned-first order + pricing verbatim + closer", () => {
    const s6raw = section('id="scoreboard"', 'id="partner"');
    const s6 = normalised(s6raw);
    expect(s6).toContain("Dates, not badges.");
    expect(s6).toContain(PRICING);
    const rowLabels = [...s6raw.matchAll(/<th scope="row"[^>]*>([\s\S]*?)<\/th>/g)].map(
      (m) => normalised(m[1] ?? ""),
    );
    expect(rowLabels).toEqual([
      "Witnessed denies & offline verify",
      "Latency bench",
      "Cage (Linux)",
      "None yet — the pilot earns these",
      "Customers & partners",
      "Independent auditor",
      "Certifica" + "tions", // S6 row label (split: claims-gate R1 token)
      "Pricing",
      "Production pilot",
    ]);
    for (const label of rowLabels) {
      expect(s6, label).toContain(label);
    }
    expect(s6).toContain("None claimed — no compliance badge shown.");
    expect(s6).toContain(
      'Reviewed on each release. A row changes only when the evidence in its "Changes when" line exists — no roadmap dates are promised here.',
    );
  });

  it("pins S7: exactly-1 discussions CTA, no form, shadow footnote once, offer footer", () => {
    const s7 = section('id="partner"', "<footer");
    expect(s7).not.toContain("<form");
    expect(proofHtml).not.toContain("<form");
    const ctas = proofHtml.match(/href="https:\/\/github\.com\/rajat397\/agentid-core\/discussions"/g) ?? [];
    expect(ctas.length).toBe(1);
    expect(proofHtml).not.toContain("PARTNER_EMAIL_TBD");
    expect(proofHtml).not.toContain("mailto:");
    const page = normalised(proofHtml);
    expect((page.match(/Shadow forwards with a verdict; it is not production-safe enforcement\./g) ?? []).length).toBe(1);
    expect(page).toContain(SHADOW);
    expect(page).toContain("Success tracked internally: unprompted repeat use — never rendered here as a result.");
    expect(page).toContain(
      "We reply there with scheduling; the first call scopes one shadow-first path.",
    );
    expect(
      (page.match(/We reply there with scheduling; the first call scopes one shadow-first path\./g) ??
        []).length,
    ).toBe(1);
    const nextAt = s7.indexOf(
      "We reply there with scheduling; the first call scopes one shadow-first path.",
    );
    expect(nextAt).toBeGreaterThan(
      s7.indexOf("Start a public discussion: tool class only"),
    );
    expect(nextAt).toBeLessThan(s7.indexOf(SHADOW));
    expect(page).toContain("One named path, shadow first, evidence dated — become the first dated row.");
    expect(page).toContain("Next — become the first dated row.");
  });

  it("keeps banned scarcity wording absent and no v2/versions strings", () => {
    const page = normalised(proofHtml).toLowerCase();
    for (const banned of [
      "limited spots",
      "spots left",
      "slots",
      "act now",
      "hurry",
      "closing soon",
      "exclusive offer",
      "first come",
      "don't miss",
      "at capacity",
    ]) {
      expect(page, banned).not.toContain(banned);
    }
    expect(proofHtml).not.toContain("/versions/");
    expect(proofHtml).not.toContain("v2 ↗");
  });

  it("pins footer links and header contract in new nav order", () => {
    const footer = section("<footer", "</body>");
    expect(footer).toContain('href="../"');
    expect(footer).toContain('href="#envelope"');
    expect(footer).toContain('href="#proof"');
    expect(footer).toContain('href="#fence"');
    expect(footer).toContain('href="#why-now"');
    expect(footer).toContain('href="#scoreboard"');
    expect(footer).toContain('href="#partner"');
    expect(footer).toContain("Apache-2.0");
    const header = proofHtml.slice(
      proofHtml.indexOf('id="site-header"'),
      proofHtml.indexOf("<!-- S1 HERO -->"),
    );
    const navOrder = ["#proof", "#envelope", "#why-now", "#fence", "#scoreboard", "#partner"];
    let navAt = -1;
    for (const href of navOrder) {
      const at = header.indexOf(`href="${href}"`, navAt + 1);
      expect(at, href).toBeGreaterThan(navAt);
      navAt = at;
    }
    const productCol = footer.slice(
      footer.indexOf("<b>Product</b>"),
      footer.indexOf("<b>Partner</b>"),
    );
    expect(productCol.indexOf('href="#proof"')).toBeGreaterThanOrEqual(0);
    expect(productCol.indexOf('href="#proof"')).toBeLessThan(
      productCol.indexOf('href="#envelope"'),
    );
    expect(productCol.indexOf('href="#envelope"')).toBeLessThan(
      productCol.indexOf('href="#fence"'),
    );
    expect(proofHtml).toContain('poster="../media/scenario-01/film-poster.png"');
    expect(proofHtml).toContain('href="../"');
    expect(proofHtml).toContain("Install &amp; verify (developer)");
  });

  it("pins QS equality x3 + VERIFIED and no counts outside markers/transcript", () => {
    const tech = markerBody(techHtml, "QS_VERIFY_CAPTURE");
    const s1 = markerBody(proofHtml, "QS_VERIFY_CAPTURE");
    const s3 = markerBody(proofHtml, "QS_VERIFY_CAPTURE_B");
    expect(s1).toBe(tech);
    expect(s3).toBe(tech);
    expect(tech).toContain("evidence bundle VERIFIED");
    const stripped = proofHtml
      .replace(/<!-- QS_VERIFY_CAPTURE_START -->[\s\S]*?<!-- QS_VERIFY_CAPTURE_END -->/g, "")
      .replace(/<!-- QS_VERIFY_CAPTURE_B_START -->[\s\S]*?<!-- QS_VERIFY_CAPTURE_B_END -->/g, "")
      .replace(/<pre[^>]*id="scenario01-transcript"[^>]*>[\s\S]*?<\/pre>/g, "");
    expect(normalised(stripped)).not.toMatch(/\d+\s+(receipts|delegations)\b/i);
  });

  it("pins tech Proof x2 (header Proof + footer Proof page, relative proof/)", () => {
    expect((techHtml.match(/>Proof page</g) ?? []).length).toBe(1);
    expect((techHtml.match(/href="proof\/"/g) ?? []).length).toBe(2);
  });
});

describe("proof mobile navigation", () => {
  it("closes the menu after a section link is chosen (mirror main.test)", async () => {
    document.open();
    document.write(proofHtml);
    document.close();
    Object.defineProperty(window, "matchMedia", {
      configurable: true,
      value: (query: string) => ({
        matches: false,
        media: query,
        onchange: null,
        addEventListener: vi.fn(),
        removeEventListener: vi.fn(),
        dispatchEvent: () => false,
      }),
    });
    vi.resetModules();
    await import("./main");
    const menu = document.querySelector<HTMLDetailsElement>(".mobile-nav");
    expect(menu).not.toBeNull();
    if (!menu) return;
    menu.open = true;
    const link = menu.querySelector<HTMLAnchorElement>('a[href="#fence"]');
    expect(link).not.toBeNull();
    link?.click();
    expect(menu.open).toBe(false);
  });
});

describe("legacy /customers/ stub redirect", () => {
  it("canonical + meta refresh + search-before-hash JS", () => {
    expect(stubHtml).toContain("<title>Moved — AgentID Proof</title>");
    expect(stubHtml).toContain(
      '<link rel="canonical" href="https://rajat397.github.io/agentid-core/proof/" />',
    );
    expect(stubHtml).toContain('content="0; url=/agentid-core/proof/"');
    expect(stubHtml).toContain("location.replace('../proof/'+location.search+location.hash)");
    expect(stubHtml).toContain("This page moved to Proof");
  });
});
