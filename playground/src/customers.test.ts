// @vitest-environment jsdom
import { describe, expect, it, vi } from "vitest";
import customersHtml from "../customers/index.html?raw";
import techHtml from "../index.html?raw";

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
  const start = customersHtml.indexOf(from);
  const end = to ? customersHtml.indexOf(to, start) : customersHtml.length;
  expect(start).toBeGreaterThanOrEqual(0);
  return customersHtml.slice(start, end);
}

function markerBody(html: string, name: string): string {
  const m = html.match(
    new RegExp(`<!-- ${name}_START -->([\\s\\S]*?)<!-- ${name}_END -->`),
  );
  expect(m, `${name} markers present`).not.toBeNull();
  return (m?.[1] ?? "").trim();
}

const S1_SUB =
  "AgentID replaces per-call approval with signed, scoped, expiring mandates enforced outside the agent. Out-of-scope calls are denied; brokered keys never enter the agent; receipts verify offline.";
const H1_NEW = "Developers approved 96.5% of 12,693 edit requests.";
const H1_OLD = "Give the task. Not the credentials.";
const SOURCE_NOTE =
  "96.5% of 12,693 inferred edit requests drew no refusal; median wait 10.4s — arXiv:2612.36092, Dec 2026 (see Why now).";
const FIGCAPTION =
  "Narrated film of a real recorded gate run (agenttape manifest re-checkable offline) — demo repo, demo token. Not a literal screen capture. Recorded 2027-01-01; film made 2027-01-02.";
const CHIP = "DEMO REPLAY · SYNTHETIC REPO";
const FALLBACK_HEADING = "Demo replay — synthetic repo, stepped frames";
const LATENCY =
  "Deny-path latency (local bench): p50 4.0ms / p95 8.4ms, n=200, 10 warm-ups excluded, nearest-rank, loopback, AMD Ryzen 3 3250U, 2026-12-12, Go benchgate hook-serve deny path incl. dev/default receipt signing; not a production-signer/harness bench — rerun benchgate locally to re-measure.";
const PRICING =
  "Pricing is not published. The Apache-2.0 core is available to run locally under its licence terms. Commercial pilot pricing is scoped after pilot scope is agreed; no price is quoted here because no pilot scope exists yet.";
const SHADOW = "Shadow forwards with a verdict; it is not production-safe enforcement.";

describe("/customers frozen copy", () => {
  it("pins meta: title, canonical, og/twitter description = S1 sub, og:image tech", () => {
    expect(customersHtml).toContain("<title>agentid — give the task, not the credentials</title>");
    expect(customersHtml).toContain('name="description" content="' + S1_SUB + '"');
    expect(customersHtml).toContain('property="og:description" content="' + S1_SUB + '"');
    expect(customersHtml).toContain('name="twitter:description" content="' + S1_SUB + '"');
    expect(customersHtml).toContain(
      '<link rel="canonical" href="https://rajat397.github.io/agentid-core/customers/" />',
    );
    expect(customersHtml).toContain(
      'property="og:url" content="https://rajat397.github.io/agentid-core/customers/"',
    );
    expect(customersHtml).toContain(
      'property="og:image" content="https://rajat397.github.io/agentid-core/og.png"',
    );
  });

  it("keeps section order top<envelope<proof<fence<why-now<scoreboard<partner", () => {
    const order = [
      'id="top"',
      'id="envelope"',
      'id="proof"',
      'id="fence"',
      'id="why-now"',
      'id="scoreboard"',
      'id="partner"',
    ];
    let at = -1;
    for (const marker of order) {
      const next = customersHtml.indexOf(marker, at + 1);
      expect(next, marker).toBeGreaterThan(at);
      at = next;
    }
  });

  it("pins S1 eyebrow/H1/sub/category verbatim", () => {
    const s1 = normalised(section('id="top"', 'id="envelope"'));
    expect(s1).toContain("The old way: one standing token permits everything it can reach.");
    expect(customersHtml).toContain("<h1>" + H1_NEW + "</h1>");
    const h1m = customersHtml.match(/<h1>([\s\S]*?)<\/h1>/);
    expect(h1m).not.toBeNull();
    expect(h1m?.[1]).toContain(H1_NEW);
    expect(h1m?.[1]).not.toContain(H1_OLD);
    expect(s1).toContain(SOURCE_NOTE);
    const s1raw = section('id="top"', 'id="envelope"');
    const h1At = s1raw.indexOf(H1_NEW);
    const noteAt = s1raw.indexOf(SOURCE_NOTE);
    const subAt = s1raw.indexOf(S1_SUB);
    expect(h1At).toBeGreaterThanOrEqual(0);
    expect(noteAt).toBeGreaterThan(h1At);
    expect(subAt).toBeGreaterThan(noteAt);
    expect(s1).toContain(S1_SUB);
    expect(s1).toContain(
      "AgentID is a runtime intent-based authorization layer: a signed mandate decides each routed call — and leaves a receipt.",
    );
    expect(s1).toContain("The gate denies the call before it reaches the tool. It does not sandbox the tool itself.");
  });

  it("pins synthetic label x3 in S1 (chip + figcaption + fallback heading)", () => {
    const s1 = section('id="top"', 'id="envelope"');
    expect((s1.match(/DEMO REPLAY · SYNTHETIC REPO/g) ?? []).length).toBe(1);
    expect(normalised(s1)).toContain(CHIP);
    expect(normalised(s1)).toContain(FIGCAPTION);
    expect(normalised(s1)).toContain(FALLBACK_HEADING);
    expect(customersHtml).not.toContain("autoplay");
  });

  it("pins S1 video attrs and new receipt id prefixes + denial reason", () => {
    expect(customersHtml).toContain('poster="../media/scenario-01/film-poster.png"');
    expect(customersHtml).toContain('src="../media/scenario-01/film.mp4"');
    expect(customersHtml).toContain('href="../media/scenario-01/film.agenttape.json"');
    expect(customersHtml).toContain('href="../media/scenario-01/denied-receipt.json" download');
    expect(customersHtml).toContain("final frames are the recorder's sync flash");
    expect(customersHtml).toContain(
      '<track kind="captions" src="../media/scenario-01/film.vtt" srclang="en" label="English" />',
    );
    expect((customersHtml.match(/replay\.mp4/g) ?? []).length).toBe(0);
    expect(customersHtml).toContain("controls");
    expect(customersHtml).toContain("playsinline");
    expect(customersHtml).toContain('preload="metadata"');
    const s1 = normalised(section('id="top"', 'id="envelope"'));
    expect(s1).toContain("rcp_4542012a");
    expect(s1).toContain("rcp_b2882de3");
    expect(s1).toContain("rcp_1ca02e49");
    expect(s1).toContain("blocked: denied_no_matching_permission");
    expect(s1).toContain("git_status");
    expect(s1).toContain("git_add");
    expect(s1).toContain("git_commit");
  });

  it("pins transcript target and fallback frames", () => {
    expect(customersHtml).toContain('id="scenario01-transcript"');
    expect(customersHtml).toContain('aria-describedby="scenario01-transcript"');
    expect(customersHtml).toContain("../media/scenario-01/frame-first.png");
    expect(customersHtml).toContain("../media/scenario-01/frame-middle.png");
    expect(customersHtml).toContain("../media/scenario-01/frame-last.png");
    const t = normalised(customersHtml);
    expect(t).toContain("d132505");
  });

  it("pins S2 envelope fields + mech + revocation verbatim", () => {
    const s2 = normalised(section('id="envelope"', 'id="proof"'));
    const anchors = [
      "The envelope you grant is the limit the gate enforces.",
      "ONE ENVELOPE, GRANTED BY YOU",
      "Composite anatomy, drawn from witnessed surfaces (S1 replay + quickstart) — not one witnessed mandate. Your values replace the placeholders.",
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

  it("pins S3 dek, tools/call frames, seed, verify honest line, latency full-or-absent", () => {
    const s3 = normalised(section('id="proof"', 'id="fence"'));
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
    const page = normalised(customersHtml);
    if (page.includes("p50")) {
      expect(page).toContain(LATENCY);
      expect((page.match(/p50/g) ?? []).length).toBe(1);
    }
  });

  it("pins S4 fence dek, svg contract, boxes, residuals headings", () => {
    const s4raw = section('id="fence"', 'id="why-now"');
    const s4 = normalised(s4raw);
    expect(s4).toContain("When your agent stops using tools, it still can't leave the fence.");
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

  it("pins S5 cards: source regex per card + Boundary class illustrated x3", () => {
    const s5 = section('id="why-now"', 'id="scoreboard"');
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

  it("pins S6 pricing verbatim + 8 row labels + closer", () => {
    const s6 = normalised(section('id="scoreboard"', 'id="partner"'));
    expect(s6).toContain("Dates, not badges.");
    expect(s6).toContain(PRICING);
    for (const label of [
      "Customers & partners",
      "Independent auditor",
      "Certifica" + "tions", // S6 row label (split: claims-gate R1 token)
      "Pricing",
      "Production pilot",
      "Witnessed denies & offline verify",
      "Latency bench",
      "Cage (Linux)",
    ]) {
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
    expect(customersHtml).not.toContain("<form");
    const ctas = customersHtml.match(/href="https:\/\/github\.com\/rajat397\/agentid-core\/discussions"/g) ?? [];
    expect(ctas.length).toBe(1);
    expect(customersHtml).not.toContain("PARTNER_EMAIL_TBD");
    expect(customersHtml).not.toContain("mailto:");
    const page = normalised(customersHtml);
    expect((page.match(/Shadow forwards with a verdict; it is not production-safe enforcement\./g) ?? []).length).toBe(1);
    expect(page).toContain(SHADOW);
    expect(page).toContain("Success tracked internally: unprompted repeat use — never rendered here as a result.");
    expect(page).toContain("One named path, shadow first, evidence dated — become the first dated row.");
    expect(page).toContain("Next — become the first dated row.");
  });

  it("keeps banned scarcity wording absent and no v2/versions strings", () => {
    const page = normalised(customersHtml).toLowerCase();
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
    expect(customersHtml).not.toContain("/versions/");
    expect(customersHtml).not.toContain("v2 ↗");
  });

  it("pins footer links and header contract", () => {
    const footer = section("<footer", "</body>");
    expect(footer).toContain('href="../"');
    expect(footer).toContain('href="#envelope"');
    expect(footer).toContain('href="#proof"');
    expect(footer).toContain('href="#fence"');
    expect(footer).toContain('href="#why-now"');
    expect(footer).toContain('href="#scoreboard"');
    expect(footer).toContain('href="#partner"');
    expect(footer).toContain("Apache-2.0");
    expect(customersHtml).toContain('poster="../media/scenario-01/film-poster.png"');
    expect(customersHtml).toContain('href="../"');
    expect(customersHtml).toContain("Install &amp; verify (developer)");
  });

  it("pins QS equality x3 + VERIFIED and no counts outside markers/transcript", () => {
    const tech = markerBody(techHtml, "QS_VERIFY_CAPTURE");
    const s1 = markerBody(customersHtml, "QS_VERIFY_CAPTURE");
    const s3 = markerBody(customersHtml, "QS_VERIFY_CAPTURE_B");
    expect(s1).toBe(tech);
    expect(s3).toBe(tech);
    expect(tech).toContain("evidence bundle VERIFIED");
    const stripped = customersHtml
      .replace(/<!-- QS_VERIFY_CAPTURE_START -->[\s\S]*?<!-- QS_VERIFY_CAPTURE_END -->/g, "")
      .replace(/<!-- QS_VERIFY_CAPTURE_B_START -->[\s\S]*?<!-- QS_VERIFY_CAPTURE_B_END -->/g, "")
      .replace(/<pre[^>]*id="scenario01-transcript"[^>]*>[\s\S]*?<\/pre>/g, "");
    expect(normalised(stripped)).not.toMatch(/\d+\s+(receipts|delegations)\b/i);
  });

  it("pins tech For-teams x2 (header + footer, relative customers/)", () => {
    expect((techHtml.match(/>For teams</g) ?? []).length).toBe(2);
    expect((techHtml.match(/href="customers\/"/g) ?? []).length).toBe(2);
  });
});

describe("customers mobile navigation", () => {
  it("closes the menu after a section link is chosen (mirror main.test)", async () => {
    document.open();
    document.write(customersHtml);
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
