// @vitest-environment jsdom
import { describe, expect, it } from "vitest";
import compareHtml from "../compare/agentid-vs-iam/index.html?raw";
import customersHtml from "../customers/index.html?raw";
import viteConfigRaw from "../vite.config.ts?raw";

// Pins per the compare pilot brief (storyteller spec, verbatim copy):
// normalised-text helper mirrors customers.test.ts.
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
  const start = compareHtml.indexOf(from);
  const end = to ? compareHtml.indexOf(to, start) : compareHtml.length;
  expect(start, from).toBeGreaterThanOrEqual(0);
  return compareHtml.slice(start, end);
}

const TITLE = "AgentID vs IAM — who names the agent, who bounds its actions";
const SUB =
  "Keep your identity foundation. On calls routed through the gate, a signed mandate decides allow, deny, or approval — and leaves offline-verifiable evidence."; // 156 chars (≤160, no trim — see meta test)
const META_DESC = SUB;
const H1 = "IAM names the agent; AgentID bounds its routed actions.";
const CANONICAL = "https://rajat397.github.io/agentid-core/compare/agentid-vs-iam/";
const WHERE_IAM_FITS =
  "IAM is the identity foundation: it establishes who the agent or workload is and what standing access it holds. AgentID does not replace that — a routed-action decision is more meaningful with a real identity behind it. The gap is at the tool call: on its own, IAM answers who may hold access; it does not by itself decide this exact routed action, bind approval to it, keep the downstream credential out of the agent, or leave offline-verifiable evidence. Two questions apply: can the agent reach the effect without passing the decision point? Can a third party verify without trusting the operator?";
const POLICY_ENGINE =
  "Expressive, testable decision logic. On its own, a decision is not credential custody, exact-action approval binding, or a receipt.";
const DIY_HOOKS =
  "Fastest start, harness-native, can block mapped tools in shadow or enforce. A check that runs as the agent sits inside the trust domain it bounds; unrouted paths stay outside the claim.";
const DOING_NOTHING =
  "Preserves velocity and leaves the broad standing token ambient — the old way this page exists to bound.";
const PRICING_FAQ =
  "Pricing is not published. The Apache-2.0 core is available to run locally under its licence terms; commercial pilot pricing is scoped after pilot scope is agreed. Verify a bundle offline first, then start a Discussion — tool class only, no secrets or payloads.";
const AUDITOR_FAQ =
  "No. No auditor acceptance is claimed. Offline verification checks a bundle against its keys; it is not auditor acceptance.";
const ROW_LABELS = [
  "Identity",
  "Per-call enforcement",
  "Credential custody",
  "Approval binding",
  "Offline receipts",
  "Cage/process",
  "Revocation truth",
  "Deployment",
];
const MATRIX_CELLS: Array<[string, string]> = [
  [
    "Establishes who/what the agent or workload is; authentication and standing entitlements",
    "Not an IAM replacement: identity context in, routed-action decision out, against a signed mandate",
  ],
  [
    "Identity/session decisions; exact routed tool-call decisions typically sit in a separate layer",
    "Every routed consequential agent action provably authorised in enforce mode, or blocked before it executes",
  ],
  [
    "Issues credentials/tokens to the workload or agent to present",
    "Routed/brokered only: on allow, a scoped short-lived credential is presented downstream, never a standing token in the agent",
  ],
  [
    "Where offered, approval attaches to an access or entitlement request",
    "Routed path: approval bound to action envelope/schema digest where implemented; binding partial",
  ],
  [
    "System-retained logs and audit trails",
    "Routed: offline-verifiable evidence bundles; signer-down may lose/unsigned the signed receipt; ML-DSA leg pending where declared, never plain valid",
  ],
  [
    "Not a process-confinement layer",
    "Linux cage where deployed; synthetic/local evidence, ephemeral-runner proof owed at pilot",
  ],
  [
    "Disable the identity, remove the entitlement",
    "Expiry structural; status-list revocation partial",
  ],
  [
    "Identity-provider layer behind the agent stack",
    "Gate/wrapper on the routed MCP path; Apache-2.0 reference implementation; no hosted control plane claimed",
  ],
];

describe("compare pilot meta + hero", () => {
  it("pins title, meta (≤160), canonical, og/twitter, og:image tech", () => {
    expect(compareHtml).toContain("<title>" + TITLE + "</title>");
    expect(META_DESC.length).toBeLessThanOrEqual(160);
    expect(compareHtml).toContain('name="description" content="' + META_DESC + '"');
    expect(compareHtml).toContain('property="og:description" content="' + META_DESC + '"');
    expect(compareHtml).toContain('name="twitter:description" content="' + META_DESC + '"');
    expect(compareHtml).toContain('<link rel="canonical" href="' + CANONICAL + '" />');
    expect(compareHtml).toContain('property="og:url" content="' + CANONICAL + '"');
    expect(compareHtml).toContain('name="twitter:url" content="' + CANONICAL + '"');
    expect(compareHtml).toContain(
      'property="og:image" content="https://rajat397.github.io/agentid-core/og.png"',
    );
    expect(compareHtml).toContain(
      'name="twitter:image" content="https://rajat397.github.io/agentid-core/og.png"',
    );
  });

  it("pins H1/sub/formula strip (cust-formula classes, 4 tokens, once)", () => {
    expect((compareHtml.match(/<h1>/g) ?? []).length).toBe(1);
    expect(compareHtml).toContain("<h1>" + H1 + "</h1>");
    const hero = normalised(section('id="top"', 'id="where-iam-fits"'));
    expect(hero).toContain(H1);
    expect(hero).toContain(SUB);
    expect(hero).toContain("Signed mandate + Routed action → Allow / Deny + receipt");
    expect((section('id="top"', 'id="where-iam-fits').match(/cust-formula-token/g) ?? []).length).toBe(4);
    expect((section('id="top"', 'id="where-iam-fits').match(/cust-formula-strip/g) ?? []).length).toBe(1);
    const raw = section('id="top"', 'id="where-iam-fits"');
    expect(raw.indexOf(H1)).toBeLessThan(raw.indexOf(SUB));
    expect(raw.indexOf(SUB)).toBeLessThan(raw.indexOf("cust-formula-strip"));
  });
});

describe("compare pilot body copy (verbatim spec)", () => {
  it("pins Where IAM fits block verbatim, plain text (no em on 'more meaningful')", () => {
    const raw = compareHtml;
    expect(raw).not.toContain("<em>more meaningful</em>");
    expect(normalised(section('id="where-iam-fits"', 'id="other-options"'))).toContain(WHERE_IAM_FITS);
  });

  it("pins other-options lines verbatim", () => {
    const text = normalised(section('id="other-options"', 'id="matrix"'));
    expect(text).toContain("Policy engine");
    expect(text).toContain(POLICY_ENGINE);
    expect(text).toContain("DIY hooks");
    expect(text).toContain(DIY_HOOKS);
    expect(text).toContain("Doing nothing");
    expect(text).toContain(DOING_NOTHING);
  });

  it("pins matrix header + 8 row labels + all 16 cells verbatim", () => {
    const matrix = section('id="matrix"', 'id="does-not-prove"');
    const head = [...matrix.matchAll(/<th scope="col"[^>]*>([\s\S]*?)<\/th>/g)].map((m) =>
      normalised(m[1] ?? ""),
    );
    expect(head).toEqual(["Capability", "IAM (generic, on its own)", "AgentID (routed paths only)"]);
    const labels = [...matrix.matchAll(/<th scope="row"[^>]*>([\s\S]*?)<\/th>/g)].map((m) =>
      normalised(m[1] ?? ""),
    );
    expect(labels).toEqual(ROW_LABELS);
    const text = normalised(matrix);
    for (const [iam, agentid] of MATRIX_CELLS) {
      expect(text, iam).toContain(iam);
      expect(text, agentid).toContain(agentid);
    }
  });

  it("pins does-not-prove block: unwrapped / receipt≠execution / signer+PQ / partial+owed", () => {
    const text = normalised(section('id="does-not-prove"', 'id="faq"'));
    expect(text).toContain("Unwrapped paths are uncovered");
    expect(text).toContain("outside");
    expect(text).toContain("A receipt is not execution");
    expect(text).toContain("does not prove");
    expect(text).toContain("signer");
    expect(text).toContain("ML-DSA");
    expect(text).toContain("pending");
    expect(text).toContain("never plain valid");
    expect(text).toContain("partial");
    expect(text).toContain("synthetic/local");
    expect(text).toContain("ephemeral-runner proof is owed at pilot");
  });

  it("pins FAQ x4: replace-IAM no, unrouted uncovered, auditor no, pricing unpublished", () => {
    const faq = section('id="faq"', 'id="next"');
    const text = normalised(faq);
    expect(text).toContain("Does AgentID replace IAM?");
    expect(text).toContain("No. IAM establishes who the agent or workload is");
    expect(text).toContain("not routed through the gate");
    expect(text).toContain("They are uncovered");
    expect(text).toContain("Has an independent auditor accepted");
    expect(text).toContain(AUDITOR_FAQ);
    expect(text).toContain("What does it cost?");
    expect(text).toContain(PRICING_FAQ);
    expect(text).toContain("tool class only");
  });
});

describe("compare pilot CTAs, header, footer, guards", () => {
  it("pins CTAs: verify href, discussions href exactly once, no form, no mailto", () => {
    expect(compareHtml).toContain(
      '<a class="btn primary" href="../../customers/#proof">Verify a bundle offline</a>',
    );
    expect((compareHtml.match(/href="https:\/\/github\.com\/rajat397\/agentid-core\/discussions"/g) ?? []).length).toBe(1);
    expect(compareHtml).toContain(">Start a Discussion</a>");
    expect(compareHtml).not.toContain("<form");
    expect(compareHtml).not.toContain("mailto:");
  });

  it("pins header (logo/nav/GitHub) and minimal footer (Technical/Customer/License)", () => {
    const header = compareHtml.slice(
      compareHtml.indexOf('id="site-header"'),
      compareHtml.indexOf('id="top"'),
    );
    expect(header).toContain('<a class="logo" href="../../">agent<em>id</em></a>');
    expect(header).toContain('<a href="../../">Technical</a>');
    expect(header).toContain('<a href="../../customers/">Customers</a>');
    expect(header).toContain('href="https://github.com/rajat397/agentid-core"');
    expect(header).toContain("GitHub ↗");
    const footer = section("<footer", "</body>");
    expect(footer).toContain('<a href="../../">Technical page</a>');
    expect(footer).toContain('<a href="../../customers/">Customer page</a>');
    expect(footer).toContain(
      '<a href="https://github.com/rajat397/agentid-core/blob/main/LICENSE">License</a>',
    );
  });

  it("keeps banned scarcity wording absent and no versions strings", () => {
    const page = normalised(compareHtml).toLowerCase();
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
    expect(compareHtml).not.toContain("/versions/");
    expect(compareHtml).not.toContain("v2 ↗");
  });

  it("pins vite MPA compare input via PLAYGROUND_COMPARE env", () => {
    expect(viteConfigRaw).toContain("PLAYGROUND_COMPARE");
    expect(viteConfigRaw).toContain('"compare/agentid-vs-iam/index.html"');
    expect(viteConfigRaw).toContain("compare:");
  });

  it("pins customers footer Compare link (customers.test.ts untouched per file list)", () => {
    const footer = customersHtml.slice(customersHtml.indexOf("<footer"));
    expect(footer).toContain('<a href="../compare/agentid-vs-iam/">Compare</a>');
    expect((customersHtml.match(/href="\.\.\/compare\/agentid-vs-iam\/"/g) ?? []).length).toBe(1);
  });
});
