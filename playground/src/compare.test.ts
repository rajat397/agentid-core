// @vitest-environment jsdom
import { describe, expect, it } from "vitest";
import compareHtml from "../compare/agentid-vs-iam/index.html?raw";
import policyHtml from "../compare/agentid-vs-policy-engines/index.html?raw";
import diyHtml from "../compare/agentid-vs-diy-hooks/index.html?raw";
import vaultsHtml from "../compare/agentid-vs-vaults/index.html?raw";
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

function section(from: string, to?: string, html: string = compareHtml): string {
  const start = html.indexOf(from);
  const end = to ? html.indexOf(to, start) : html.length;
  expect(start, from).toBeGreaterThanOrEqual(0);
  return html.slice(start, end);
}

function extractedMeta(html: string): string {
  const m = html.match(/<meta name="description" content="([^"]*)" \/>/);
  expect(m, "meta description tag").not.toBeNull();
  return m?.[1] ?? "";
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

// --- Compare factory pages 2-4 (SPECS.md verbatim) ---
const STD_PER_CALL =
  "Every routed consequential agent action provably authorised in enforce mode, or blocked before it executes";
const STD_CUSTODY =
  "Routed/brokered only: on allow, a scoped short-lived credential is presented downstream, never a standing token in the agent";
const STD_APPROVAL =
  "Routed path: approval bound to action envelope/schema digest where implemented; binding partial";
const STD_RECEIPTS =
  "Routed: offline-verifiable evidence bundles; signer-down may lose/unsigned the signed receipt; ML-DSA leg pending where declared, never plain valid";
const STD_REVOCATION = "Expiry structural; status-list revocation partial";
const STD_DEPLOYMENT =
  "Gate/wrapper on the routed MCP path; Apache-2.0 reference implementation; no hosted control plane claimed";
const RECEIPT_NOT_EXECUTION =
  "A receipt is not execution. Offline-verifiable evidence records the gate's decision; it does not prove the downstream action ran or succeeded. When the signer is down, a signed receipt may be lost or unsigned; a pending ML-DSA leg is never plain valid.";

type FactoryPage = {
  slug: string;
  html: string;
  title: string;
  meta: string;
  h1: string;
  sub: string;
  whereId: string;
  whereHeading: string;
  whereText: string;
  altHeader: string;
  rows: Array<[string, string, string]>;
  doesNotProve: string[];
  faqQ1: string;
  faqQ1A: string;
  faqQ2A: string;
};

const FACTORY_SLUGS = [
  "agentid-vs-iam",
  "agentid-vs-policy-engines",
  "agentid-vs-diy-hooks",
  "agentid-vs-vaults",
];
const SIBLING_LABELS: Record<string, string> = {
  "agentid-vs-iam": "AgentID vs IAM",
  "agentid-vs-policy-engines": "AgentID vs policy engines",
  "agentid-vs-diy-hooks": "AgentID vs DIY hooks",
  "agentid-vs-vaults": "AgentID vs vaults",
};

const FACTORY_PAGES: FactoryPage[] = [
  {
    slug: "agentid-vs-policy-engines",
    html: policyHtml,
    title: "AgentID vs policy engines — decide, broker, receipt",
    meta: "Keep expressive policy. On routed calls, a signed mandate decides allow, deny, or approval, brokers downstream, and leaves offline-verifiable evidence.",
    h1: "Policy engines decide; AgentID also brokers and receipts.",
    sub: "Keep expressive policy where it is strong. On routed calls, a signed mandate decides allow, deny, or approval, brokers downstream, and leaves offline-verifiable evidence.",
    whereId: "where-policy-engines-fits",
    whereHeading: "Where policy engines fit",
    whereText:
      "Mature declarative policy, testable decisions. On its own: policy without custody, exact-action binding, and offline receipt is advice. Policy engines are the decision input — expressive, testable rules for a caller to apply. AgentID does not replace that work: on routed calls it adds custody, exact-action approval binding where implemented, and an offline-verifiable receipt around the decision. Two questions apply: can the agent reach the effect without passing the decision point? Can a third party verify without trusting the operator?",
    altHeader: "Policy engines (generic, on its own)",
    rows: [
      ["Policy authoring & evaluation", "Mature declarative policy, often Rego-style; expressive rules with unit-style decision testing", "Signed files/fragments compiled to a bundle; authoring remains fragmented across delegation, profile, and tool mappings"],
      ["Per-call enforcement", "Returns allow/deny from policy; exact routed tool-call effect depends on the caller wiring it in", STD_PER_CALL],
      ["Credential custody", "On its own holds no downstream credential; caller still presents whatever credential it has", STD_CUSTODY],
      ["Approval binding", "Approval, where offered, attaches to policy/request context, not necessarily the exact action envelope", STD_APPROVAL],
      ["Offline receipts", "Decision logs retained in the calling system; third-party offline verification is not inherent", STD_RECEIPTS],
      ["Cage/process", "Not a process-confinement layer on its own", "Linux cage where deployed; synthetic/local evidence, ephemeral-runner proof owed at pilot"],
      ["Revocation truth", "Policy change going forward; already-issued access governed elsewhere", STD_REVOCATION],
      ["Deployment", "Decision service/library integrated beside the agent stack", STD_DEPLOYMENT],
    ],
    doesNotProve: [
      "Unwrapped paths are uncovered. Calls that do not pass the gate are outside this page's claims — routed paths only.",
      "Mandate authoring is fragmented. Signed files/fragments compile to a bundle, but authoring remains fragmented across delegation, profile, and tool mappings; this page does not claim a mature declarative policy language or Rego-style testing.",
      RECEIPT_NOT_EXECUTION,
      "Approval and revocation are partial; cage proof is synthetic/local. Approval binding is partial where implemented and status-list revocation is partial (expiry is structural); cage evidence is synthetic/local on Linux and the ephemeral-runner proof is owed at pilot.",
    ],
    faqQ1: "Does AgentID replace policy engines?",
    faqQ1A:
      "No. Keep expressive policy where it is strong; AgentID bounds routed actions against a signed mandate, brokers downstream, and leaves evidence. Mandate authoring is signed files/fragments and remains fragmented — it is not claimed as a mature declarative policy language.",
    faqQ2A:
      "They are uncovered. Claims on this page cover routed paths only; a path that never passes the decision point leaves no receipt.",
  },
  {
    slug: "agentid-vs-diy-hooks",
    html: diyHtml,
    title: "AgentID vs DIY hooks — block fast, bound outside",
    meta: "Hooks block mapped tools fast. On routed calls, an outside-agent gate decides allow, deny, or approval and leaves offline-verifiable evidence.",
    h1: "DIY hooks block fast; AgentID bounds from outside.",
    sub: "Fastest, harness-native start. On routed calls, an outside-agent gate decides allow, deny, or approval and leaves offline-verifiable evidence.",
    whereId: "where-diy-hooks-fits",
    whereHeading: "Where DIY hooks fit",
    whereText:
      "Fastest, harness-native, blocks mapped tools. An in-agent gate shares the authority it bounds; unrecognized/unrouted paths remain outside its claim. AgentID does not remove that option: where a call is routed through the gate, the decision point sits outside the agent, can broker downstream, and can leave offline-verifiable evidence. Two questions apply: can the agent reach the effect without passing the decision point? Can a third party verify without trusting the operator?",
    altHeader: "DIY hooks (generic, on its own)",
    rows: [
      ["Trust domain", "Typically in-agent: hook runs with the agent's authority; bypass depends on how the harness wires it", "Routed paths only: outside-agent gate/wrapper decides before downstream call; unrouted paths excluded"],
      ["Per-call enforcement", "Blocks mapped tools in shadow or enforce, where the harness invokes the hook", STD_PER_CALL],
      ["Credential custody", "Hook checks the call; it does not, on its own, hold and present the downstream credential", STD_CUSTODY],
      ["Approval binding", "Approval prompt where the harness offers one; exact-envelope binding depends on wiring and state", STD_APPROVAL],
      ["Offline receipts", "Harness/hook logs retained in-system; portable offline verification is not inherent to the hook", STD_RECEIPTS],
      ["Cage/process", "Hook alone is not process confinement", "Linux cage where deployed, inside the routed boundary; synthetic/local evidence, ephemeral-runner proof owed"],
      ["Revocation truth", "Hook teardown removes the check; coverage depends on harness/config wiring for each tool path", STD_REVOCATION],
      ["Deployment", "Hook configuration inside the harness/agent process", STD_DEPLOYMENT],
    ],
    doesNotProve: [
      "Unwrapped, unrecognized, and unrouted paths are uncovered. DIY hooks cover mapped tools where invoked; AgentID claims cover routed calls only — a path that never passes the decision point leaves no receipt.",
      "Outside-agent is routed-path scope, not harness proof. This page does not prove a given harness cannot reach an effect around the gate; unrouted paths remain outside the claim.",
      RECEIPT_NOT_EXECUTION,
      "Approval and revocation are partial; cage proof is synthetic/local. Approval binding is partial where implemented and status-list revocation is partial (expiry is structural); cage evidence is synthetic/local on Linux and the ephemeral-runner proof is owed at pilot.",
    ],
    faqQ1: "Does AgentID replace DIY hooks?",
    faqQ1A:
      "No. DIY hooks are the fastest harness-native check for mapped tools. AgentID is for routed calls where the decision point must sit outside the agent, broker downstream, and leave offline-verifiable evidence. The outside-agent claim covers routed paths only.",
    faqQ2A:
      "They are uncovered. Hook claims cover mapped tools where the harness invokes them; AgentID claims cover routed paths only. A path that never passes a decision point leaves no receipt.",
  },
  {
    slug: "agentid-vs-vaults",
    html: vaultsHtml,
    title: "AgentID vs vaults — guard secrets, broker their use",
    meta: "Vaults guard secrets and rotation. On routed calls, AgentID brokers scoped presentation downstream instead of handing over a standing bearer token.",
    h1: "Vaults guard secrets; AgentID brokers their routed use.",
    sub: "Keep dedicated secret storage and rotation. On routed calls, a signed mandate decides allow, deny, or approval and brokers presentation downstream.",
    whereId: "where-vaults-fits",
    whereHeading: "Where vaults fit",
    whereText:
      "Dedicated secret storage, access control, and rotation lifecycle for credentials. Handing a fetched secret to the agent re-creates the bearer token unless a broker presents it only on the routed path. A vault is the credential store and lifecycle owner. AgentID does not replace it: on routed calls, the broker presents scoped authority downstream instead of handing the fetched secret to the agent as a standing bearer token. Two questions apply: can the agent reach the effect without passing the decision point? Can a third party verify without trusting the operator?",
    altHeader: "Vaults (generic, on its own)",
    rows: [
      ["Credential custody", "Stores and controls access to secrets; a fetched secret handed to the agent becomes its bearer credential", "Routed/brokered only: downstream credential stays outside agent; on allow, scoped short-lived credential presented downstream, never handed over"],
      ["Secret lifecycle", "Dedicated storage, access control, and rotation lifecycle for credentials", "No key-ownership or rotation provisioning claimed; broker resolves configured providers on routed paths, leases expire/reissue where configured"],
      ["Per-call enforcement", "Vault access decision governs secret retrieval; it does not decide this exact routed tool call", STD_PER_CALL],
      ["Approval binding", "Access/rotation approval attaches to a secret-access request, not the exact routed action", STD_APPROVAL],
      ["Offline receipts", "Vault audit logs retained in-system; offline third-party verification of routed decisions is not inherent", STD_RECEIPTS],
      ["Cage/process", "Not a process-confinement layer", "Linux cage where deployed; synthetic/local evidence, ephemeral-runner proof owed at pilot"],
      ["Revocation truth", "Secret-access revocation disables future fetches; copies already handed to the agent remain bearer tokens", STD_REVOCATION],
      ["Deployment", "Secret store behind the agent stack; the agent fetches and presents credentials", STD_DEPLOYMENT],
    ],
    doesNotProve: [
      "Unwrapped paths are uncovered. Calls that do not pass the gate are outside this page's claims — routed paths only.",
      "Handing over a secret re-creates the bearer token. This page does not prove that vault rotation or access revocation reaches copies already fetched by the agent; brokered presentation is claimed only on routed paths.",
      RECEIPT_NOT_EXECUTION,
      "Approval and revocation are partial; cage proof is synthetic/local. Approval binding is partial where implemented, status-list revocation is partial (expiry is structural), and cage evidence is synthetic/local on Linux with ephemeral-runner proof is owed at pilot. AgentID does not claim key-ownership or rotation provisioning.",
    ],
    faqQ1: "Does AgentID replace vaults?",
    faqQ1A:
      "No. Vaults provide dedicated secret storage, access control, and rotation lifecycle. AgentID does not replace that store; on routed calls it brokers presentation downstream so the agent is not handed a standing bearer secret. Key-ownership and rotation provisioning are not claimed for AgentID.",
    faqQ2A:
      "They are uncovered. A secret fetched outside the routed broker path is outside this page's claims; routed paths only are covered, and a path that never passes the decision point leaves no receipt.",
  },
];

for (const page of FACTORY_PAGES) {
  describe(`compare factory ${page.slug}`, () => {
    const canonical = `https://rajat397.github.io/agentid-core/compare/${page.slug}/`;

    it("pins title, extracted meta (≤160 from HTML), canonical, og/twitter", () => {
      expect(page.html).toContain("<title>" + page.title + "</title>");
      const extracted = extractedMeta(page.html);
      expect(extracted).toBe(page.meta);
      expect(extracted.length).toBeLessThanOrEqual(160);
      expect(page.html).toContain('property="og:title" content="' + page.title + '"');
      expect(page.html).toContain('name="twitter:title" content="' + page.title + '"');
      expect(page.html).toContain('property="og:description" content="' + page.meta + '"');
      expect(page.html).toContain('name="twitter:description" content="' + page.meta + '"');
      expect(page.html).toContain('<link rel="canonical" href="' + canonical + '" />');
      expect(page.html).toContain('property="og:url" content="' + canonical + '"');
      expect(page.html).toContain('name="twitter:url" content="' + canonical + '"');
      expect(page.html).toContain('property="og:image" content="https://rajat397.github.io/agentid-core/og.png"');
      expect(page.html).toContain('name="twitter:image" content="https://rajat397.github.io/agentid-core/og.png"');
      expect(page.html).toContain('<meta name="theme-color" content="#121A1F" />');
    });

    it("pins H1/sub/formula strip (≤9-word H1, 4 tokens once)", () => {
      expect(page.h1.split(/\s+/).length).toBeLessThanOrEqual(9);
      expect((page.html.match(/<h1>/g) ?? []).length).toBe(1);
      expect(page.html).toContain("<h1>" + page.h1 + "</h1>");
      const hero = normalised(section('id="top"', 'id="' + page.whereId + '"', page.html));
      expect(hero).toContain(page.h1);
      expect(hero).toContain(page.sub);
      expect(hero).toContain("Signed mandate + Routed action → Allow / Deny + receipt");
      expect((section('id="top"', 'id="' + page.whereId + '"', page.html).match(/cust-formula-token/g) ?? []).length).toBe(4);
      expect((section('id="top"', 'id="' + page.whereId + '"', page.html).match(/cust-formula-strip/g) ?? []).length).toBe(1);
    });

    it("pins Where-it-fits block verbatim", () => {
      const raw = section('id="' + page.whereId + '"', 'id="matrix"', page.html);
      expect(raw).toContain('id="' + page.whereId + '"');
      expect(normalised(raw)).toContain(page.whereHeading);
      expect(normalised(raw)).toContain(page.whereText);
    });

    it("pins matrix header + row labels + all cells verbatim (cells ≤18 words in spec data)", () => {
      const matrix = section('id="matrix"', 'id="does-not-prove"', page.html);
      const head = [...matrix.matchAll(/<th scope="col"[^>]*>([\s\S]*?)<\/th>/g)].map((m) => normalised(m[1] ?? ""));
      expect(head).toEqual(["Capability", page.altHeader, "AgentID (routed paths only)"]);
      const labels = [...matrix.matchAll(/<th scope="row"[^>]*>([\s\S]*?)<\/th>/g)].map((m) => normalised(m[1] ?? ""));
      expect(labels).toEqual(page.rows.map((r) => r[0]));
      const text = normalised(matrix);
      for (const [label, alt, agentid] of page.rows) {
        expect(text, label).toContain(label);
        expect(alt.split(/\s+/).length, alt).toBeLessThanOrEqual(18);
        expect(agentid.split(/\s+/).length, agentid).toBeLessThanOrEqual(18);
        expect(text, alt).toContain(alt);
        expect(text, agentid).toContain(agentid);
      }
    });

    it("pins does-not-prove bullets verbatim under frozen heading", () => {
      const text = normalised(section('id="does-not-prove"', 'id="faq"', page.html));
      expect(text).toContain("What this page does not prove");
      for (const bullet of page.doesNotProve) {
        expect(text, bullet).toContain(bullet);
      }
    });

    it("pins FAQ x4: Q1 replace-no, Q2 uncovered, auditor-no, pricing-unpublished", () => {
      const text = normalised(section('id="faq"', 'id="next"', page.html));
      expect(text).toContain(page.faqQ1);
      expect(text).toContain(page.faqQ1A);
      expect(text).toContain("What about calls that are not routed through the gate?");
      expect(text).toContain(page.faqQ2A);
      expect(text).toContain("Has an independent auditor accepted AgentID?");
      expect(text).toContain(AUDITOR_FAQ);
      expect(text).toContain("What does it cost?");
      expect(text).toContain(PRICING_FAQ);
    });

    it("pins CTAs: verify href, discussions href exactly once, no form, no mailto", () => {
      expect(page.html).toContain('<a class="btn primary" href="../../customers/#proof">Verify a bundle offline</a>');
      expect((page.html.match(/href="https:\/\/github\.com\/rajat397\/agentid-core\/discussions"/g) ?? []).length).toBe(1);
      expect(page.html).toContain(">Start a Discussion</a>");
      expect(page.html).toContain("Discussions are public: name the tool class only — no secrets or payloads.");
      expect(page.html).not.toContain("<form");
      expect(page.html).not.toContain("mailto:");
    });

    it("pins header and footer incl sibling links to the other 3 compare pages", () => {
      const header = page.html.slice(page.html.indexOf('id="site-header"'), page.html.indexOf('id="top"'));
      expect(header).toContain('<a class="logo" href="../../">agent<em>id</em></a>');
      expect(header).toContain('<a href="../../">Technical</a>');
      expect(header).toContain('<a href="../../customers/">Customers</a>');
      expect(header).toContain('href="https://github.com/rajat397/agentid-core"');
      const footer = section("<footer", "</body>", page.html);
      expect(footer).toContain('<a href="../../">Technical page</a>');
      expect(footer).toContain('<a href="../../customers/">Customer page</a>');
      expect(footer).toContain('<a href="https://github.com/rajat397/agentid-core/blob/main/LICENSE">License</a>');
      for (const slug of FACTORY_SLUGS) {
        const href = `../${slug}/`;
        const label = `<a href="${href}">${SIBLING_LABELS[slug]}</a>`;
        if (slug === page.slug) {
          expect(footer, slug).not.toContain(`href="${href}"`);
        } else {
          expect(footer, slug).toContain(label);
          expect((footer.match(new RegExp(`href="\\.\\./${slug}/"`, "g")) ?? []).length).toBe(1);
        }
      }
    });
  });
}

describe("compare factory cross-page pins", () => {
  it("pins pilot footer sibling links to the 3 factory pages (no self-link)", () => {
    const footer = section("<footer", "</body>", compareHtml);
    for (const slug of FACTORY_SLUGS.slice(1)) {
      expect(footer, slug).toContain(`<a href="../${slug}/">${SIBLING_LABELS[slug]}</a>`);
      expect((footer.match(new RegExp(`href="\\.\\./${slug}/"`, "g")) ?? []).length).toBe(1);
    }
    expect(footer).not.toContain('href="../agentid-vs-iam/"');
  });

  it("pins vite MPA factory inputs via env overrides", () => {
    expect(viteConfigRaw).toContain("PLAYGROUND_COMPARE_POLICY");
    expect(viteConfigRaw).toContain('"compare/agentid-vs-policy-engines/index.html"');
    expect(viteConfigRaw).toContain("comparePolicy:");
    expect(viteConfigRaw).toContain("PLAYGROUND_COMPARE_DIY");
    expect(viteConfigRaw).toContain('"compare/agentid-vs-diy-hooks/index.html"');
    expect(viteConfigRaw).toContain("compareDiy:");
    expect(viteConfigRaw).toContain("PLAYGROUND_COMPARE_VAULTS");
    expect(viteConfigRaw).toContain('"compare/agentid-vs-vaults/index.html"');
    expect(viteConfigRaw).toContain("compareVaults:");
  });
});
