// @vitest-environment jsdom
import { describe, expect, it } from "vitest";
import glossaryHtml from "../glossary/index.html?raw";
import customersHtml from "../customers/index.html?raw";
import techHtml from "../index.html?raw";
import viteConfigRaw from "../vite.config.ts?raw";

// Pins per the glossary brief (competitor-teardown adopt #4a): 12 terms,
// alphabetical, each definition <=30 words with its bound attached, meta
// extracted from the HTML itself, footer links pinned from the raw tech
// and customers sources (same incidental-import pattern as compare.test.ts).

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

function section(from: string, to: string, html: string): string {
  const start = html.indexOf(from);
  const end = html.indexOf(to, start);
  expect(start, from).toBeGreaterThanOrEqual(0);
  expect(end, to).toBeGreaterThan(start);
  return html.slice(start, end);
}

function extractedMeta(html: string): string {
  const m = html.match(/<meta name="description" content="([^"]*)" \/>/);
  expect(m, "meta description tag").not.toBeNull();
  return m?.[1] ?? "";
}

const TITLE = "AgentID glossary — authority broker terms with bounds";
const META_DESC =
  "Authority broker terms with their bounds: scoped mandates, receipts, cage, shadow mode, and what each word does not mean on routed paths only.";
const CANONICAL = "https://rajat397.github.io/agentid-core/glossary/";
const INTRO = "Words this site uses, with their bounds attached.";
const CLOSING =
  "Definitions follow docs/authority-broker/MANIFESTO.md and docs/reference/claims-register.md; bounds follow docs/LIMITATIONS.md.";

const TERMS = [
  "Ambient authority",
  "At-most-once",
  "Authority broker",
  "Brokered credential",
  "Cage",
  "Envelope",
  "Fail-closed default",
  "Mandate (signed envelope)",
  "Offline verification",
  "Receipt",
  "Shadow mode",
  "Tamper-evident",
];

describe("glossary meta + chrome", () => {
  it("pins title, extracted meta (<=160 from the HTML), and canonical", () => {
    expect(glossaryHtml).toContain("<title>" + TITLE + "</title>");
    const extracted = extractedMeta(glossaryHtml);
    expect(extracted).toBe(META_DESC);
    expect(extracted.length).toBeLessThanOrEqual(160);
    expect(glossaryHtml).toContain('name="description" content="' + META_DESC + '"');
    expect(glossaryHtml).toContain('property="og:description" content="' + META_DESC + '"');
    expect(glossaryHtml).toContain('name="twitter:description" content="' + META_DESC + '"');
    expect(glossaryHtml).toContain('property="og:title" content="' + TITLE + '"');
    expect(glossaryHtml).toContain('name="twitter:title" content="' + TITLE + '"');
    expect(glossaryHtml).toContain('<link rel="canonical" href="' + CANONICAL + '" />');
    expect(glossaryHtml).toContain('property="og:url" content="' + CANONICAL + '"');
    expect(glossaryHtml).toContain('name="twitter:url" content="' + CANONICAL + '"');
  });

  it("pins intro line, closing line, and header chrome (logo/nav/GitHub)", () => {
    const text = normalised(glossaryHtml);
    expect(text).toContain(INTRO);
    expect(text).toContain(CLOSING);
    const header = glossaryHtml.slice(
      glossaryHtml.indexOf('id="site-header"'),
      glossaryHtml.indexOf('id="top"'),
    );
    expect(header).toContain('<a class="logo" href="../">agent<em>id</em></a>');
    expect(header).toContain('<a href="../">Technical</a>');
    expect(header).toContain('<a href="../customers/">Customers</a>');
    expect(header).toContain('href="https://github.com/rajat397/agentid-core"');
    expect(header).toContain("GitHub ↗");
  });

  it("pins minimal footer incl Glossary self-link and Compare IAM link", () => {
    const footer = section("<footer", "</body>", glossaryHtml);
    expect(footer).toContain('<a href="../">Technical page</a>');
    expect(footer).toContain('<a href="../customers/">Customer page</a>');
    expect(footer).toContain('<a href="../glossary/">Glossary</a>');
    expect(footer).toContain('<a href="../compare/agentid-vs-iam/">Compare IAM</a>');
    expect(footer).toContain(
      '<a href="https://github.com/rajat397/agentid-core/blob/main/LICENSE">License</a>',
    );
    expect((glossaryHtml.match(/href="\.\.\/glossary\/"/g) ?? []).length).toBe(1);
  });

  it("pins no form, no mailto", () => {
    expect(glossaryHtml).not.toContain("<form");
    expect(glossaryHtml).not.toContain("mailto:");
  });

  it("pins the vite MPA entry behind PLAYGROUND_GLOSSARY", () => {
    expect(viteConfigRaw).toContain("PLAYGROUND_GLOSSARY");
    expect(viteConfigRaw).toContain('"glossary/index.html"');
    expect(viteConfigRaw).toContain("glossary:");
  });
});

describe("glossary terms", () => {
  it("pins exactly 12 term headings, alphabetical, each present once", () => {
    const termsSection = section('id="terms"', "<footer", glossaryHtml);
    const headings = [...termsSection.matchAll(/<h3[^>]*>([\s\S]*?)<\/h3>/g)].map((m) =>
      normalised(m[1] ?? ""),
    );
    expect(headings).toEqual(TERMS);
    expect((termsSection.match(/glossary-term/g) ?? []).length).toBe(12);
    for (const term of TERMS) {
      expect(normalised(glossaryHtml), term).toContain(term);
    }
  });

  it("pins each definition at <=30 words and an Is not line per term", () => {
    const articles = [
      ...glossaryHtml.matchAll(
        /<article class="cust-card glossary-term"[^>]*>([\s\S]*?)<\/article>/g,
      ),
    ];
    expect(articles).toHaveLength(12);
    for (const article of articles) {
      const body = article[1] ?? "";
      const firstPara = body.match(/<p>([\s\S]*?)<\/p>/)?.[1] ?? "";
      const words = normalised(firstPara).split(/\s+/).filter(Boolean);
      expect(words.length, normalised(firstPara)).toBeLessThanOrEqual(30);
      expect(words.length).toBeGreaterThan(0);
      expect(normalised(body)).toContain("Is not:");
    }
    expect((normalised(glossaryHtml).match(/Is not:/g) ?? []).length).toBe(12);
  });

  it("pins bounds phrases inline (routed, partial, signer/PQ, cage, verify modes)", () => {
    const lower = normalised(glossaryHtml).toLowerCase();
    for (const phrase of [
      "routed paths only",
      "routed-only",
      "at-most-once",
      "not exactly-once",
      "tamper-evident",
      "binding remains partial",
      "status-list revocation is partial",
      "signer-down",
      "ml-dsa",
      "never plain valid",
      "synthetic/local",
      "unverified",
      "self-consistent",
      "per-call by default",
      "session reuse",
      "not production-safe enforcement",
    ]) {
      expect(lower, phrase).toContain(phrase);
    }
  });

  it("keeps the absolute-protection token only inside its negation (not tamper-proof)", () => {
    const lower = normalised(glossaryHtml).toLowerCase();
    expect(lower).toContain("not tamper-proof");
    const hits = [...lower.matchAll(/tamper-proof/g)]; // every hit must read not tamper-proof
    expect(hits.length).toBeGreaterThanOrEqual(1);
    for (const hit of hits) {
      const at = hit.index ?? 0;
      expect(lower.slice(at - 4, at)).toBe("not ");
    }
  });
});

describe("glossary footer links from tech + customers pages", () => {
  it("pins exactly one Glossary footer link on the technical page", () => {
    const footer = section("<footer", "</body>", techHtml);
    expect(footer).toContain('<a href="glossary/">Glossary</a>');
    expect((techHtml.match(/href="glossary\/"/g) ?? []).length).toBe(1);
  });

  it("pins exactly one Glossary footer link on the customers page", () => {
    const footer = section("<footer", "</body>", customersHtml);
    expect(footer).toContain('<a href="../glossary/">Glossary</a>');
    expect((customersHtml.match(/href="\.\.\/glossary\/"/g) ?? []).length).toBe(1);
  });
});
