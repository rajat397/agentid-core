// @vitest-environment jsdom
import { describe, expect, it, vi } from "vitest";
import { detectSecrets, maskPreview, SAMPLE_TEXT } from "./secret-scan";
import toolHtml from "../tools/secret-scan/index.html?raw";
import customersHtml from "../customers/index.html?raw";
import viteConfigRaw from "../vite.config.ts?raw";
import scanSource from "./secret-scan.ts?raw";

// Detector units use clearly fake, doc-example-shaped values only.
// UI suites install the tool HTML (mirroring main.test.ts) and then
// dynamically import the tool module so its init runs against that DOM.

const AWS_EXAMPLE = "AKIAIOSFODNN7EXAMPLE";
const GHP_EXAMPLE = "ghp_FAKE1234567890abcdefghij";
const GHPAT_EXAMPLE = "github_pat_FAKE1234567890_abcdefghij";
const OPENAI_EXAMPLE = "sk-proj-FAKE1234567890abcdefghij";
const OPENAI_PLAIN_EXAMPLE = "sk-FAKE1234567890abcdefghij1234";
const PRIVATE_HEADER = "-----BEGIN RSA PRIVATE KEY-----";
const BEARER_LINE = "Authorization: Bearer FAKEbearer1234567890";
const BEARER_TOKEN = "FAKEbearer1234567890";
const GENERIC_LINE = 'password = "fake-password-value-123"';
const GENERIC_VALUE = "fake-password-value-123";
const CONN_LINE = "postgres://fakeuser:fake-pass-123@db.example.invalid/app";
const CONN_PASSWORD = "fake-pass-123";

describe("detectSecrets patterns (synthetic values)", () => {
  it("flags an AWS access key shape, masked", () => {
    const findings = detectSecrets(`key ${AWS_EXAMPLE} end`);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.type).toBe("aws-access-key");
    expect(findings[0]?.label).toBe("looks like an AWS access key");
    expect(findings[0]?.line).toBe(1);
    expect(findings[0]?.preview).toBe("AKIA…LE");
    expect(findings[0]?.preview).not.toContain(AWS_EXAMPLE);
  });

  it("flags GitHub ghp_ and github_pat_ token shapes, masked", () => {
    const ghp = detectSecrets(GHP_EXAMPLE);
    expect(ghp).toHaveLength(1);
    expect(ghp[0]?.type).toBe("github-token");
    expect(ghp[0]?.label).toBe("looks like a GitHub token");
    expect(ghp[0]?.preview).toBe("ghp_…ij");
    expect(ghp[0]?.preview).not.toContain(GHP_EXAMPLE);

    const pat = detectSecrets(GHPAT_EXAMPLE);
    expect(pat).toHaveLength(1);
    expect(pat[0]?.type).toBe("github-token");
    expect(pat[0]?.preview).toBe("gith…ij");
    expect(pat[0]?.preview).not.toContain(GHPAT_EXAMPLE);
  });

  it("flags OpenAI-style sk- and sk-proj- key shapes, masked", () => {
    const proj = detectSecrets(OPENAI_EXAMPLE);
    expect(proj).toHaveLength(1);
    expect(proj[0]?.type).toBe("openai-style-key");
    expect(proj[0]?.label).toBe("looks like an OpenAI-style API key");
    expect(proj[0]?.preview).toBe("sk-p…ij");
    expect(proj[0]?.preview).not.toContain(OPENAI_EXAMPLE);

    const plain = detectSecrets(OPENAI_PLAIN_EXAMPLE);
    expect(plain).toHaveLength(1);
    expect(plain[0]?.type).toBe("openai-style-key");
    expect(plain[0]?.preview).not.toContain(OPENAI_PLAIN_EXAMPLE);
  });

  it("flags a private key block header, masked", () => {
    const findings = detectSecrets(PRIVATE_HEADER);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.type).toBe("private-key-block");
    expect(findings[0]?.label).toBe("looks like a private key block");
    expect(findings[0]?.preview).toBe("----…--");
    expect(findings[0]?.preview).not.toContain(PRIVATE_HEADER);

    const bare = detectSecrets("-----BEGIN PRIVATE KEY-----");
    expect(bare).toHaveLength(1);
    expect(bare[0]?.type).toBe("private-key-block");
  });

  it("flags a bearer token, masked (token never echoed in full)", () => {
    const findings = detectSecrets(BEARER_LINE);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.type).toBe("bearer-token");
    expect(findings[0]?.label).toBe("looks like a bearer token");
    expect(findings[0]?.preview).toBe("Auth…90");
    expect(findings[0]?.preview).not.toContain(BEARER_TOKEN);
    expect(findings[0]?.preview).not.toContain(BEARER_LINE);
  });

  it("flags a generic credential assignment (heuristic), masked", () => {
    const findings = detectSecrets(GENERIC_LINE);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.type).toBe("generic-credential-assignment");
    expect(findings[0]?.label).toContain("generic credential assignment (heuristic)");
    expect(findings[0]?.preview).toBe("pass…23");
    expect(findings[0]?.preview).not.toContain(GENERIC_VALUE);
  });

  it("flags a connection string with credentials, masked", () => {
    const findings = detectSecrets(CONN_LINE);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.type).toBe("connection-string");
    expect(findings[0]?.label).toBe("looks like a connection string with credentials");
    expect(findings[0]?.preview).toBe("postgres://•••@");
    expect(findings[0]?.preview).not.toContain(CONN_PASSWORD);
    expect(findings[0]?.preview).not.toContain(CONN_LINE);
  });
});

describe("detectSecrets masking, dedupe, lines, empty", () => {
  it("maskPreview keeps first 4 + last 2 and never the full value", () => {
    expect(maskPreview("AKIAIOSFODNN7EXAMPLE")).toBe("AKIA…LE");
    expect(maskPreview("short")).toBe("…");
    for (const value of [AWS_EXAMPLE, GHP_EXAMPLE, OPENAI_EXAMPLE]) {
      expect(maskPreview(value)).not.toContain(value);
    }
  });

  it("specific pattern wins over generic on the same span", () => {
    const gh = detectSecrets(`api_key = ${GHP_EXAMPLE}`);
    expect(gh).toHaveLength(1);
    expect(gh[0]?.type).toBe("github-token");

    const conn = detectSecrets(`password=${CONN_LINE}`);
    expect(conn).toHaveLength(1);
    expect(conn[0]?.type).toBe("connection-string");
  });

  it("reports 1-indexed line numbers and returns findings in text order", () => {
    const text = [
      "# comment only",
      "",
      `aws = ${AWS_EXAMPLE}`,
      GENERIC_LINE,
    ].join("\n");
    const findings = detectSecrets(text);
    expect(findings.map((f) => [f.type, f.line])).toEqual([
      ["aws-access-key", 3],
      ["generic-credential-assignment", 4],
    ]);
  });

  it("returns [] for empty and secret-free input", () => {
    expect(detectSecrets("")).toEqual([]);
    expect(detectSecrets("  \nhello world\nnothing here\n")).toEqual([]);
  });
});

describe("secret-scan source stays local", () => {
  it("tool source contains no network upload calls", () => {
    expect(scanSource).not.toContain("fetch(");
    expect(scanSource).not.toContain("XMLHttpRequest");
    expect(scanSource).not.toContain("sendBeacon");
  });

  it("remediation points at the customers envelope section", () => {
    expect(scanSource).toContain("../../customers/#envelope");
  });
});

describe("secret-scan page chrome pins", () => {
  it("pins title, canonical, header copy, controls, and tool-only script", () => {
    expect(toolHtml).toContain("<title>Secret scan for agent config — nothing uploaded</title>");
    expect(toolHtml).toContain(
      '<link rel="canonical" href="https://rajat397.github.io/agentid-core/tools/secret-scan/" />',
    );
    expect(toolHtml).toContain(
      "Heuristic scan in your browser. Nothing is uploaded. A clean result is not proof no secret is present.",
    );
    expect(toolHtml).toContain("Findings are shapes, not verdicts — confirm each one.");
    expect(toolHtml).toContain('id="scan-input"');
    expect(toolHtml).toContain('id="scan-run"');
    expect(toolHtml).toContain('id="scan-clear"');
    expect(toolHtml).toContain('id="scan-sample"');
    expect(toolHtml).toContain("Load a synthetic example");
    expect(toolHtml).toContain("/src/secret-scan.ts");
    expect(toolHtml).not.toContain("/src/main.ts");
  });

  it("pins the customers footer tools link exactly once", () => {
    const footer = customersHtml.slice(customersHtml.indexOf("<footer"));
    expect(footer).toContain('<a href="../tools/secret-scan/">Secret scan</a>');
    expect((footer.match(/href="\.\.\/tools\/secret-scan\/"/g) ?? []).length).toBe(1);
    expect((customersHtml.match(/href="\.\.\/tools\/secret-scan\/"/g) ?? []).length).toBe(1);
  });

  it("pins the vite MPA entry behind PLAYGROUND_TOOL_SCAN", () => {
    expect(viteConfigRaw).toContain("PLAYGROUND_TOOL_SCAN");
    expect(viteConfigRaw).toContain("tools/secret-scan/index.html");
    expect(viteConfigRaw).toContain("secretScan");
  });
});

function installToolDom(): void {
  document.open();
  document.write(toolHtml);
  document.close();
}

async function loadTool(): Promise<void> {
  vi.resetModules();
  await import("./secret-scan");
}

describe("secret-scan UI (jsdom)", () => {
  it("scan renders findings with line, masked preview, and remediation link; clear empties", async () => {
    installToolDom();
    await loadTool();
    const input = document.getElementById("scan-input") as HTMLTextAreaElement | null;
    const run = document.getElementById("scan-run") as HTMLButtonElement | null;
    const clear = document.getElementById("scan-clear") as HTMLButtonElement | null;
    const results = document.getElementById("scan-results");
    expect(input).not.toBeNull();
    expect(run).not.toBeNull();
    expect(clear).not.toBeNull();
    expect(results).not.toBeNull();
    if (!input || !run || !clear || !results) return;

    input.value = `# paste\naws = ${AWS_EXAMPLE}`;
    run.click();

    expect(results.textContent).toContain("looks like an AWS access key");
    expect(results.textContent).toContain("Line 2");
    expect(results.textContent).toContain("AKIA…LE");
    expect(results.textContent).not.toContain(AWS_EXAMPLE);
    expect(results.textContent).toContain("Rotate it");
    const link = results.querySelector<HTMLAnchorElement>('a[href="../../customers/#envelope"]');
    expect(link).not.toBeNull();

    clear.click();
    expect(input.value).toBe("");
    expect(results.textContent).not.toContain("AKIA…LE");
    expect(results.textContent).toContain("Paste config text");
  });

  it("scan with no shaped strings shows the no-findings empty state", async () => {
    installToolDom();
    await loadTool();
    const input = document.getElementById("scan-input") as HTMLTextAreaElement | null;
    const run = document.getElementById("scan-run") as HTMLButtonElement | null;
    const results = document.getElementById("scan-results");
    expect(input).not.toBeNull();
    expect(run).not.toBeNull();
    if (!input || !run || !results) return;

    input.value = "nothing secret-shaped in this text";
    run.click();
    expect(results.textContent).toContain("No credential-shaped strings found");
    expect(results.textContent).toContain("not proof no secret is present");
  });

  it("sample button loads the labelled synthetic example and scans to 7 shapes", async () => {
    installToolDom();
    await loadTool();
    const input = document.getElementById("scan-input") as HTMLTextAreaElement | null;
    const sample = document.getElementById("scan-sample") as HTMLButtonElement | null;
    const run = document.getElementById("scan-run") as HTMLButtonElement | null;
    const results = document.getElementById("scan-results");
    expect(input).not.toBeNull();
    expect(sample).not.toBeNull();
    if (!input || !sample || !run || !results) return;

    sample.click();
    expect(input.value).toContain("Synthetic example");
    expect(input.value).toContain(AWS_EXAMPLE);
    expect(SAMPLE_TEXT).toContain("every value below is fake");

    run.click();
    const items = results.querySelectorAll(".scan-finding");
    expect(items.length).toBe(7);
    expect(results.textContent).toContain("looks like an AWS access key");
    expect(results.textContent).toContain("looks like a GitHub token");
    expect(results.textContent).toContain("looks like an OpenAI-style API key");
    expect(results.textContent).toContain("looks like a private key block");
    expect(results.textContent).toContain("looks like a bearer token");
    expect(results.textContent).toContain("generic credential assignment (heuristic)");
    expect(results.textContent).toContain("looks like a connection string with credentials");
    expect(results.textContent).not.toContain(GHP_EXAMPLE);
    expect(results.textContent).not.toContain(OPENAI_EXAMPLE);
  });
});

describe("detectSecrets boundaries (reviewer P2/P3 fixes)", () => {
  it("finds JSON-quoted and compound-key generic assignments", () => {
    const text = [
      '"password": "hunter2hunter2"',
      "client_secret=abcd1234efgh",
      "auth_token: zxcvbnm12345",
    ].join("\n");
    const found = detectSecrets(text);
    expect(found.map((f) => f.type)).toEqual([
      "generic-credential-assignment",
      "generic-credential-assignment",
      "generic-credential-assignment",
    ]);
    expect(found.map((f) => f.line)).toEqual([1, 2, 3]);
  });

  it("masks connection-string credentials fully (no user/password chars)", () => {
    const found = detectSecrets("redis://admin:s3cr3tpass@host");
    expect(found).toHaveLength(1);
    expect(found[0]?.preview).toBe("redis://•••@");
    expect(found[0]?.preview).not.toContain("s3cr3t");
    expect(found[0]?.preview).not.toContain("admin");
  });

  it("8-char generic secret previews at most the last 2 value chars", () => {
    const found = detectSecrets("token=Ab3!xY9z");
    expect(found).toHaveLength(1);
    // Match starts with the keyword, so first4 are keyword chars; only
    // the final 2 chars of the whole match (value tail) are revealed.
    expect(found[0]?.preview.endsWith("9z")).toBe(true);
    expect(found[0]?.preview).not.toContain("Ab3");
  });
});
