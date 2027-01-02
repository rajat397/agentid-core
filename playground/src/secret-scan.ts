// Browser-only heuristic secret scan for agent config text.
// All processing is local to this page: pasted text is scanned in memory
// and never sent anywhere. Findings are credential-shaped strings,
// labelled "looks like ...", with a masked preview (first 4 + last 2
// characters of the match) — the full match is never rendered.

export interface SecretFinding {
  type: string;
  line: number;
  preview: string;
  label: string;
}

export const ENVELOPE_HREF = "../../customers/#envelope";

export const SAMPLE_TEXT = [
  "# Synthetic example — every value below is fake.",
  "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
  "GITHUB_TOKEN=ghp_FAKE1234567890abcdefghij",
  "OPENAI_API_KEY=sk-proj-FAKE1234567890abcdefghij",
  "-----BEGIN PRIVATE KEY-----",
  "Authorization: Bearer FAKEbearer1234567890",
  "api_key = fake-generic-value-123456",
  "DATABASE_URL=postgres://fakeuser:fake-pass-123@db.example.invalid/app",
].join("\n");

const EMPTY_RESULTS_TEXT =
  "Paste config text, then choose Scan. Nothing is uploaded — the scan runs entirely in this page.";
const NO_FINDINGS_TEXT =
  "No credential-shaped strings found. A clean result is not proof no secret is present.";

export function maskPreview(value: string): string {
  if (value.length <= 6) return "…";
  return `${value.slice(0, 4)}…${value.slice(-2)}`;
}

interface PatternSpec {
  type: string;
  label: string;
  priority: number;
  regex: RegExp;
}

interface Candidate {
  type: string;
  label: string;
  priority: number;
  start: number;
  end: number;
  preview: string;
}

function lineAt(text: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index; i += 1) {
    if (text.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

export function detectSecrets(text: string): SecretFinding[] {
  if (text.length === 0) return [];

  // Fresh regex objects per call so global lastIndex state never leaks
  // between scans. Specific shapes take priority over the generic
  // assignment heuristic when spans overlap.
  const patterns: PatternSpec[] = [
    {
      type: "aws-access-key",
      label: "looks like an AWS access key",
      priority: 0,
      regex: /AKIA[0-9A-Z]{16}/g,
    },
    {
      type: "github-token",
      label: "looks like a GitHub token",
      priority: 1,
      regex: /(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})/g,
    },
    {
      type: "openai-style-key",
      label: "looks like an OpenAI-style API key",
      priority: 2,
      regex: /sk-(?:proj-)?[A-Za-z0-9_-]{20,}/g,
    },
    {
      type: "private-key-block",
      label: "looks like a private key block",
      priority: 3,
      regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g,
    },
    {
      type: "bearer-token",
      label: "looks like a bearer token",
      priority: 4,
      regex: /Authorization:\s*Bearer\s+\S{10,}/gi,
    },
    {
      type: "connection-string",
      label: "looks like a connection string with credentials",
      priority: 5,
      regex: /(?:postgres|mysql|mongodb|redis):\/\/[^/\s:]+:[^@\s]+@/gi,
    },
    {
      type: "generic-credential-assignment",
      label: "looks like a generic credential assignment (heuristic)",
      priority: 6,
      // Optional quote before the colon covers JSON ("password": "...");
      // compound keys (client_secret, auth_token) via the [_-]? groups.
      regex: /\b(?:api[_-]?key|client[_-]?secret|auth[_-]?token|secret|token|password|passwd)\s*["']?\s*[:=]\s*["']?[^\s"']{8,}/gi,
    },
  ];

  const candidates: Candidate[] = [];
  for (const pattern of patterns) {
    for (const match of text.matchAll(pattern.regex)) {
      const value = match[0];
      const start = match.index;
      candidates.push({
        type: pattern.type,
        label: pattern.label,
        priority: pattern.priority,
        start,
        end: start + value.length,
        // Connection strings: never preview user/password chars — scheme only.
        preview:
          pattern.type === "connection-string"
            ? `${value.split("://")[0]}://•••@`
            : maskPreview(value),
      });
    }
  }

  candidates.sort(
    (a, b) =>
      a.priority - b.priority || a.start - b.start || b.end - b.start - (a.end - a.start),
  );

  const accepted: Candidate[] = [];
  for (const candidate of candidates) {
    const overlaps = accepted.some(
      (other) => candidate.start < other.end && other.start < candidate.end,
    );
    if (!overlaps) accepted.push(candidate);
  }

  accepted.sort((a, b) => a.start - b.start);
  return accepted.map((candidate) => ({
    type: candidate.type,
    line: lineAt(text, candidate.start),
    preview: candidate.preview,
    label: candidate.label,
  }));
}

function renderEmpty(results: HTMLElement): void {
  const empty = document.createElement("p");
  empty.className = "scan-empty";
  empty.textContent = EMPTY_RESULTS_TEXT;
  results.replaceChildren(empty);
}

function renderFindings(results: HTMLElement, findings: SecretFinding[]): void {
  results.replaceChildren();

  if (findings.length === 0) {
    const empty = document.createElement("p");
    empty.className = "scan-empty";
    empty.textContent = NO_FINDINGS_TEXT;
    results.append(empty);
    return;
  }

  const summary = document.createElement("p");
  summary.className = "scan-summary";
  summary.textContent =
    findings.length === 1
      ? "1 credential-shaped string found — a shape, not a verdict. Confirm it."
      : `${findings.length} credential-shaped strings found — shapes, not verdicts. Confirm each one.`;
  results.append(summary);

  const list = document.createElement("ul");
  list.className = "scan-list";
  for (const finding of findings) {
    const item = document.createElement("li");
    item.className = "scan-finding";

    const label = document.createElement("span");
    label.className = "scan-finding-label";
    label.textContent = finding.label;

    const meta = document.createElement("span");
    meta.className = "scan-finding-meta";
    meta.textContent = `Line ${finding.line}`;

    const preview = document.createElement("code");
    preview.className = "scan-preview";
    preview.textContent = finding.preview;

    const remediation = document.createElement("p");
    remediation.className = "scan-remediation";
    remediation.append(
      "Rotate it, move it out of agent-readable files, and have the broker present a scoped credential downstream only. ",
    );
    const link = document.createElement("a");
    link.href = ENVELOPE_HREF;
    link.textContent = "See the envelope";
    remediation.append(link);

    item.append(label, meta, preview, remediation);
    list.append(item);
  }
  results.append(list);
}

export function initSecretScan(doc: Document = document): void {
  const input = doc.getElementById("scan-input") as HTMLTextAreaElement | null;
  const run = doc.getElementById("scan-run") as HTMLButtonElement | null;
  const clear = doc.getElementById("scan-clear") as HTMLButtonElement | null;
  const sample = doc.getElementById("scan-sample") as HTMLButtonElement | null;
  const results = doc.getElementById("scan-results");
  if (!input || !run || !clear || !sample || !results) return;
  if (input.dataset.scanWired === "1") return;
  input.dataset.scanWired = "1";

  renderEmpty(results);

  run.addEventListener("click", () => {
    renderFindings(results, detectSecrets(input.value));
  });

  clear.addEventListener("click", () => {
    input.value = "";
    renderEmpty(results);
    input.focus();
  });

  sample.addEventListener("click", () => {
    input.value = SAMPLE_TEXT;
    renderEmpty(results);
  });
}

initSecretScan();
