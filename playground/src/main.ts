import { gsap } from "gsap";
import type { JourneyScene } from "./journey3d";
import {
  branchStepIndex, escapeHtml, shouldInit3d, supportsWebGL,
  type Step, type Branch, type Journey,
} from "./journey-model";

function loadJourney(): Journey | null {
  const raw = document.getElementById("flow-allow-data")?.textContent?.replace(/<!--.*?-->/g, "") ?? "";
  try {
    return JSON.parse(raw) as Journey;
  } catch {
    return null;
  }
}

const journey = loadJourney();
const steps = journey?.steps ?? [];
const branchAt = branchStepIndex(journey);
const sequenceEl = document.getElementById("flow-sequence");
const progressEl = document.getElementById("journey-progress");
const countEl = document.getElementById("journey-count");
const outcomeEl = document.getElementById("flow-outcome");
const actorEl = document.getElementById("flow-actor");
const titleEl = document.getElementById("flow-step-title");
const detailEl = document.getElementById("flow-step-detail");
const artifactLabelEl = document.getElementById("flow-artifact-label");
const artifactEl = document.getElementById("flow-step-artifact");
const branchBtn = document.getElementById("flow-branch") as HTMLButtonElement | null;
const returnBtn = document.getElementById("flow-return") as HTMLButtonElement | null;
const beginBtn = document.getElementById("journey-begin") as HTMLButtonElement | null;
const backBtn = document.getElementById("journey-back") as HTMLButtonElement | null;
const nextBtn = document.getElementById("journey-next") as HTMLButtonElement | null;
const replayBtn = document.getElementById("journey-replay") as HTMLButtonElement | null;
const pauseBtn = document.getElementById("journey-pause") as HTMLButtonElement | null;
const mount3d = document.getElementById("journey-3d");
const certCard = document.getElementById("cert-card");
const certTitle = document.getElementById("cert-title");
const certActor = document.getElementById("cert-actor");
const certBody = document.getElementById("cert-body");
let scene: JourneyScene | null = null;
let current = -1;
let branchOpen = false;
let autoTimer: number | null = null;
let started = false;
let pausedByInteraction = false;
let userControl = false;

const announcementEl = document.getElementById("journey-announcement");
const detailPanel = document.querySelector<HTMLElement>(".flow-detail");

function announce(message: string): void {
  if (announcementEl) announcementEl.textContent = message;
}
const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

function pretty(value: unknown): string {
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

function summaryFor(step: Step | Branch): string {
  const first = step.artifacts[0];
  return first ? pretty(first.value).slice(0, 1400) : step.detail;
}

async function init3d(): Promise<void> {
  if (!mount3d || steps.length === 0) return;
  try {
    const { JourneyScene: Scene } = await import("./journey3d");
    scene = new Scene(mount3d, steps.map((s) => ({
      id: s.id, actor: s.actor, title: s.title, summary: summaryFor(s),
    })));
    scene.init();
    document.body.classList.add("has-3d");
  } catch {
    mount3d.style.display = "none";
    document.body.classList.remove("has-3d");
  }
}

/** Defer the heavy chunk until the scene is actually near the viewport. */
function schedule3d(): void {
  if (!mount3d || steps.length === 0) return;
  const width = window.innerWidth;
  if (width <= 980 || reduced) return;
  if (!shouldInit3d({ width, reducedMotion: reduced, webgl: supportsWebGL(() => document.createElement("canvas")) })) return;
  if (typeof IntersectionObserver === "undefined") {
    void init3d();
    return;
  }
  const observer = new IntersectionObserver((entries) => {
    if (entries.some((entry) => entry.isIntersecting)) {
      observer.disconnect();
      void init3d();
    }
  }, { rootMargin: "200px" });
  observer.observe(document.getElementById("flow") ?? mount3d);
}

function renderSequence(): void {
  if (!sequenceEl) return;
  sequenceEl.innerHTML = steps.map((step, i) => `
    <button type="button" class="sequence-step" data-step="${i}">
      <span class="seq-actor mono">${escapeHtml(step.actor)}</span>
      <span class="seq-track"><span class="seq-node"></span><span class="seq-line"></span></span>
      <span class="seq-body"><span class="seq-title">${escapeHtml(step.title)}</span><span class="seq-detail">${escapeHtml(step.detail)}</span></span>
      <span class="seq-index mono">${String(i + 1).padStart(2, "0")}</span>
    </button>`).join("");
  sequenceEl.querySelectorAll<HTMLButtonElement>(".sequence-step").forEach((row) => {
    row.addEventListener("click", () => {
      takeControl();
      branchOpen = false;
      setStep(Number(row.dataset.step), true);
    });
  });
}

function renderProgress(): void {
  if (!progressEl) return;
  progressEl.innerHTML = steps.map((_, i) => `<span class="progress-dot" data-dot="${i}"></span>`).join("");
}

function certSummary(value: unknown): string {
  const priority = ["id", "subject", "issuer", "actor", "audience", "body", "delegation_id",
    "envelope", "decision", "constraints", "signature", "additional_signatures", "digest",
    "sha256", "hash", "kid", "alg", "status", "expires_at", "trace_id"];
  const abbreviate = (input: unknown): unknown => {
    if (typeof input === "string") {
      return input.length > 72 ? `${input.slice(0, 24)}…${input.slice(-10)}` : input;
    }
    if (Array.isArray(input)) return input.map(abbreviate);
    if (input && typeof input === "object") {
      return Object.fromEntries(Object.entries(input as Record<string, unknown>)
        .map(([k, v]) => [k, abbreviate(v)]));
    }
    return input;
  };
  const clone = abbreviate(value) as Record<string, unknown>;
  const ordered: Record<string, unknown> = {};
  priority.forEach((key) => { if (key in clone) ordered[key] = clone[key]; });
  Object.keys(clone).forEach((key) => { if (!(key in ordered)) ordered[key] = clone[key]; });
  return pretty(ordered).slice(0, 1600);
}

function updateCertificate(step: Step | Branch, actor?: string): void {
  const artifact = step.artifacts[0];
  if (!artifact) return;
  if (certTitle) certTitle.textContent = artifact.label;
  if (certActor) certActor.textContent = (actor ?? (step as Step).actor ?? "artifact").toUpperCase();
  if (certBody) certBody.textContent = certSummary(artifact.value);
  if (certCard && !reduced) {
    gsap.fromTo(certCard,
      { opacity: 0, rotateY: -14, x: 18 },
      { opacity: 1, rotateY: 0, x: 0, duration: 0.7, ease: "power2.out" });
  }
}

function showArtifact(index: number, animate = true): void {
  const source = branchOpen ? journey?.branch : steps[current];
  const artifact = source?.artifacts[index];
  if (!artifact) return;
  if (artifactLabelEl) artifactLabelEl.textContent = artifact.label;
  if (artifactEl) artifactEl.textContent = pretty(artifact.value);
  if (animate && !reduced && artifactEl) {
    gsap.fromTo(artifactEl, { opacity: 0, y: 8 }, { opacity: 1, y: 0, duration: 0.4 });
  }
}

function setStep(index: number, userInitiated = false): void {
  if (index < 0 || index >= steps.length) return;
  const step = steps[index];
  if (!step) return;
  branchOpen = false;
  current = index;
  if (outcomeEl) {
    outcomeEl.textContent = journey?.outcome ?? "ALLOWED";
    outcomeEl.className = `fd-outcome mono ${(journey?.outcome ?? "").toLowerCase()}`;
  }
  if (actorEl) actorEl.textContent = step.actor.toUpperCase();
  if (titleEl) titleEl.textContent = step.title;
  if (detailEl) detailEl.textContent = step.detail;
  showArtifact(0, false);
  updateCertificate(step);
  if (countEl) countEl.textContent = `${String(index + 1).padStart(2, "0")} / ${String(steps.length).padStart(2, "0")}`;
  sequenceEl?.querySelectorAll<HTMLElement>(".sequence-step").forEach((row, i) => {
    row.classList.toggle("active", i === index);
    row.classList.toggle("done", i < index);
  });
  progressEl?.querySelectorAll<HTMLElement>(".progress-dot").forEach((dot, i) => {
    dot.classList.toggle("active", i === index);
    dot.classList.toggle("done", i < index);
  });
  if (branchBtn) branchBtn.hidden = branchAt < 0 || index !== branchAt;
  if (returnBtn) returnBtn.hidden = true;
  if (backBtn) backBtn.disabled = index === 0;
  if (nextBtn) nextBtn.disabled = index === steps.length - 1;
  if (beginBtn) beginBtn.hidden = true;
  if (replayBtn) replayBtn.disabled = false;
  if (userInitiated) announce(`${step.title}. ${step.detail}`);
  updatePauseButton();
  scene?.setStep(index);
  if (!reduced) {
    gsap.fromTo([titleEl, detailEl].filter(Boolean),
      { opacity: 0, y: 10 }, { opacity: 1, y: 0, duration: 0.5, stagger: 0.07 });
  }
}

function openBranch(): void {
  if (!journey?.branch) return;
  branchOpen = true;
  if (outcomeEl) {
    outcomeEl.textContent = "NEEDS APPROVAL";
    outcomeEl.className = "fd-outcome mono blocked";
  }
  if (actorEl) actorEl.textContent = "REVIEWER QUEUE";
  if (titleEl) titleEl.textContent = journey.branch.title;
  if (detailEl) detailEl.textContent = journey.branch.detail;
  showArtifact(0, false);
  if (journey) updateCertificate(journey.branch, "Approval workflow");
  announce(`${journey.branch.title}. ${journey.branch.detail}`);
  if (branchBtn) branchBtn.hidden = true;
  if (returnBtn) returnBtn.hidden = false;
}

function stopAuto(): void {
  if (autoTimer !== null) {
    window.clearInterval(autoTimer);
    autoTimer = null;
  }
}

function updatePauseButton(): void {
  if (!pauseBtn) return;
  if (reduced) {
    pauseBtn.hidden = true;
    return;
  }
  pauseBtn.hidden = false;
  const atEnd = current >= steps.length - 1;
  pauseBtn.disabled = !started || atEnd;
  pauseBtn.textContent = autoTimer === null ? "Resume" : "Pause";
}

function startAuto(): void {
  if (reduced || started === false || current >= steps.length - 1) return;
  stopAuto();
  pausedByInteraction = false;
  userControl = false;
  autoTimer = window.setInterval(() => {
    if (current >= steps.length - 1) {
      stopAuto();
      updatePauseButton();
      return;
    }
    // Autoplay must not rewrite the polite live region.
    setStep(current + 1);
  }, 2600);
  updatePauseButton();
}

function pauseForInteraction(): void {
  if (autoTimer === null) return;
  stopAuto();
  pausedByInteraction = true;
  updatePauseButton();
}

function resumeAfterInteraction(): void {
  if (!pausedByInteraction || userControl) return;
  pausedByInteraction = false;
  startAuto();
}

function takeControl(): void {
  userControl = true;
  pausedByInteraction = false;
  stopAuto();
  updatePauseButton();
}

function begin(): void {
  if (steps.length === 0) return;
  started = true;
  document.body.classList.add("journey-started");
  setStep(0, true);
  startAuto();
}

schedule3d();
renderSequence();
renderProgress();
if (steps[0]) updateCertificate(steps[0]);
beginBtn?.addEventListener("click", begin);
backBtn?.addEventListener("click", () => { takeControl(); setStep(Math.max(0, current - 1), true); });
nextBtn?.addEventListener("click", () => { takeControl(); setStep(Math.min(steps.length - 1, current + 1), true); });
replayBtn?.addEventListener("click", () => { stopAuto(); setStep(0, true); startAuto(); });
branchBtn?.addEventListener("click", () => { takeControl(); openBranch(); });
pauseBtn?.addEventListener("click", () => {
  if (autoTimer !== null) {
    takeControl();
    return;
  }
  startAuto();
});
returnBtn?.addEventListener("click", () => { takeControl(); setStep(Math.max(0, current), true); });

const denialCta = document.getElementById("denial-cta");
denialCta?.addEventListener("click", () => {
  if (!started) begin();
  if (branchAt < 0) return;
  takeControl();
  setStep(branchAt, true);
  openBranch();
});

detailPanel?.addEventListener("mouseenter", pauseForInteraction);
detailPanel?.addEventListener("mouseleave", resumeAfterInteraction);
detailPanel?.addEventListener("focusin", pauseForInteraction);
detailPanel?.addEventListener("focusout", (event) => {
  if (!detailPanel.contains((event as FocusEvent).relatedTarget as Node | null)) resumeAfterInteraction();
});

/* ── terminal reveal on scroll ─────────────────────────────────── */
const demoPre = document.getElementById("demo-capture");
if (demoPre) {
  const lines = demoPre.textContent?.split("\n") ?? [];
  demoPre.innerHTML = lines.map((l) => `<div class="line">${escapeHtml(l) || "&nbsp;"}</div>`).join("");
  const io = new IntersectionObserver((entries) => {
    for (const e of entries) {
      if (e.isIntersecting) {
        demoPre.querySelectorAll<HTMLElement>(".line").forEach((line, i) => {
          window.setTimeout(() => line.classList.add("on"), i * 18);
        });
        io.disconnect();
      }
    }
  }, { threshold: 0.05 });
  io.observe(demoPre);
}

/* ── header scroll state ───────────────────────────────────────── */
const header = document.getElementById("site-header");
const onScroll = () => header?.classList.toggle("scrolled", window.scrollY > 24);
window.addEventListener("scroll", onScroll, { passive: true });
onScroll();

/* ── copyable commands ─────────────────────────────────────────── */
document.querySelectorAll<HTMLButtonElement>("button[data-copy], button[data-copy-source]").forEach((button) => {
  button.addEventListener("click", async () => {
    const sourceId = button.dataset.copySource;
    const value = sourceId
      ? document.getElementById(sourceId)?.textContent ?? ""
      : button.dataset.copy ?? "";
    try {
      await navigator.clipboard.writeText(value);
      button.textContent = "copied";
      button.classList.add("copied");
      window.setTimeout(() => {
        button.textContent = "copy";
        button.classList.remove("copied");
      }, 1400);
    } catch {
      button.textContent = "select";
    }
  });
});

/* ── adapter setup tabs ────────────────────────────────────────── */
type AdapterSetup = { kicker: string; title: string; note: string; lang: string; code: string; doc: string };
const docsRoot = "https://github.com/rajat397/agentid-core/blob/main/docs/reference/";
const adapterSetups: Record<string, AdapterSetup> = {
  mcp: {
    kicker: "SETUP · MCP",
    title: "Broker this agent's MCP tools through one gate",
    note: "The wrapper holds downstream credentials. Authority fields come from operator config, never from tool arguments. Denied calls return JSON-RPC -32000 with a receipt id.",
    lang: "bash",
    code: `# From the repo root
go build -o agentid ./cmd/agentid

# Wrap an existing stdio MCP server
./agentid wrap --config agentid.json -- <your-mcp-server-command>`,
    doc: `${docsRoot}mcp-transport-adapter.md`,
  },
  claude: {
    kicker: "SETUP · CLAUDE CODE",
    title: "Gate this agent's tool calls before they run",
    note: "One seam around the agent, enforced by policy — today the delegation + profile + mappings, target one mandate pack. The matcher must be the real tool name Claude Code uses (mcp__<server>__<tool> for MCP tools); allowed calls return no decision so normal permissions continue.",
    lang: "json",
    code: `# Build once, then add this to .claude/settings.json
go build -o agentid ./cmd/agentid

{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "mcp__ads__purchase_ad_credit",
        "hooks": [
          {
            "type": "command",
            "command": "/absolute/path/to/agentid",
            "args": ["claude-hook", "--config", "/absolute/path/agentid.json"]
          }
        ]
      }
    ]
  }
}`,
    doc: `${docsRoot}claude-code-hook.md`,
  },
  langchain: {
    kicker: "SETUP · LANGCHAIN / LANGGRAPH",
    title: "Add one middleware entry around your agent",
    note: "The thin Python adapter posts tool_name and tool_input to the local Go service and fails closed on any error, timeout or unexpected response.",
    lang: "python",
    code: `# Start the decision service once
go run ./cmd/agentid hook-serve --config agentid.json --addr 127.0.0.1:8092

from agentid_langchain import AgentIDMiddleware

agent = create_agent(
    model=...,
    tools=...,
    middleware=[AgentIDMiddleware("http://127.0.0.1:8092")],
)

# Run from the repo root with the adapter importable
# PYTHONPATH=adapters/langchain python your_agent.py`,
    doc: `${docsRoot}langchain-adapter.md`,
  },
  adk: {
    kicker: "SETUP · GOOGLE ADK",
    title: "Attach one before-tool callback around your agent",
    note: "The callback has the exact ADK signature (tool, args, tool_context). It returns None on allow and a truthy denial dict that short-circuits execution.",
    lang: "python",
    code: `# Start the decision service once
go run ./cmd/agentid hook-serve --config agentid.json --addr 127.0.0.1:8092

from agentid_adk import AgentIDBeforeToolCallback

agent = LlmAgent(
    name="agent",
    model=...,
    tools=...,
    before_tool_callback=AgentIDBeforeToolCallback("http://127.0.0.1:8092"),
)

# PYTHONPATH=adapters/adk python your_agent.py`,
    doc: `${docsRoot}adk-adapter.md`,
  },
  crewai: {
    kicker: "SETUP · CREWAI",
    title: "Register one PRE_TOOL_CALL hook around your crew",
    note: "An allow returns None. A denial raises HookAborted with the receipt id, so execution cannot continue even when other exceptions are swallowed.",
    lang: "python",
    code: `# Start the decision service once
go run ./cmd/agentid hook-serve --config agentid.json --addr 127.0.0.1:8092

from crewai.hooks import on, InterceptionPoint
from agentid_crewai import AgentIDPreToolHook

@on(InterceptionPoint.PRE_TOOL_CALL)
def agentid_gate(ctx):
    return AgentIDPreToolHook("http://127.0.0.1:8092")(ctx)

# PYTHONPATH=adapters/crewai python your_agent.py`,
    doc: `${docsRoot}crewai-adapter.md`,
  },
  sk: {
    kicker: "SETUP · SEMANTIC KERNEL",
    title: "Install one invocation filter around your kernel agent",
    note: "The filter calls next(context) only on allow. On deny it sets context.result to a reason carrying the receipt and approval ids and never invokes the function.",
    lang: "python",
    code: `# Start the decision service once
go run ./cmd/agentid hook-serve --config agentid.json --addr 127.0.0.1:8092

from semantic_kernel.filters import FilterTypes
from agentid_sk import agentid_filter

@kernel.filter(FilterTypes.FUNCTION_INVOCATION)
async def agentid_gate(context, next):
    await agentid_filter("http://127.0.0.1:8092")(context, next)

# PYTHONPATH=adapters/sk python your_agent.py`,
    doc: `${docsRoot}sk-autogen-adapter.md`,
  },
  autogen: {
    kicker: "SETUP · AUTOGEN CORE",
    title: "Add one runtime handler around your agent runtime",
    note: "The handler raises ToolException on denial and returns the message unchanged on allow. This is the Core-level seam; no AgentChat equivalent is claimed.",
    lang: "python",
    code: `# Start the decision service once
go run ./cmd/agentid hook-serve --config agentid.json --addr 127.0.0.1:8092

from autogen_core import SingleThreadedAgentRuntime
from agentid_autogen import AgentIDInterventionHandler

runtime = SingleThreadedAgentRuntime(
    intervention_handlers=[
        AgentIDInterventionHandler("http://127.0.0.1:8092")
    ]
)

# PYTHONPATH=adapters/autogen python your_agent.py`,
    doc: `${docsRoot}sk-autogen-adapter.md`,
  },
  openai: {
    kicker: "SETUP · OPENAI AGENTS SDK",
    title: "Attach one pre-execution gate around your tools",
    note: "RunHooks are observational and cannot block. The blocking seam is tool_input_guardrail; the tool body does not change.",
    lang: "python",
    code: `# Start the decision service once
go run ./cmd/agentid hook-serve --config agentid.json --addr 127.0.0.1:8092

from agentid_openai import attach_guardrail

attach_guardrail(purchase_tool, "http://127.0.0.1:8092")

# Or at definition time:
# @tool(tool_input_guardrails=[agentid_tool_guardrail("http://127.0.0.1:8092")])
# PYTHONPATH=adapters/openai python your_agent.py`,
    doc: `${docsRoot}openai-adapter.md`,
  },
  n8n: {
    kicker: "SETUP · N8N",
    title: "Generate one gate sub-workflow for this agent's tools",
    note: "The IF true output goes to the real tool. The IF false output ends at Stop And Error, so a denied call never reaches the tool. The workflow carries no credentials.",
    lang: "python",
    code: `# Start the decision service once
go run ./cmd/agentid hook-serve --config agentid.json --addr 127.0.0.1:8092

import json
from agentid_n8n import build_workflow

print(json.dumps(build_workflow("http://127.0.0.1:8092", "purchase")))

# Import the JSON into n8n, publish it, connect IF true to the real tool,
# then attach with "Call n8n Workflow Tool".
# PYTHONPATH=adapters/n8n python make_gate.py`,
    doc: `${docsRoot}n8n-adapter.md`,
  },
};

const adapterDoc = document.getElementById("adapter-doc") as HTMLAnchorElement | null;
const adapterKicker = document.getElementById("adapter-kicker");
const adapterTitle = document.getElementById("adapter-title");
const adapterNote = document.getElementById("adapter-note");
const adapterLang = document.getElementById("adapter-lang");
const adapterCode = document.getElementById("adapter-code");

function selectAdapter(id: string, focus = false): void {
  const setup = adapterSetups[id];
  if (!setup) return;
  const tabs = document.querySelectorAll<HTMLButtonElement>(".adapter-pills button[data-adapter]");
  tabs.forEach((button) => {
    const active = button.dataset.adapter === id;
    button.classList.toggle("active", active);
    button.setAttribute("aria-selected", String(active));
    button.tabIndex = active ? 0 : -1;
    if (active && focus) button.focus();
  });
  const activeTab = Array.from(tabs).find((button) => button.dataset.adapter === id);
  const panel = document.getElementById("adapter-panel");
  if (activeTab && panel) panel.setAttribute("aria-labelledby", activeTab.id);
  if (adapterKicker) adapterKicker.textContent = setup.kicker;
  if (adapterTitle) adapterTitle.textContent = setup.title;
  if (adapterNote) adapterNote.textContent = setup.note;
  if (adapterLang) adapterLang.textContent = setup.lang;
  if (adapterCode) adapterCode.textContent = setup.code;
  if (adapterDoc) adapterDoc.href = setup.doc;
}

const adapterTabs = document.querySelectorAll<HTMLButtonElement>(".adapter-pills button[data-adapter]");
adapterTabs.forEach((button, i) => {
  button.addEventListener("click", () => selectAdapter(button.dataset.adapter ?? "mcp"));
  button.addEventListener("keydown", (event) => {
    const keys = ["ArrowRight", "ArrowLeft", "Home", "End"];
    if (!keys.includes(event.key)) return;
    event.preventDefault();
    const last = adapterTabs.length - 1;
    const nextIndex = event.key === "Home" ? 0
      : event.key === "End" ? last
      : event.key === "ArrowRight" ? (i + 1) % adapterTabs.length
      : (i - 1 + adapterTabs.length) % adapterTabs.length;
    const next = adapterTabs[nextIndex];
    if (next?.dataset.adapter) selectAdapter(next.dataset.adapter, true);
  });
});
selectAdapter("mcp");
