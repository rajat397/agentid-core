// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import sourceHtml from "../index.html?raw";

vi.mock("gsap", () => ({ gsap: { fromTo: vi.fn() } }));

// jsdom has no canvas backend; WebGL probing must simply report "unavailable".
Object.defineProperty(HTMLCanvasElement.prototype, "getContext", {
  configurable: true,
  value: () => null,
});

const fixture = {
  mode: "allow",
  outcome: "ALLOWED",
  steps: [
    { id: "principal", actor: "Principal", node: "principal", title: "Step one", detail: "first", artifacts: [{ label: "Request (natural language)", value: { x: 1 } }] },
    { id: "validate", actor: "Validator", node: "validator", title: "Decision", detail: "decision", artifacts: [{ label: "Decision", value: { result: "allow" } }] },
    { id: "audit", actor: "Auditor", node: "audit", title: "Step three", detail: "last", artifacts: [{ label: "Evidence", value: { y: 2 } }] },
  ],
  branch: { title: "Blocked branch", detail: "held at validation", artifacts: [{ label: "Blocked decision", value: { result: "deny" } }] },
};

function installDom(): void {
  const html = sourceHtml.replace(
    /(<script type="application\/json" id="flow-allow-data">)[\s\S]*?(<!-- FLOW_ALLOW_DATA_END -->)/,
    (_m: string, start: string, end: string) => `${start}${JSON.stringify(fixture)}\n${end}`,
  );
  document.open();
  document.write(html);
  document.close();
  Object.defineProperty(window, "matchMedia", {
    configurable: true,
    value: (query: string) => ({
      matches: false, media: query, onchange: null,
      addEventListener: vi.fn(), removeEventListener: vi.fn(),
      addListener: vi.fn(), removeListener: vi.fn(), dispatchEvent: () => false,
    }),
  });
  Object.defineProperty(window, "IntersectionObserver", {
    configurable: true,
    value: class {
      observe = vi.fn();
      disconnect = vi.fn();
      unobserve = vi.fn();
      constructor(_cb: unknown, _opts?: unknown) {}
    },
  });
}

async function loadApp(): Promise<void> {
  vi.resetModules();
  await import("./main");
}

function click(id: string): void {
  const el = document.getElementById(id);
  if (!el) throw new Error(`missing #${id}`);
  (el as HTMLElement).click();
}

beforeEach(() => {
  vi.useFakeTimers();
  installDom();
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("guided journey interactions", () => {
  it("begin starts at step one and announces the user-initiated change", async () => {
    await loadApp();
    click("journey-begin");
    expect(document.getElementById("journey-count")?.textContent).toBe("01 / 03");
    expect(document.getElementById("flow-step-title")?.textContent).toBe("Step one");
    const announcement = document.getElementById("journey-announcement");
    expect(announcement?.textContent).toContain("Step one");
  });

  it("next advances; branch opens at the decision step and return restores it", async () => {
    await loadApp();
    click("journey-begin");
    const branch = document.getElementById("flow-branch") as HTMLButtonElement;
    expect(branch.hidden).toBe(true);
    click("journey-next");
    expect(document.getElementById("flow-step-title")?.textContent).toBe("Decision");
    expect(branch.hidden).toBe(false);
    click("flow-branch");
    expect(document.getElementById("flow-outcome")?.textContent).toBe("NEEDS APPROVAL");
    expect((document.getElementById("flow-return") as HTMLButtonElement).hidden).toBe(false);
    click("flow-return");
    expect(document.getElementById("flow-step-title")?.textContent).toBe("Decision");
  });

  it("autoplay advances the step without rewriting the announcement region", async () => {
    await loadApp();
    click("journey-begin");
    const announcement = document.getElementById("journey-announcement");
    const before = announcement?.textContent;
    vi.advanceTimersByTime(2600);
    expect(document.getElementById("journey-count")?.textContent).toBe("02 / 03");
    expect(announcement?.textContent).toBe(before);
  });

  it("hovering the detail pauses autoplay", async () => {
    await loadApp();
    click("journey-begin");
    const detail = document.querySelector(".flow-detail") as HTMLElement;
    detail.dispatchEvent(new MouseEvent("mouseenter"));
    vi.advanceTimersByTime(5200);
    expect(document.getElementById("journey-count")?.textContent).toBe("01 / 03");
  });

  it("starts the certificate at step zero with its artifact body filled", async () => {
    await loadApp();
    expect(document.getElementById("cert-title")?.textContent).toBe("Request (natural language)");
    expect(document.getElementById("cert-actor")?.textContent).toBe("PRINCIPAL");
    expect((document.getElementById("cert-body")?.textContent ?? "").length).toBeGreaterThan(0);
    expect(document.querySelector(".cert-kicker")?.textContent).toBe("CURRENT ARTIFACT");
    expect(document.querySelector('[data-copy-source="quickstart-code"]')).not.toBeNull();
  });

  it("the denial CTA opens the blocked branch directly", async () => {
    await loadApp();
    const cta = document.getElementById("denial-cta");
    expect(cta).not.toBeNull();
    cta?.click();
    expect(document.getElementById("flow-outcome")?.textContent).toBe("NEEDS APPROVAL");
    expect(document.getElementById("flow-step-title")?.textContent).toBe("Blocked branch");
  });

  it("opening the blocked branch cancels autoplay even after leaving the panel", async () => {
    await loadApp();
    click("journey-begin");
    click("journey-next");
    const detail = document.querySelector(".flow-detail") as HTMLElement;
    detail.dispatchEvent(new MouseEvent("mouseenter"));
    click("flow-branch");
    expect(document.getElementById("flow-outcome")?.textContent).toBe("NEEDS APPROVAL");
    detail.dispatchEvent(new MouseEvent("mouseleave"));
    vi.advanceTimersByTime(7800);
    expect(document.getElementById("flow-outcome")?.textContent).toBe("NEEDS APPROVAL");
    expect(document.getElementById("flow-step-title")?.textContent).toBe("Blocked branch");
  });
});

describe("adapter tabs", () => {
  it("clicking a tab updates the panel and aria state", async () => {
    await loadApp();
    const n8n = document.querySelector<HTMLButtonElement>('[data-adapter="n8n"]');
    expect(n8n).not.toBeNull();
    n8n?.click();
    expect(document.getElementById("adapter-title")?.textContent).toContain("Around your agent: gate calls from one HTTP node");
    expect(n8n?.getAttribute("aria-selected")).toBe("true");
    expect(n8n?.getAttribute("aria-controls")).toBe("adapter-panel");
    const panel = document.getElementById("adapter-panel");
    expect(panel?.getAttribute("role")).toBe("tabpanel");
    expect(panel?.getAttribute("aria-labelledby")).toBe(n8n?.id);
  });

  it("arrow keys move between tabs", async () => {
    await loadApp();
    const first = document.querySelector<HTMLButtonElement>('[data-adapter="mcp"]');
    first?.focus();
    first?.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true }));
    expect(document.activeElement?.getAttribute("data-adapter")).toBe("claude");
    expect(document.querySelector('[data-adapter="claude"]')?.getAttribute("aria-selected")).toBe("true");
  });
});

describe("mobile navigation", () => {
  it("closes the menu after a section link is chosen", async () => {
    await loadApp();
    const menu = document.querySelector<HTMLDetailsElement>(".mobile-nav");
    expect(menu).not.toBeNull();
    if (!menu) return;
    menu.open = true;
    const link = menu.querySelector<HTMLAnchorElement>('a[href="#video"]');
    expect(link).not.toBeNull();
    link?.click();
    expect(menu.open).toBe(false);
  });
});
