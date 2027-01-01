// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import sourceHtml from "../index.html?raw";

vi.mock("gsap", () => ({ gsap: { fromTo: vi.fn() } }));

// Repin (2027-01-01, landing v3 FINAL per BUILD-SPEC): journey and adapter
// suites removed with their handlers; copy-button, header-scroll and
// mobile-nav suites retained.

function installDom(): void {
  document.open();
  document.write(sourceHtml);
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

beforeEach(() => {
  vi.useFakeTimers();
  installDom();
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("copy buttons", () => {
  it("copies the hero install block and confirms", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText },
    });
    await loadApp();
    const button = document.querySelector<HTMLButtonElement>('[data-copy-source="hero-install-code"]');
    expect(button).not.toBeNull();
    button?.click();
    await vi.waitFor(() => expect(button?.textContent).toBe("copied ✓"));
    expect(writeText).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(40);
    const announcer = document.querySelector('[aria-live="polite"]');
    expect(announcer?.getAttribute("role")).toBe("status");
    expect(announcer?.textContent).toContain("Copied");
    // Repeat click re-announces (clear-then-set) instead of no-op.
    button?.click();
    await vi.waitFor(() => expect(button?.textContent).toBe("copied ✓"));
    await vi.advanceTimersByTimeAsync(40);
    expect(announcer?.textContent).toContain("Copied");
    const copied = String(writeText.mock.calls[0]?.[0] ?? "");
    expect(copied).toContain("brew install https://github.com/rajat397/agentid-core/releases/download/");
    expect(copied).toContain("agentid quickstart --out ./quickstart");
    expect(button?.classList.contains("copied")).toBe(true);
  });

  it("falls back to select label when clipboard fails", async () => {
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText: vi.fn().mockRejectedValue(new Error("denied")) },
    });
    await loadApp();
    const button = document.querySelector<HTMLButtonElement>('[data-copy-source="try-brew-code"]');
    expect(button).not.toBeNull();
    button?.click();
    await vi.waitFor(() => expect(button?.textContent).toBe("select"));
    await vi.advanceTimersByTimeAsync(40);
    expect(document.querySelector('[aria-live="polite"]')?.textContent).toContain("Copy failed");
  });
});

describe("header scroll state", () => {
  it("toggles scrolled past 24px and back", async () => {
    await loadApp();
    const header = document.getElementById("site-header");
    expect(header).not.toBeNull();
    Object.defineProperty(window, "scrollY", { configurable: true, value: 100 });
    window.dispatchEvent(new Event("scroll"));
    expect(header?.classList.contains("scrolled")).toBe(true);
    Object.defineProperty(window, "scrollY", { configurable: true, value: 0 });
    window.dispatchEvent(new Event("scroll"));
    expect(header?.classList.contains("scrolled")).toBe(false);
  });
});

describe("mobile navigation", () => {
  it("closes the menu after a section link is chosen", async () => {
    await loadApp();
    const menu = document.querySelector<HTMLDetailsElement>(".mobile-nav");
    expect(menu).not.toBeNull();
    if (!menu) return;
    menu.open = true;
    const link = menu.querySelector<HTMLAnchorElement>('a[href="#cage"]');
    expect(link).not.toBeNull();
    link?.click();
    expect(menu.open).toBe(false);
  });
});
