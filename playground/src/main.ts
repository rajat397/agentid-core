// Landing v3 FINAL (BUILD-SPEC): journey/adapter handlers and imports
// retired with their DOM surfaces (they remain in the frozen v2 snapshot).
// Retained: header scroll state, copy buttons, mobile-nav close.
export {};

/* ── header scroll state ───────────────────────────────────────── */
const header = document.getElementById("site-header");
const onScroll = () => header?.classList.toggle("scrolled", window.scrollY > 24);
window.addEventListener("scroll", onScroll, { passive: true });
onScroll();

/* ── copyable commands ─────────────────────────────────────────── */
const copyAnnouncer = document.createElement("div");
copyAnnouncer.className = "sr-only";
copyAnnouncer.setAttribute("role", "status");
copyAnnouncer.setAttribute("aria-live", "polite");
copyAnnouncer.setAttribute("aria-atomic", "true");
document.body.append(copyAnnouncer);
const announce = (message: string) => {
  // Clear-then-set so repeat announcements re-fire in live regions.
  copyAnnouncer.textContent = "";
  window.setTimeout(() => {
    copyAnnouncer.textContent = message;
  }, 30);
};
document.querySelectorAll<HTMLButtonElement>("button[data-copy], button[data-copy-source]").forEach((button) => {
  button.addEventListener("click", async () => {
    const sourceId = button.dataset.copySource;
    const value = sourceId
      ? document.getElementById(sourceId)?.textContent ?? ""
      : button.dataset.copy ?? "";
    try {
      await navigator.clipboard.writeText(value);
      button.textContent = "copied ✓";
      button.classList.add("copied");
      announce("Copied to clipboard.");
      const prior = (button as HTMLButtonElement & { _copyTimer?: number })._copyTimer;
      if (prior) window.clearTimeout(prior);
      (button as HTMLButtonElement & { _copyTimer?: number })._copyTimer = window.setTimeout(() => {
        button.textContent = "copy";
        button.classList.remove("copied");
      }, 1200);
    } catch {
      button.textContent = "select";
      announce("Copy failed. Select the command text manually.");
    }
  });
});

/* ── mobile menu closes after choosing a destination ───────────── */
const mobileNav = document.querySelector<HTMLDetailsElement>(".mobile-nav");
mobileNav?.querySelectorAll("a").forEach((link) => {
  link.addEventListener("click", () => { mobileNav.open = false; });
});
