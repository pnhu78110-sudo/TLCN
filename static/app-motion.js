(() => {
  "use strict";

  const reducedMotion = () => window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
  const leave = (destination, source) => {
    if (!destination) return;
    if (reducedMotion()) {
      window.location.assign(destination);
      return;
    }
    if (document.body.classList.contains("motion-leaving")) return;
    source?.classList.add("navigation-pending");
    document.body.classList.add("motion-leaving");
    window.setTimeout(() => window.location.assign(destination), 145);
  };

  window.SentriMotion = { navigate: leave };

  window.addEventListener("pageshow", () => {
    document.body.classList.remove("motion-leaving");
    document.querySelectorAll(".navigation-pending").forEach(item => item.classList.remove("navigation-pending"));
  });

  window.addEventListener("DOMContentLoaded", () => {
    window.requestAnimationFrame(() => document.body.classList.add("motion-ready"));
    document.addEventListener("click", event => {
      if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      const anchor = event.target.closest("a[href]");
      if (!anchor || anchor.target || anchor.hasAttribute("download") || anchor.dataset.noPageTransition !== undefined) return;
      const href = anchor.getAttribute("href");
      if (!href || href.startsWith("#") || /^(mailto:|tel:|javascript:)/i.test(href)) return;
      const destination = new URL(anchor.href, window.location.href);
      if (destination.origin !== window.location.origin ||
          (destination.pathname === window.location.pathname && destination.search === window.location.search)) return;
      event.preventDefault();
      leave(destination.href, anchor);
    });
  });
})();
