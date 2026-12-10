// The top bar's buttons and the sidebar's position. The theme itself is set
// before the page draws, by layout.html's ntoseyeTheme.
(() => {
  const root = document.documentElement;

  // The theme button switches to the other theme, and keeps the choice only
  // while it differs from the system's.
  document.getElementById("theme")?.addEventListener("click", () => {
    const system = matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
    const next = (root.dataset.theme || system) === "dark" ? "light" : "dark";
    ntoseyeTheme(next === system ? null : next);
    try {
      if (next === system) localStorage.removeItem("theme");
      else localStorage.setItem("theme", next);
    } catch (refused) {}
  });

  // On a narrow screen the sidebar is a menu under the top bar.
  const menu = document.getElementById("menu");
  menu?.addEventListener("click", () => {
    const open = document.body.classList.toggle("pages-open");
    menu.setAttribute("aria-expanded", String(open));
  });

  // The sidebar scrolls on its own, and every page is a full load that starts
  // it at the top: bring the page's entry into view. It moves the sidebar
  // alone; scrollIntoView would scroll the page too.
  const nav = document.querySelector(".pages > nav");
  const marked = nav?.querySelectorAll("a.on");
  const entry = marked?.[marked.length - 1];
  if (entry && nav.scrollHeight > nav.clientHeight) {
    const top = entry.getBoundingClientRect().top - nav.getBoundingClientRect().top + nav.scrollTop;
    if (top + entry.offsetHeight > nav.scrollTop + nav.clientHeight) {
      nav.scrollTop = top - (nav.clientHeight - entry.offsetHeight) / 2;
    }
  }
})();
