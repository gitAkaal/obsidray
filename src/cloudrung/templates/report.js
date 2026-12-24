"use strict";
(() => {
  const $ = (selector) => document.querySelector(selector);
  const root = document.documentElement;

  // Browsers may refuse storage for a local file; the report must still work then.
  const store = {
    get(key) {
      try { return localStorage.getItem(key); } catch { return null; }
    },
    set(key, value) {
      try { localStorage.setItem(key, value); } catch { /* the choice lasts until the page closes */ }
    },
  };

  const themeButton = $("#theme");
  const setTheme = (theme) => {
    root.dataset.theme = theme;
    themeButton.textContent = theme === "dark" ? "Light mode" : "Dark mode";
  };
  setTheme(store.get("cloudrung:theme")
    ?? (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"));
  themeButton.hidden = false;
  themeButton.addEventListener("click", () => {
    setTheme(root.dataset.theme === "dark" ? "light" : "dark");
    store.set("cloudrung:theme", root.dataset.theme);
  });

  const tip = $("#tip");
  const showTip = (lines, x, y) => {
    tip.firstElementChild.textContent = lines[0];
    tip.lastElementChild.textContent = lines[1];
    tip.hidden = false;
    const below = y + 16 + tip.offsetHeight < innerHeight;
    tip.style.left = `${Math.max(8, Math.min(x + 12, innerWidth - tip.offsetWidth - 8))}px`;
    tip.style.top = `${below ? y + 16 : y - tip.offsetHeight - 12}px`;
  };
  const hideTip = () => { tip.hidden = true; };
  let onScroll = hideTip; // tabbing to a mark can scroll the page: its tip then follows it
  document.querySelectorAll(".mark").forEach((mark) => {
    const title = mark.querySelector("title");
    const lines = title.textContent.split("\n");
    title.remove(); // else the browser shows its own tooltip too
    mark.setAttribute("role", "img");
    mark.setAttribute("aria-label", lines.join(", "));
    mark.setAttribute("tabindex", "0");
    mark.addEventListener("pointermove", (event) => showTip(lines, event.clientX, event.clientY));
    mark.addEventListener("pointerleave", hideTip);
    mark.addEventListener("focus", () => {
      onScroll = () => {
        const box = mark.getBoundingClientRect();
        showTip(lines, box.left + box.width / 2, box.bottom - 12);
      };
      onScroll();
    });
    mark.addEventListener("blur", () => {
      onScroll = hideTip;
      hideTip();
    });
  });
  addEventListener("scroll", () => onScroll(), { capture: true, passive: true });

  let closedDetails = [];
  addEventListener("beforeprint", () => {
    closedDetails = [...document.querySelectorAll("details:not([open])")];
    closedDetails.forEach((details) => { details.open = true; });
  });
  addEventListener("afterprint", () => {
    closedDetails.forEach((details) => { details.open = false; });
  });

  const form = $("#filters");
  if (!form) return;
  const list = $("#cards");
  const cards = [...list.children];
  const searchText = new Map(cards.map((card) => [card, card.textContent.toLowerCase()]));
  const storeKey = (card) => `cloudrung:${JSON.stringify([document.body.dataset.org, card.dataset.key])}`;
  const severities = ["critical", "high", "medium", "low", "info"];
  const byRank = (a, b) => a.dataset.rank - b.dataset.rank;
  const sorters = {
    rank: byRank,
    severity: (a, b) => severities.indexOf(a.dataset.severity) - severities.indexOf(b.dataset.severity),
    effort: (a, b) => a.dataset.effort - b.dataset.effort,
    affected: (a, b) => b.dataset.affected - a.dataset.affected,
  };

  const setState = (card, state) => {
    card.dataset.state = state;
    card.classList.toggle("done", state === "done");
    card.querySelectorAll("[data-state]").forEach((box) => { box.checked = box.dataset.state === state; });
  };
  const firstCards = 10;
  let limit = firstCards;
  const more = $("#more");
  const applyFilters = () => {
    const { search, sort, ...exact } = Object.fromEntries(new FormData(form));
    const words = search.toLowerCase().split(/\s+/);
    const matches = (card) => {
      const wanted = Object.entries(exact).every(([name, value]) => !value || card.dataset[name] === value);
      return wanted && words.every((word) => searchText.get(card).includes(word));
    };
    const sorted = cards.toSorted((a, b) => sorters[sort](a, b) || byRank(a, b));
    const matching = sorted.filter(matches);
    const shown = new Set(matching.slice(0, limit));
    cards.forEach((card) => { card.hidden = !shown.has(card); });
    list.append(...sorted);
    more.hidden = shown.size === matching.length;
    more.textContent = `Show all ${matching.length} matching actions`;
    const count = (state) => cards.filter((card) => card.dataset.state === state).length;
    $("#count").textContent = `Showing ${shown.size} of ${cards.length} actions. `
      + `${count("done")} done, ${count("progress")} in progress.`;
    $("#empty").hidden = shown.size > 0;
  };
  const showUpTo = (count) => {
    limit = count;
    applyFilters();
  };

  cards.forEach((card) => setState(card, store.get(storeKey(card)) ?? "open"));
  list.addEventListener("change", ({ target }) => {
    const card = target.closest(".card");
    setState(card, target.checked ? target.dataset.state : "open");
    store.set(storeKey(card), card.dataset.state);
    applyFilters();
  });
  form.addEventListener("submit", (event) => event.preventDefault());
  form.addEventListener("input", applyFilters);
  form.addEventListener("reset", () => setTimeout(applyFilters)); // fields clear after this event
  more.addEventListener("click", () => {
    const next = [...list.children].filter((card) => !card.hidden).length;
    showUpTo(Infinity);
    const card = list.querySelectorAll(".card:not([hidden])")[next];
    card.tabIndex = -1; // the button is gone now, so the keyboard continues from here
    card.focus({ preventScroll: true });
  });
  let limitBeforePrint;
  addEventListener("beforeprint", () => {
    limitBeforePrint = limit;
    showUpTo(Infinity);
  });
  addEventListener("afterprint", () => showUpTo(limitBeforePrint));
  const showLinkedCard = () => {
    const target = document.getElementById(location.hash.slice(1));
    if (!target?.hidden) return;
    limit = Infinity;
    form.reset();
    setTimeout(() => target.scrollIntoView());
  };
  addEventListener("hashchange", showLinkedCard);
  form.hidden = false;
  applyFilters();
  showLinkedCard();
})();
