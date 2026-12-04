// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

// the script of the docs pages, for the heading being read and the copy button

// a heading counts as read once it is this close to the top, in pixels
const READ_AT = 40;
const COPIED_MS = 2000;

const navs = [...document.querySelectorAll('nav[aria-label="Docs"]')];

function markHeadings() {
  const links = navs.flatMap((n) => [...n.querySelectorAll(".nav-heading")]);
  const target = (link) =>
    document.getElementById(decodeURIComponent(link.hash.slice(1)));
  let marked = "";
  const mark = () => {
    let read = "";
    for (const l of links) {
      if (target(l)?.getBoundingClientRect().top <= READ_AT) read = l.hash;
    }
    // the last headings of a page can be too close to its end to reach the top.
    // There the one the address names counts while it shows, or else the last
    const bottom = document.documentElement.scrollHeight - innerHeight;
    if (links.length && scrollY > 0 && scrollY >= bottom - 1) {
      const named = links.find((l) => l.hash === location.hash);
      const top = named && target(named).getBoundingClientRect().top;
      read = (top >= 0 && top < innerHeight ? named : links.at(-1)).hash;
    }
    if (read === marked) return;
    marked = read;
    for (const l of links) {
      if (l.hash !== read) {
        l.removeAttribute("aria-current");
        continue;
      }
      l.setAttribute("aria-current", "location");
      const nav = l.closest("nav");
      const box = nav.getBoundingClientRect();
      const at = l.getBoundingClientRect();
      if (at.height && (at.top < box.top || at.bottom > box.bottom)) {
        nav.scrollTop += at.top - box.top - box.height / 2;
      }
    }
  };
  let queued = false;
  addEventListener("scroll", () => {
    if (queued) return;
    queued = true;
    requestAnimationFrame(() => {
      queued = false;
      mark();
    });
  }, { passive: true });
  // a heading that already shows can be opened without a scroll
  addEventListener("hashchange", mark);
  mark();
}

function copyButton() {
  const button = document.querySelector("[data-file]");
  const status = button.nextElementSibling;
  const file = async () => {
    const r = await fetch(button.dataset.file);
    if (!r.ok) throw new Error(`${button.dataset.file}: ${r.status}`);
    return new Blob([await r.text()], { type: "text/plain" });
  };
  let shown;
  const show = (state, text) => {
    clearTimeout(shown);
    button.dataset.copy = state;
    status.textContent = text;
    shown = setTimeout(() => {
      delete button.dataset.copy;
      status.textContent = "";
    }, COPIED_MS);
  };
  button.addEventListener("click", async () => {
    try {
      // the item takes the promise, since Safari allows a write only during
      // the click
      await navigator.clipboard.write([
        new ClipboardItem({ "text/plain": file() }),
      ]);
      show("done", "Copied");
    } catch (e) {
      console.error(e);
      show("failed", "Copy failed");
    }
  });
}

markHeadings();
copyButton();
