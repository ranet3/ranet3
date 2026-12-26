// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

// the script of the docs pages, for the heading being read, the copy button and
// the search with its words marked on the page

// a heading counts as read once it is this close to the top, in pixels
const READ_AT = 40;
const COPIED_MS = 2000;
const MAX_RESULTS = 20;
// the letters of a section's text a result shows, and those before the match
const SNIPPET = 180;
const SNIPPET_BEFORE = 60;
// the parameter of the address that holds the typed words, and how long typing
// rests before they go there, since Safari refuses more than 100 changes in 30
// seconds
const QUERY = "q";
const ADDRESS_MS = 300;
// a match never runs from one of these elements into another
const BLOCKS =
  "p, li, td, th, pre, h1, h2, h3, h4, h5, h6, summary, span.block";
// what a word counts for by where a section holds it. The title of the page
// counts in full only for the section at the top of the page
const IN_TITLE = 8;
const IN_HEADING = 4;
const IN_TEXT = 1;
// what the typed words count for on top where they stand together
const TOGETHER = 2;
// what a word that only shares its stem with the typed one keeps
const STEM_SHARE = 0.3;
// the letters a stem keeps at least, and a word that only drops its plural. A
// shorter stem is part of too many other words
const STEM_MIN = 4;
const PLURAL_MIN = 3;
// the letters from which a word nothing holds is read as one an edit away, and
// as one 2 edits away, and how many such words are tried
const NEAR_ONE = 4;
const NEAR_TWO = 8;
const NEAR_WORDS = 3;

const navs = [...document.querySelectorAll('nav[aria-label="Documentation"]')];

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

// the index is the sections of the docs and the words they hold, each with
// the number of sections that hold it
async function loadIndex(url) {
  const r = await fetch(url);
  if (!r.ok) throw new Error(`${url}: ${r.status}`);
  const sections = (await r.json()).map((s) => ({
    ...s,
    inTitle: s.page.toLowerCase(),
    inHeading: s.heading.toLowerCase(),
    inText: s.text.toLowerCase(),
  }));
  const words = new Map();
  // an edit can take a letter from the shortest word that is corrected
  const word = new RegExp(`[a-z]{${NEAR_ONE - 1},}`, "g");
  for (const s of sections) {
    const all = `${s.inTitle} ${s.inHeading} ${s.inText}`;
    for (const w of new Set(all.match(word))) {
      words.set(w, (words.get(w) ?? 0) + 1);
    }
  }
  return { sections, words };
}

function stem(word) {
  const cut = word.replace(/(ations?|ating|ings?|ed|es|s|e)$/, "");
  if (cut.length >= STEM_MIN) return cut;
  const singular = word.replace(/([^s])s$/, "$1");
  return singular.length >= PLURAL_MIN ? singular : word;
}

// the edits that turn a into b, where swapping two neighbors is one, or
// Infinity past max
function edits(a, b, max) {
  if (Math.abs(a.length - b.length) > max) return Infinity;
  let before = [];
  let last = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const row = [i];
    for (let j = 1; j <= b.length; j++) {
      const same = a[i - 1] === b[j - 1];
      row[j] = Math.min(last[j] + 1, row[j - 1] + 1, last[j - 1] + !same);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        row[j] = Math.min(row[j], before[j - 2] + 1);
      }
    }
    if (Math.min(...row) > max) return Infinity;
    before = last;
    last = row;
  }
  return last[b.length] <= max ? last[b.length] : Infinity;
}

// the words of the docs closest to a misspelled one, the most common first
function closest(word, words) {
  if (word.length < NEAR_ONE || !/^[a-z]+$/.test(word)) return [];
  let best = word.length < NEAR_TWO ? 1 : 2;
  let found = [];
  for (const w of words.keys()) {
    const d = edits(word, w, best);
    if (d < best) found = [];
    if (d <= best) {
      best = d;
      found.push(w);
    }
  }
  return found.sort((a, b) => words.get(b) - words.get(a)).slice(0, NEAR_WORDS);
}

function place(s, text) {
  return Math.max(
    s.inTitle.includes(text) ? (s.heading ? IN_TEXT : IN_TITLE) : 0,
    s.inHeading.includes(text) ? IN_HEADING : 0,
    s.inText.includes(text) ? IN_TEXT : 0,
  );
}

// the words of a query, without single letters, which nearly every section holds
function wordsOf(query) {
  const all = query.toLowerCase().split(/\s+/);
  return [...new Set(all.filter((w) => w.length > 1))];
}

// find returns the sections that hold every typed word, best first, the texts it
// looked for, by word, and the words it read differently than they were typed
function find({ sections, words }, typed) {
  const corrected = [];
  const scores = new Map(sections.map((s) => [s, 0]));
  const looked = [];
  for (const word of typed) {
    let texts = [{ text: word, share: 1 }];
    if (/^[a-z]+$/.test(word) && stem(word) !== word) {
      texts.push({ text: stem(word), share: STEM_SHARE, isStem: true });
    }
    if (!sections.some((s) => texts.some((t) => place(s, t.text)))) {
      const near = closest(word, words);
      if (near.length) corrected.push([word, near]);
      texts = near.map((w) => ({ text: w, share: 1 }));
    }
    const held = new Map();
    for (const s of scores.keys()) {
      const score = Math.max(
        0,
        ...texts.map((t) => place(s, t.text) * t.share),
      );
      if (score) held.set(s, score);
    }
    // a word few sections hold says more than one most of them do
    const rarity = Math.log(1 + sections.length / held.size);
    for (const s of scores.keys()) {
      if (held.has(s)) scores.set(s, scores.get(s) + held.get(s) * rarity);
      else scores.delete(s);
    }
    looked.push(texts);
  }
  const whole = typed.join(" ");
  if (typed.length > 1) {
    for (const [s, n] of scores) scores.set(s, n + TOGETHER * place(s, whole));
  }
  const found = [...scores].sort((a, b) => b[1] - a[1]).map(([s]) => s);
  return { found, looked, corrected };
}

// patternIn matches in text what find looked for, each word as it was typed, or
// the words of its stem where text does not hold it
function patternIn(text, looked) {
  const escape = (t) => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const lower = text.toLowerCase();
  const parts = looked.flatMap((texts) => {
    const typed = texts.filter((t) => !t.isStem).map((t) => t.text);
    if (typed.some((t) => lower.includes(t))) return typed.map(escape);
    return texts.map((t) => escape(t.text) + (t.isStem ? "[a-z]*" : ""));
  });
  // a word the docs hold in no form leaves nothing to match
  if (!parts.length) return /(?!)/g;
  // the longer one first, so a word within another leaves that one whole
  parts.sort((a, b) => b.length - a.length);
  return new RegExp(parts.join("|"), "gi");
}

// highlight marks what find looked for in the text under each of roots, also a
// match that runs over several elements, as in code in colors. A browser
// without highlights shows none
function highlight(roots, looked) {
  if (!globalThis.CSS?.highlights) return;
  CSS.highlights.delete("search");
  if (!roots.length) return;
  const ranges = [];
  for (const root of roots) {
    const nodes = [];
    let text = "";
    let block;
    const walk = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    while (walk.nextNode()) {
      const node = walk.currentNode;
      const b = node.parentElement.closest(BLOCKS);
      if (b !== block) text += "\n";
      block = b;
      nodes.push([text.length, node]);
      text += node.data;
    }
    // the matches are in order, so the nodes are walked once
    let n = 0;
    for (const m of text.matchAll(patternIn(text, looked))) {
      const point = (at) => {
        while (n + 1 < nodes.length && nodes[n + 1][0] < at) n++;
        return [nodes[n][1], at - nodes[n][0]];
      };
      const range = new Range();
      // past the first letter, so a match that begins a node starts in it
      const [node, at] = point(m.index + 1);
      range.setStart(node, at - 1);
      range.setEnd(...point(m.index + m[0].length));
      ranges.push(range);
    }
  }
  CSS.highlights.set("search", new Highlight(...ranges));
}

function snippet(s, looked) {
  const at = Math.max(0, s.text.search(patternIn(s.text, looked)));
  let from = Math.max(0, at - SNIPPET_BEFORE);
  if (from > 0) from = s.text.indexOf(" ", from) + 1 || from;
  // a long word can end after the match begins
  from = Math.min(from, at);
  let part = s.text.slice(from, from + SNIPPET);
  if (from + SNIPPET < s.text.length) part = part.replace(/\s+\S*$/, " ...");
  return (from > 0 ? "... " : "") + part;
}

function search() {
  const root = document.getElementById("search");
  const form = root.querySelector("form");
  const input = root.querySelector("input");
  const panel = root.querySelector("div");
  const status = root.querySelector("[role=status]");
  const list = root.querySelector("ol");
  const template = root.querySelector("template");

  let index;
  const load = () =>
    index ??= loadIndex(root.dataset.index).catch((e) => {
      // the next try loads it again
      index = undefined;
      throw e;
    });

  const pages = [document.querySelector("article"), ...navs];

  const open = (yes) => {
    panel.hidden = !yes;
    input.setAttribute("aria-expanded", String(yes));
  };

  let listed = "";
  let results = [];
  let at = 0;
  const select = (i) => {
    results[at]?.setAttribute("aria-selected", "false");
    at = i;
    results[at]?.setAttribute("aria-selected", "true");
    input.setAttribute("aria-activedescendant", results[at]?.id ?? "");
  };
  const fill = (query, items) => {
    list.replaceChildren(...items);
    listed = query;
    results = [...list.querySelectorAll("a")];
    results.forEach((a, i) => a.id = `search-result-${i}`);
    select(0);
    panel.scrollTop = 0;
  };

  const item = (s, query, looked) => {
    const li = template.content.cloneNode(true);
    const part = (name) => li.querySelector(`[data-part=${name}]`);
    const link = new URL(s.path, location.href);
    link.searchParams.set(QUERY, query);
    li.querySelector("a").href = link;
    part("heading").textContent = s.heading || s.page;
    part("page").textContent = s.heading ? s.page : "";
    part("text").textContent = snippet(s, looked);
    return li;
  };

  // the address holds the typed words, so a reload and a copied link keep them
  let resting;
  const address = () => {
    clearTimeout(resting);
    const url = new URL(location.href);
    const query = input.value.trim();
    if (query) url.searchParams.set(QUERY, query);
    else url.searchParams.delete(QUERY);
    if (url.href !== location.href) {
      history.replaceState(history.state, "", url);
    }
  };

  const run = async () => {
    const query = input.value.trim();
    const typed = wordsOf(query);
    if (!typed.length) {
      open(false);
      fill(query, []);
      highlight([]);
      return;
    }
    let loaded;
    try {
      if (!index) status.textContent = "Loading the index";
      loaded = await load();
    } catch (e) {
      console.error(e);
      fill("", []);
      highlight([]);
      status.textContent = "The search index did not load";
      return;
    }
    // more was typed while the index loaded, and that call shows it
    if (query !== input.value.trim()) return;
    const { found, looked, corrected } = find(loaded, typed);
    const shown = found.slice(0, MAX_RESULTS);
    const count = found.length > shown.length
      ? `The first ${shown.length} of ${found.length} sections`
      : `${found.length || "No"} section${found.length === 1 ? "" : "s"}`;
    status.textContent = [
      ...corrected.map(([w, near]) =>
        `Nothing holds "${w}", showing "${near.join('" or "')}"`
      ),
      count,
    ].join(". ");
    fill(query, shown.map((s) => item(s, query, looked)));
    highlight([...pages, ...list.children], looked);
  };

  const show = () => {
    open(wordsOf(input.value).length > 0);
    return run();
  };

  document.addEventListener("keydown", (e) => {
    if (
      e.key !== "/" || e.defaultPrevented || e.isComposing || e.ctrlKey ||
      e.metaKey || e.altKey || e.target.isContentEditable ||
      e.target.closest(
        "input,textarea,select,button,summary,[role],[contenteditable]",
      ) ||
      input.closest("[inert]")
    ) return;
    e.preventDefault();
    input.focus();
  });
  input.addEventListener("focus", () => {
    load().catch(console.error);
    show();
  });
  input.addEventListener("input", () => {
    clearTimeout(resting);
    resting = setTimeout(address, ADDRESS_MS);
    show();
  });
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    // Enter opens only a result that shows, and the index can still be loading
    const shown = !panel.hidden;
    const query = input.value.trim();
    if (!shown || listed !== query) await show();
    if (shown && listed === query) results[at]?.click();
  });
  input.addEventListener("keydown", (e) => {
    if (e.isComposing) return;
    if (e.key === "Escape" && !panel.hidden) {
      // the field would also empty itself
      e.preventDefault();
      open(false);
      return;
    }
    const step = { ArrowDown: 1, ArrowUp: -1 }[e.key];
    if (!step || !wordsOf(input.value).length) return;
    // the caret would move to an end of the field
    e.preventDefault();
    if (panel.hidden) {
      show();
      return;
    }
    if (!results.length) return;
    select((at + step + results.length) % results.length);
    // the first one brings the line above it back too
    if (at === 0) panel.scrollTop = 0;
    else results[at].scrollIntoView({ block: "nearest" });
  });
  // the pointer selects as it moves, not as the list scrolls under it
  list.addEventListener("pointermove", (e) => {
    const i = results.indexOf(e.target.closest("a"));
    if (i >= 0 && i !== at) select(i);
  });
  // a result can be a heading of this page, which loads nothing
  list.addEventListener("click", () => {
    address();
    open(false);
  });
  document.addEventListener("pointerdown", (e) => {
    if (!root.contains(e.target)) open(false);
  });
  root.addEventListener("focusout", (e) => {
    if (e.relatedTarget && !root.contains(e.relatedTarget)) open(false);
  });

  // a result opens its page with the words, which are marked there with the
  // results closed
  input.value = new URLSearchParams(location.search).get(QUERY) ?? "";
  run();
}

markHeadings();
copyButton();
search();
