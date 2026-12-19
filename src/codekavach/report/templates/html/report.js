/* CodeKavach report interactions. Dependency-free. Finding data comes from the JSON block
   #ck-data (parsed with JSON.parse); the page is changed only through classes, attributes,
   textContent and the URL fragment. No dynamic markup, no evaluation.
   The pure functions (CK) take the data as an argument so they can be tested without a browser;
   under Node the module exports them and the DOM part does not run. */
var CK = (function () {
  "use strict";
  var KEYS = ["q", "sev", "status", "cwe", "sort"];
  var SORTS = { sev: true, id: true, cwe: true, file: true };
  var SEVERITIES = { critical: true, high: true, medium: true, low: true, info: true };
  function emptyState() { return { q: "", sev: "", status: "", cwe: "", sort: "sev" }; }
  /* "#filter:sev=high&q=sql" -> state; unknown keys, unknown values and bad escapes are ignored. */
  function parseFragment(hash) {
    var s = emptyState();
    if (typeof hash !== "string") { return s; }
    var h = hash.charAt(0) === "#" ? hash.slice(1) : hash;
    if (h.indexOf("filter:") !== 0) { return s; }
    h.slice(7).split("&").forEach(function (pair) {
      var at = pair.indexOf("=");
      if (at < 1) { return; }
      var k = pair.slice(0, at), v;
      try { v = decodeURIComponent(pair.slice(at + 1)); } catch (e) { return; }
      if (KEYS.indexOf(k) < 0) { return; }
      if (k === "sev" && !SEVERITIES[v]) { return; }
      if (k === "sort" && !SORTS[v]) { return; }
      s[k] = k === "q" ? v.toLowerCase() : v;
    });
    return s;
  }
  /* state -> "#filter:..." (empty for the default view). */
  function formatFragment(s) {
    var parts = [];
    KEYS.forEach(function (k) {
      var v = s[k];
      if (v && !(k === "sort" && v === "sev")) { parts.push(k + "=" + encodeURIComponent(v)); }
    });
    return parts.length ? "#filter:" + parts.join("&") : "";
  }
  /* A case-insensitive substring match over pre-lowercased text; never a regular expression. */
  function searchFindings(records, query) {
    var needle = String(query || "").toLowerCase();
    return records.filter(function (r) { return !needle || r.search.indexOf(needle) >= 0; });
  }
  function filterFindings(records, s) {
    var kept = records.filter(function (r) {
      return (!s.sev || r.severity === s.sev) &&
             (!s.status || r.status === s.status) &&
             (!s.cwe || (" " + r.cwe.split(",").join(" ") + " ").indexOf(" " + s.cwe + " ") >= 0);
    });
    return searchFindings(kept, s.q);
  }
  function sortKey(r, how) {
    if (how === "id") { return r.id; }
    if (how === "cwe") { return (r.cwe || "~") + r.id; }
    if (how === "file") { return r.file + ":" + ("000000" + r.line).slice(-6); }
    return (9 - Number(r.rank)) + r.id;
  }
  function sortFindings(records, how) {
    return records.slice().sort(function (a, b) {
      var ka = sortKey(a, how), kb = sortKey(b, how);
      return ka < kb ? -1 : ka > kb ? 1 : 0;
    });
  }
  return { emptyState: emptyState, parseFragment: parseFragment, formatFragment: formatFragment,
           searchFindings: searchFindings, filterFindings: filterFindings,
           sortFindings: sortFindings };
}());
if (typeof module !== "undefined" && module.exports) { module.exports = CK; }
if (typeof document !== "undefined") { (function () {
  "use strict";
  var KEY = "codekavach.report.theme";
  var root = document.documentElement;
  function store(get, value) {
    try {
      if (get) { return window.localStorage.getItem(KEY); }
      window.localStorage.setItem(KEY, value);
    } catch (e) { /* storage may be unavailable for a file: URL */ }
    return null;
  }
  var saved = store(true);
  if (saved === "dark" || saved === "light") { root.setAttribute("data-theme", saved); }
  function byId(id) { return document.getElementById(id); }
  var themeBtn = byId("ck-theme");
  if (themeBtn) {
    themeBtn.addEventListener("click", function () {
      var dark = root.getAttribute("data-theme") === "dark" ||
        (!root.getAttribute("data-theme") && window.matchMedia &&
         window.matchMedia("(prefers-color-scheme: dark)").matches);
      var next = dark ? "light" : "dark";
      root.setAttribute("data-theme", next);
      store(false, next);
    });
  }
  var printBtn = byId("ck-print");
  if (printBtn) { printBtn.addEventListener("click", function () { window.print(); }); }
  var list = byId("ck-list");
  var dataNode = byId("ck-data");
  var records = [];
  try { records = dataNode ? JSON.parse(dataNode.textContent) : []; } catch (e) { records = []; }
  var elements = {};
  records.forEach(function (r) { elements[r.id] = byId(r.id); });
  var items = list ? Array.prototype.slice.call(list.querySelectorAll("details.finding")) : [];
  // Without JavaScript every finding is open and the filter bar stays hidden; with it, the
  // findings start collapsed and the bar is shown.
  items.forEach(function (d) { d.open = false; });
  var bar = document.querySelector(".toolbar");
  if (bar) { bar.hidden = false; }
  var expand = byId("ck-expand");
  if (expand) {
    expand.addEventListener("click", function () {
      var open = expand.textContent === "Expand all";
      items.forEach(function (d) { d.open = open; });
      expand.textContent = open ? "Collapse all" : "Expand all";
    });
  }
  window.addEventListener("beforeprint", function () { items.forEach(function (d) { d.open = true; }); });
  var q = byId("ck-q"), sev = byId("ck-sev"), status = byId("ck-status"), cwe = byId("ck-cwe"),
      sort = byId("ck-sort"), count = byId("ck-count"), clear = byId("ck-clear");
  function openFromHash() {
    var h = window.location.hash.slice(1);
    if (!h || h.indexOf("filter:") === 0) { return; }
    var el = document.getElementById(h);
    if (el && el.tagName === "DETAILS") { el.open = true; }
  }
  if (!list || !q) { openFromHash(); return; }
  function state() {
    return { q: q.value.trim().toLowerCase(), sev: sev.value, status: status.value,
             cwe: cwe.value, sort: sort.value || "sev" };
  }
  function show(s) { q.value = s.q; sev.value = s.sev; status.value = s.status; cwe.value = s.cwe; sort.value = s.sort; }
  function apply(updateHash) {
    var s = state();
    var shown = {};
    CK.filterFindings(records, s).forEach(function (r) { shown[r.id] = true; });
    records.forEach(function (r) {
      var el = elements[r.id];
      if (el) { el.classList.toggle("hidden", !shown[r.id]); }
    });
    CK.sortFindings(records, s.sort).forEach(function (r) {
      if (elements[r.id]) { list.appendChild(elements[r.id]); }
    });
    count.textContent = Object.keys(shown).length + " of " + records.length + " findings";
    if (updateHash && window.history && window.history.replaceState) {
      var hash = CK.formatFragment(s);
      window.history.replaceState(null, "", hash || window.location.pathname + window.location.search);
    }
  }
  [q, sev, status, cwe, sort].forEach(function (el) {
    el.addEventListener(el === q ? "input" : "change", function () { apply(true); });
  });
  clear.addEventListener("click", function () { show(CK.emptyState()); apply(true); });
  document.querySelectorAll("#summary-table a").forEach(function (a) {
    a.addEventListener("click", function () {
      var el = document.getElementById(a.getAttribute("href").slice(1));
      if (el && el.tagName === "DETAILS") { el.open = true; }
    });
  });
  document.querySelectorAll("ol.flow li").forEach(function (li) {
    li.addEventListener("click", function () {
      var body = li.closest(".fbody");
      if (!body) { return; }
      body.querySelectorAll(".ln.focus").forEach(function (n) { n.classList.remove("focus"); });
      body.querySelectorAll(".ln").forEach(function (n) {
        var no = n.querySelector(".no");
        if (no && no.textContent === li.getAttribute("data-line")) { n.classList.add("focus"); n.scrollIntoView({ block: "center" }); }
      });
    });
  });
  if (window.location.hash.indexOf("#filter:") === 0) { show(CK.parseFragment(window.location.hash)); }
  apply(false);
  openFromHash();
  window.addEventListener("hashchange", openFromHash);
}()); }
