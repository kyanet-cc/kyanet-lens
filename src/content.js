// Kyanet Lens content script: underlines IPs and domains, shows a small card on click.
(function () {
  if (window.top !== window || window.__kyanetLens) return;
  window.__kyanetLens = true;
  var api = typeof browser !== "undefined" ? browser : chrome;
  var SKIP = /^(SCRIPT|STYLE|NOSCRIPT|TEXTAREA|INPUT|SELECT|OPTION|CODE-EDITOR|IFRAME|SVG|CANVAS)$/;
  var MAX_HITS = 300, hits = 0, host, root, card;

  function css() {
    return ".kyanet-hit{border-bottom:1px dotted #f0a6ff;cursor:pointer}.kyanet-hit:hover{background:rgba(240,166,255,.15)}";
  }
  function addStyle() {
    var s = document.createElement("style"); s.textContent = css(); (document.head || document.documentElement).appendChild(s);
  }
  function wrap(node) {
    var text = node.nodeValue, found = window.KyanetDetect.find(text);
    if (!found.length || hits >= MAX_HITS) return;
    var frag = document.createDocumentFragment(), pos = 0;
    found.forEach(function (f) {
      if (hits >= MAX_HITS) return;
      if (f.start > pos) frag.appendChild(document.createTextNode(text.slice(pos, f.start)));
      var sp = document.createElement("span");
      sp.className = "kyanet-hit"; sp.dataset.kyanet = f.value; sp.dataset.kind = f.kind; sp.textContent = text.slice(f.start, f.end);
      frag.appendChild(sp); pos = f.end; hits++;
    });
    if (pos < text.length) frag.appendChild(document.createTextNode(text.slice(pos)));
    node.parentNode.replaceChild(frag, node);
  }
  function scan(el) {
    if (!el || hits >= MAX_HITS) return;
    var w = document.createTreeWalker(el, NodeFilter.SHOW_TEXT, {
      acceptNode: function (n) {
        var p = n.parentElement;
        if (!p || SKIP.test(p.tagName) || p.isContentEditable || p.closest(".kyanet-hit,a,[contenteditable],#kyanet-lens-host")) return NodeFilter.FILTER_REJECT;
        return n.nodeValue.length > 3 ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_REJECT;
      }
    }), nodes = [], n, budget = 8000;
    while ((n = w.nextNode()) && budget--) nodes.push(n);
    nodes.forEach(wrap);
  }

  // ---- card ----
  var CARD_CSS = ":host{all:initial}.c{position:fixed;z-index:2147483647;width:330px;max-width:92vw;background:#000;color:#f4ecff;border:1px solid #f0a6ff;border-radius:10px;font:12px/1.5 system-ui,sans-serif;padding:12px;box-shadow:none}" +
    ".h{display:flex;justify-content:space-between;gap:8px;align-items:baseline;margin-bottom:8px}.t{color:#f0a6ff;font-size:13px;letter-spacing:.04em;word-break:break-all}.x{cursor:pointer;color:#f4ecff99;border:0;background:none;font-size:16px;line-height:1}" +
    ".r{display:flex;gap:10px;padding:2px 0}.k{width:74px;flex:none;color:#f4ecff80}.v{word-break:break-word}.bad{color:#ff5c7a}.ok{color:#f0a6ff}.e{color:#f4ecff70;font-size:11px;margin-top:6px}" +
    ".b{margin-top:8px;display:flex;gap:6px;flex-wrap:wrap}.btn{font:inherit;color:#f0a6ff;background:#000;border:1px solid #f0a6ff;border-radius:7px;padding:4px 9px;cursor:pointer}.btn:hover{background:rgba(240,166,255,.12)}a{color:#f0a6ff}";
  function ensureCard() {
    if (host) return;
    host = document.createElement("div"); host.id = "kyanet-lens-host";
    root = host.attachShadow({ mode: "closed" });
    var st = document.createElement("style"); st.textContent = CARD_CSS; root.appendChild(st);
    card = document.createElement("div"); card.className = "c"; root.appendChild(card);
    document.documentElement.appendChild(host);
  }
  function esc(s) { return String(s == null ? "" : s).replace(/[&<>"]/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]; }); }
  function row(k, v, cls) { return v == null || v === "" ? "" : '<div class="r"><div class="k">' + esc(k) + '</div><div class="v ' + (cls || "") + '">' + esc(v) + "</div></div>"; }
  function render(r, partial) {
    if (r.error) return '<div class="e">' + esc(r.error) + "</div>";
    var h = "", th = r.threat || {};
    if (r.kind === "ip") {
      var n = r.network || {}, g = r.geo || {};
      h += row("network", [n.prefix, (n.asn || []).join(","), n.holder].filter(Boolean).join(" "));
      h += row("rpki", n.rpki);
      h += row("location", [g.city, g.region, g.country].filter(Boolean).join(", "));
      h += row("isp", g.isp);
      h += row("rdns", (r.rdns || []).join(", "));
      h += row("abuse", r.abuse);
      (r.lists || []).forEach(function (x) { h += row("listed", x.list + " (" + x.kind + ")", "bad"); });
      if (r.greynoise) h += row("greynoise", r.greynoise.seen ? (r.greynoise.classification || "seen") + (r.greynoise.riot ? " (common service)" : "") : "not seen", r.greynoise.classification === "malicious" ? "bad" : "");
      if (r.otx) h += row("otx", r.otx.pulses + " pulse" + (r.otx.pulses === 1 ? "" : "s"));
    } else {
      var d = r.dns || {}, g2 = r.registration || {};
      ["A", "AAAA", "NS", "MX"].forEach(function (t) { if (d[t]) h += row(t, d[t].join(", ")); });
      h += row("registrar", g2.registrar); h += row("created", g2.created); h += row("expires", g2.expires);
      if (d.spf != null) h += row("spf", d.spf ? "yes" : "no");
      if (r.otx) h += row("otx", r.otx.pulses + " pulse" + (r.otx.pulses === 1 ? "" : "s"));
    }
    if (partial) h += '<div class="e">Still checking...</div>';
    else if (th.label) h += row("threat", th.label + " (estimate)" + (th.reasons && th.reasons.length ? ": " + th.reasons.join(", ") : ""), th.label === "high" || th.label === "medium" ? "bad" : "ok");
    var errs = r.errors ? Object.keys(r.errors).map(function (k) { return k + ": " + r.errors[k]; }).join(" | ") : "";
    if (errs) h += '<div class="e">' + esc(errs) + "</div>";
    h += '<div class="b"><button class="btn" data-a="vt">VirusTotal</button><button class="btn" data-a="copy">Copy</button></div><div class="e" id="x"></div>';
    return h;
  }
  function show(el) {
    ensureCard();
    var value = el.dataset.kyanet, kind = el.dataset.kind, rc = el.getBoundingClientRect();
    card.style.left = Math.max(8, Math.min(rc.left, innerWidth - 346)) + "px";
    card.style.top = (rc.bottom + 340 > innerHeight && rc.top > 340 ? Math.max(8, rc.top - 330) : rc.bottom + 6) + "px";
    card.innerHTML = '<div class="h"><div class="t">' + esc(value) + '</div><button class="x" data-a="close">x</button></div><div id="body" class="e">Looking up...</div>';
    host.style.display = "block";
    var cur = value;
    var res = { kind: kind, value: value, errors: {} }, port = api.runtime.connect({ name: "lookup" });
    port.onMessage.addListener(function (m) {
      if (card.querySelector(".t").textContent !== cur) { port.disconnect(); return; }
      if (m.part) { if (m.err) res.errors[m.part] = m.err; else res[m.part] = m.v; }
      if (m.done) { res.threat = m.threat; if (m.error) res.error = m.error; }
      var b = card.querySelector("#body"); if (b) b.outerHTML = '<div id="body">' + render(res, !m.done) + "</div>";
    });
    port.postMessage({ value: value, kind: kind });
    card.onclick = function (e) {
      var a = e.target.dataset && e.target.dataset.a;
      if (a === "close") host.style.display = "none";
      else if (a === "copy") { navigator.clipboard.writeText(value).then(function () { e.target.textContent = "Copied"; }); }
      else if (a === "vt") {
        e.target.disabled = true; e.target.textContent = "Asking...";
        api.runtime.sendMessage({ type: "vt", value: value, kind: kind }).then(function (r) {
          var x = card.querySelector("#x");
          if (r.error) { x.textContent = r.error; e.target.disabled = false; e.target.textContent = "VirusTotal"; }
          else { x.innerHTML = "VirusTotal: <b class=\"" + (r.vt.malicious ? "bad" : "ok") + "\">" + r.vt.malicious + " malicious</b>, " + r.vt.suspicious + " suspicious, " + r.vt.harmless + ' harmless. <a href="' + esc(r.vt.link) + '" target="_blank" rel="noopener noreferrer">open</a>'; e.target.remove(); }
        });
      }
    };
  }
  document.addEventListener("click", function (e) {
    var t = e.target;
    if (t.classList && t.classList.contains("kyanet-hit")) { e.preventDefault(); e.stopPropagation(); show(t); }
    else if (host && host.style.display !== "none" && e.target !== host) host.style.display = "none";
  }, true);
  document.addEventListener("keydown", function (e) { if (e.key === "Escape" && host) host.style.display = "none"; });

  // ---- start, honouring the options ----
  api.storage.local.get({ enabled: true, blocked: [] }).then(function (o) {
    var h = location.hostname;
    if (!o.enabled || (o.blocked || []).some(function (b) { return h === b || h.endsWith("." + b); })) return;
    addStyle(); scan(document.body);
    var timer, pending = new Set();
    new MutationObserver(function (ms) {
      ms.forEach(function (m) { m.addedNodes.forEach(function (n) {
        if (n.nodeType === 3) n = n.parentElement;
        if (n && n.nodeType === 1 && !(n.classList && n.classList.contains("kyanet-hit")) && n.id !== "kyanet-lens-host") pending.add(n);
      }); });
      if (!pending.size) return;
      clearTimeout(timer);
      timer = setTimeout(function () { var l = Array.from(pending); pending.clear(); l.forEach(function (n) { if (n.isConnected) scan(n); }); }, 800);
    }).observe(document.body, { childList: true, subtree: true });
  });
})();
