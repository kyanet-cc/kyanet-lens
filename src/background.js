// Kyanet Lens background: runs lookups for the value you click, from free public sources only.
// Nothing from the page leaves the browser except the single IP or domain you clicked.
const api = typeof browser !== "undefined" ? browser : chrome;
const mem = new Map();

async function getJSON(url, ttlMs, headers) {
  const hit = mem.get(url);
  if (hit && Date.now() - hit.t < ttlMs) return hit.v;
  const r = await fetch(url, { headers: Object.assign({ accept: "application/json" }, headers || {}), redirect: "follow" });
  if (!r.ok) { const e = new Error("HTTP " + r.status); e.code = r.status; throw e; }
  const v = await r.json();
  mem.set(url, { t: Date.now(), v: v });
  if (mem.size > 300) mem.delete(mem.keys().next().value);
  return v;
}
async function getText(url, ttlMs) {
  const hit = mem.get(url);
  if (hit && Date.now() - hit.t < ttlMs) return hit.v;
  const r = await fetch(url);
  if (!r.ok) throw new Error("HTTP " + r.status);
  const v = await r.text();
  mem.set(url, { t: Date.now(), v: v });
  return v;
}
const H = 3600e3;
const ripe = (call, res) => getJSON("https://stat.ripe.net/data/" + call + "/data.json?resource=" + encodeURIComponent(res), H).then((d) => d.data || {});
const doh = (name, type) => getJSON("https://cloudflare-dns.com/dns-query?name=" + encodeURIComponent(name) + "&type=" + type, 15 * 60e3, { accept: "application/dns-json" })
  .then((d) => (d.Answer || []).filter((a) => a.type === { A: 1, AAAA: 28, NS: 2, MX: 15, TXT: 16, PTR: 12 }[type]).map((a) => a.data.replace(/\.$/, "")).filter((x) => x.trim() && x.trim() !== "0"));

function reversePtr(ip) {
  if (ip.indexOf(":") < 0) return ip.split(".").reverse().join(".") + ".in-addr.arpa";
  let g = ip.split("::"), head = g[0] ? g[0].split(":") : [], tail = g.length > 1 && g[1] ? g[1].split(":") : [];
  const full = head.concat(new Array(Math.max(0, 8 - head.length - tail.length)).fill("0"), tail).map((x) => x.padStart(4, "0")).join("");
  return full.split("").reverse().join(".") + ".ip6.arpa";
}

const SLOW = 12000;
async function run(tasks, onPart) {
  const out = {}, errors = {};
  await Promise.all(Object.entries(tasks).map(async ([k, fn]) => {
    try {
      const v = await Promise.race([fn(), new Promise((_, rej) => setTimeout(() => rej(new Error("timed out")), SLOW))]);
      if (v !== undefined) { out[k] = v; if (onPart) onPart(k, v, null); }
    } catch (e) { errors[k] = e.code === 429 ? "rate limited, try later" : (e.message || "failed").slice(0, 60); if (onPart) onPart(k, null, errors[k]); }
  }));
  if (Object.keys(errors).length) out.errors = errors;
  return out;
}

async function lookupIp(ip, opts, onPart) {
  const tasks = {
    network: async () => {
      const d = await ripe("prefix-overview", ip), a = d.asns || [];
      const n = { prefix: d.resource, asn: a.map((x) => "AS" + x.asn), holder: a[0] && a[0].holder };
      if (a[0]) { try { n.rpki = (await ripe("rpki-validation", a[0].asn + "&prefix=" + encodeURIComponent(d.resource))).status; } catch (e) {} }
      return n;
    },
    geo: async () => {
      const d = await getJSON("https://ipwho.is/" + encodeURIComponent(ip), 24 * H);
      if (d.success === false) throw new Error(d.message || "no data");
      const c = d.connection || {};
      return { country: d.country, cc: d.country_code, region: d.region, city: d.city, isp: c.isp };
    },
    rdns: () => doh(reversePtr(ip), "PTR"),
    abuse: async () => ((await ripe("abuse-contact-finder", ip)).abuse_contacts || [])[0],
    lists: async () => {
      const hits = [];
      const tor = (await getText("https://check.torproject.org/torbulkexitlist", 6 * H)).split("\n");
      if (tor.indexOf(ip) >= 0) hits.push({ list: "Tor exit nodes", kind: "proxy", note: "published by the Tor Project" });
      const feodo = await getJSON("https://feodotracker.abuse.ch/downloads/ipblocklist.json", H);
      const f = feodo.find((x) => x.ip_address === ip);
      if (f) hits.push({ list: "abuse.ch Feodo Tracker", kind: "malware C2", note: f.malware + ", " + f.status });
      return hits;
    },
    greynoise: async () => {
      const key = opts.greynoiseKey;
      try {
        const d = await getJSON("https://api.greynoise.io/v3/community/" + encodeURIComponent(ip), 12 * H, key ? { key: key } : {});
        return { seen: !!(d.noise || d.riot), classification: d.classification, riot: !!d.riot, name: d.name !== "unknown" ? d.name : null, link: d.link };
      } catch (e) { if (e.code === 404) return { seen: false }; throw e; }
    },
    otx: async () => {
      const d = await getJSON("https://otx.alienvault.com/api/v1/indicators/" + (ip.indexOf(":") >= 0 ? "IPv6" : "IPv4") + "/" + encodeURIComponent(ip) + "/general", 12 * H);
      return { pulses: (d.pulse_info || {}).count || 0, link: "https://otx.alienvault.com/indicator/ip/" + ip };
    },
  };
  return run(tasks, onPart);
}

async function lookupDomain(d, opts, onPart) {
  const dns = async () => {
    const r = {};
    await Promise.all(["A", "AAAA", "NS", "MX"].map(async (t) => { try { const v = await doh(d, t); if (v.length) r[t] = v; } catch (e) {} }));
    try { r.spf = (await doh(d, "TXT")).some((x) => x.indexOf("v=spf1") >= 0); } catch (e) {}
    return r;
  };
  return run({
    dns: dns,
    registration: async () => {
      const j = await getJSON("https://rdap.org/domain/" + encodeURIComponent(d), 6 * H);
      const ev = {}; (j.events || []).forEach((e) => { ev[e.eventAction] = (e.eventDate || "").slice(0, 10); });
      let reg = null; (j.entities || []).forEach((e) => { if ((e.roles || []).indexOf("registrar") >= 0) ((e.vcardArray || [0, []])[1] || []).forEach((i) => { if (i[0] === "fn") reg = i[3]; }); });
      return { registrar: reg, created: ev.registration, expires: ev.expiration, status: j.status || [] };
    },
    otx: async () => {
      const j = await getJSON("https://otx.alienvault.com/api/v1/indicators/domain/" + encodeURIComponent(d) + "/general", 12 * H);
      return { pulses: (j.pulse_info || {}).count || 0, link: "https://otx.alienvault.com/indicator/domain/" + d };
    },
  }, onPart);
}

async function lookupVt(kind, value, key) {
  if (!key) throw new Error("add your VirusTotal key in the Kyanet Lens options");
  const j = await getJSON("https://www.virustotal.com/api/v3/" + (kind === "ip" ? "ip_addresses/" : "domains/") + encodeURIComponent(value), 6 * H, { "x-apikey": key });
  const st = ((j.data || {}).attributes || {}).last_analysis_stats || {};
  return { malicious: st.malicious || 0, suspicious: st.suspicious || 0, harmless: st.harmless || 0, link: "https://www.virustotal.com/gui/" + (kind === "ip" ? "ip-address/" : "domain/") + value };
}

function verdict(r, kind) {
  let score = 0; const why = [];
  (r.lists || []).forEach((h) => { score += h.kind === "malware C2" ? 3 : 2; why.push(h.list); });
  const g = r.greynoise || {};
  if (g.classification === "malicious") { score += 2; why.push("GreyNoise: malicious scanner"); }
  else if (g.riot) score -= 1;
  if (kind === "ip" && r.otx && r.otx.pulses >= 10) { score += 1; why.push(r.otx.pulses + " OTX pulses"); }
  return { label: score >= 4 ? "high" : score >= 2 ? "medium" : score >= 1 ? "low" : "clean", reasons: why };
}

api.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || (msg.type !== "lookup" && msg.type !== "vt")) return false;
  const value = String(msg.value || "").slice(0, 80), kind = msg.kind === "domain" ? "domain" : "ip";
  (async () => {
    const o = await api.storage.local.get({ greynoiseKey: "", vtKey: "" });
    if (msg.type === "vt") {
      try { return { vt: await lookupVt(kind, value, o.vtKey) }; } catch (e) { return { error: e.message || "failed" }; }
    }
    const r = kind === "ip" ? await lookupIp(value, o) : await lookupDomain(value, o);
    r.kind = kind; r.value = value; r.threat = verdict(r, kind);
    return r;
  })().then(sendResponse, (e) => sendResponse({ error: String(e && e.message || e) }));
  return true;
});

// Streaming lookups: each source is posted to the card as soon as it answers.
api.runtime.onConnect.addListener((port) => {
  if (port.name !== "lookup") return;
  port.onMessage.addListener(async (msg) => {
    const value = String(msg.value || "").slice(0, 80), kind = msg.kind === "domain" ? "domain" : "ip";
    const send = (m) => { try { port.postMessage(m); } catch (e) {} };
    try {
      const o = await api.storage.local.get({ greynoiseKey: "", vtKey: "" });
      const r = await (kind === "ip" ? lookupIp : lookupDomain)(value, o, (k, v, err) => send({ part: k, v: v, err: err }));
      r.kind = kind; r.value = value; r.threat = verdict(r, kind);
      send({ done: true, threat: r.threat });
    } catch (e) { send({ done: true, error: String(e && e.message || e) }); }
  });
});
