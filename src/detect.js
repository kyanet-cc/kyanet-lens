// Finds IPv4, IPv6 and domain names in text. Pure functions, no DOM, unit-tested in Node.
(function (root) {
  var TLDS = new Set(("com net org io dev app co uk de fr nl ru cn jp br in au ca us eu info biz xyz online site tech cloud me tv gg cc to ly ai gov edu mil int " +
    "es it se no fi dk pl cz at ch be pt gr tr ua ro hu bg sk si hr lt lv ee is ie nz za mx ar cl pe kr tw hk sg id my th vn ph pk bd ir il ae sa eg ng ke " +
    "top icu vip club shop store blog news live link click work space website page host pro name mobi tk ml ga cf gq su cyou cfd buzz fun wiki agency network " +
    "systems solutions services digital email zone today world group center support social tools tools").split(/\s+/));
  var IP4 = /(?<![\w.-])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\w-]|\.\d)/g;
  var IP6 = /(?<![\w:.])[0-9a-f:]{3,39}(?![\w:])/gi;
  var DOM = /(?<![\w@.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?![\w-]|\.\w)/gi;

  function validV6(s) {
    if (!/^[0-9a-f:]+$/i.test(s) || s.indexOf(":::") >= 0) return false;
    var dbl = s.split("::").length - 1;
    if (dbl > 1) return false;
    var groups = s.split(":").filter(function (x) { return x.length; });
    if (groups.some(function (g) { return g.length > 4; })) return false;
    if (dbl) return groups.length < 8;
    return s.split(":").length === 8 && groups.length === 8;
  }
  function isPublicV4(s) {
    var p = s.split(".").map(Number);
    if (p[0] === 0 || p[0] === 10 || p[0] === 127 || p[0] >= 224) return false;
    if (p[0] === 169 && p[1] === 254) return false;
    if (p[0] === 172 && p[1] >= 16 && p[1] <= 31) return false;
    if (p[0] === 192 && p[1] === 168) return false;
    if (p[0] === 100 && p[1] >= 64 && p[1] <= 127) return false;
    return true;
  }
  function isPublicV6(s) {
    var l = s.toLowerCase();
    return !(l === "::" || l === "::1" || /^f[cd]/.test(l) || /^fe[89ab]/.test(l) || /^ff/.test(l) || /^2001:0?db8/.test(l));
  }
  // Returns [{start, end, value, kind}] sorted by position, non-overlapping.
  function find(text) {
    var out = [], m;
    if (!text || text.length < 4 || text.length > 20000) return out;
    IP4.lastIndex = 0;
    while ((m = IP4.exec(text))) if (isPublicV4(m[0])) out.push({ start: m.index, end: m.index + m[0].length, value: m[0], kind: "ip" });
    IP6.lastIndex = 0;
    while ((m = IP6.exec(text))) if (m[0].split(":").length > 2 && validV6(m[0]) && isPublicV6(m[0])) out.push({ start: m.index, end: m.index + m[0].length, value: m[0].toLowerCase(), kind: "ip" });
    DOM.lastIndex = 0;
    while ((m = DOM.exec(text))) {
      var d = m[0].toLowerCase(), tld = d.slice(d.lastIndexOf(".") + 1);
      if (!TLDS.has(tld) || /^\d+(\.\d+)+$/.test(d)) continue;
      out.push({ start: m.index, end: m.index + m[0].length, value: d, kind: "domain" });
    }
    out.sort(function (a, b) { return a.start - b.start || b.end - a.end; });
    var res = [], last = -1;
    out.forEach(function (x) { if (x.start >= last) { res.push(x); last = x.end; } });
    return res;
  }
  var api = { find: find, validV6: validV6, isPublicV4: isPublicV4 };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.KyanetDetect = api;
})(typeof self !== "undefined" ? self : this);
