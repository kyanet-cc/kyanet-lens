const test = require("node:test"), assert = require("node:assert");
const { find, validV6 } = require("../src/detect.js");
const vals = (t) => find(t).map((x) => x.kind + ":" + x.value);
test("public IPv4 only", () => {
  assert.deepEqual(vals("seen 185.220.101.1 and 10.0.0.1 and 192.168.1.1 and 8.8.8.8."), ["ip:185.220.101.1", "ip:8.8.8.8"]);
});
test("not inside versions, longer numbers or words", () => {
  assert.deepEqual(vals("v1.2.3.4.5 and 1.2.3.4.5.6"), []);
  assert.deepEqual(vals("version 300.1.1.1"), []);
});
test("domains need a real TLD, skip files and emails", () => {
  assert.deepEqual(vals("open index.html, main.py, app.js and README.md"), []);
  assert.deepEqual(vals("visit Example.COM or sub.evil-site.io/path"), ["domain:example.com", "domain:sub.evil-site.io"]);
  assert.deepEqual(vals("mail bob@example.org"), []);
});
test("IPv6", () => {
  assert.deepEqual(vals("addr 2606:4700:4700::1111 here"), ["ip:2606:4700:4700::1111"]);
  assert.deepEqual(vals("time 12:30:45 and ::1 and fe80::1 and 2001:db8::1"), []);
  assert.ok(validV6("2001:4860:4860:0:0:0:0:8888"));
  assert.ok(!validV6("1:2:3"));
});
test("no overlap between an IP and a domain", () => {
  assert.deepEqual(vals("1.2.3.4.example.com"), ["domain:1.2.3.4.example.com"]);
});
