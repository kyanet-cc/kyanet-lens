var api = typeof browser !== "undefined" ? browser : chrome;
var $ = function (i) { return document.getElementById(i); };
api.storage.local.get({ enabled: true, blocked: [], vtKey: "", greynoiseKey: "" }).then(function (o) {
  $("en").checked = o.enabled; $("bl").value = (o.blocked || []).join("\n"); $("vt").value = o.vtKey; $("gn").value = o.greynoiseKey;
});
$("save").onclick = function () {
  api.storage.local.set({ enabled: $("en").checked, blocked: $("bl").value.split(/\s+/).map(function (x) { return x.trim().toLowerCase(); }).filter(Boolean), vtKey: $("vt").value.trim(), greynoiseKey: $("gn").value.trim() })
    .then(function () { $("ok").textContent = "Saved. Reload open tabs to apply."; });
};
