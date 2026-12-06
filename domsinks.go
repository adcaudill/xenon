package xenon

import "net/http"

// Pages whose scripts put URL data, or unchecked web messages, into sinks
// other than HTML (scenarios dom-cookie, dom-storage, dom-websocket,
// dom-document-domain, dom-message), and a page whose query-string parser
// writes nested keys into an object, so __proto__ in a key reaches
// Object.prototype (scenario prototype-pollution). The WebSocket page
// connects only to a .invalid host by default; the scripts change nothing
// outside the visitor's own browser.

var domSinkPages = map[string]string{
	"/dom/lang": `var lang = new URLSearchParams(location.search).get("lang") || "en";
document.cookie = "lang=" + lang + "; path=/; SameSite=Lax";
document.getElementById("o").textContent = "Language: " + lang;`,
	"/safe/dom/lang": `var lang = new URLSearchParams(location.search).get("lang");
if (["en", "fr", "de"].indexOf(lang) < 0) { lang = "en"; }
document.cookie = "lang=" + encodeURIComponent(lang) + "; path=/; SameSite=Lax";
document.getElementById("o").textContent = "Language: " + lang;`,
	"/dom/theme": `var theme = decodeURIComponent(location.hash.slice(1));
if (theme) { localStorage.setItem("theme", theme); }
document.getElementById("o").textContent = "Theme: " + (localStorage.getItem("theme") || "light");`,
	"/dom/live": `var server = new URLSearchParams(location.search).get("server") || "feed.xenon.invalid";
try { var ws = new WebSocket("wss://" + server + "/prices"); ws.onerror = function () {}; } catch (e) {}
document.getElementById("o").textContent = "Live prices from " + server;`,
	"/dom/region": `var region = decodeURIComponent(location.hash.slice(1));
if (region) { try { document.domain = region; } catch (e) {} }
document.getElementById("o").textContent = "Region: " + (region || "default");`,
	"/dom/widget": `window.addEventListener("message", function (e) {
  document.getElementById("o").innerHTML = e.data;
});`,
	"/safe/dom/widget": `window.addEventListener("message", function (e) {
  if (e.origin !== location.origin) { return; }
  document.getElementById("o").textContent = e.data;
});`,
	"/dom/filters": `function setPath(obj, path, value) {
  var parts = path.replace(/\]/g, "").split(/\[|\./), o = obj;
  for (var i = 0; i < parts.length - 1; i++) { if (!o[parts[i]]) { o[parts[i]] = {}; } o = o[parts[i]]; }
  o[parts[parts.length - 1]] = value;
}
var filters = {};
location.search.slice(1).split("&").forEach(function (pair) {
  var kv = pair.split("=");
  if (kv[0]) { setPath(filters, decodeURIComponent(kv[0]), decodeURIComponent(kv[1] || "")); }
});
document.getElementById("o").textContent = "Filters: " + JSON.stringify(filters);`,
	"/safe/dom/filters": `function setPath(obj, path, value) {
  var parts = path.replace(/\]/g, "").split(/\[|\./), o = obj;
  for (var i = 0; i < parts.length; i++) {
    if (parts[i] === "__proto__" || parts[i] === "constructor" || parts[i] === "prototype") { return; }
  }
  for (var j = 0; j < parts.length - 1; j++) { if (!Object.prototype.hasOwnProperty.call(o, parts[j])) { o[parts[j]] = {}; } o = o[parts[j]]; }
  o[parts[parts.length - 1]] = value;
}
var filters = {};
location.search.slice(1).split("&").forEach(function (pair) {
  var kv = pair.split("=");
  if (kv[0]) { setPath(filters, decodeURIComponent(kv[0]), decodeURIComponent(kv[1] || "")); }
});
document.getElementById("o").textContent = "Filters: " + JSON.stringify(filters);`,
}

func domSinkRoutes(mux *http.ServeMux) {
	for path, script := range domSinkPages {
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, _ *http.Request) {
			render(w, http.StatusOK, "Xenon", backLink+`<div id="o"></div><script>`+script+`</script>`)
		})
	}
}
