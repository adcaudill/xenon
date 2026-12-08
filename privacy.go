package xenon

import (
	"html"
	"net/http"
)

// Pages whose scripts send what visitors type to "third parties": the
// same server, reached as localhost (where xenon is usually visited as
// 127.0.0.1 or its own host name), at the paths the real services use.
// Nothing is kept: the collection endpoints answer 204 and discard what
// they get. The safe twins send the same requests without the data.
//
//   - /join: a sign-up form recorded by a session replay script (FullStory's
//     path), inputs unmasked, the password field a text field styled to
//     look masked (scenario privacy-replay-inputs).
//   - /password/new?token=: a page view with the page's URL, its reset token
//     included (Google Analytics' path; privacy-token-analytics).
//   - /benefits/enroll: a form whose values go into analytics events
//     (Segment's path): a Social Security number and a diagnosis
//     (privacy-sensitive-events).
//   - /subscribe: an ad pixel's matching, a SHA-256 of the email address
//     (Meta's path; privacy-hashed-email): an observation, not a finding.

// thirdPartyJS is where the scripts send: this server, as localhost.
const thirdPartyJS = `const tp = location.protocol + "//localhost:" + (location.port || (location.protocol === "https:" ? "443" : "80"));
const safe = location.pathname.startsWith("/safe/");`

func privacyPage(w http.ResponseWriter, title string, safe bool, body, script string) {
	if safe {
		title += " (safe)"
	}
	render(w, http.StatusOK, title, backLink+`<h1>`+html.EscapeString(title)+`</h1>`+body+`<script>`+thirdPartyJS+script+`</script>`)
}

func (a *app) privacyJoin(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		pw := `type="text" style="-webkit-text-security: disc"` //nolint:gosec // a form field's attributes
		if safe {
			pw = `type="password"`
		}
		privacyPage(w, "Join", safe, `<form onsubmit="return false">
<label>Full name <input type="text" name="full_name" autocomplete="name" /></label>
<label>Email <input type="email" name="email" /></label>
<label>Password <input `+pw+` name="password" autocomplete="new-password" /></label>
<input type="submit" value="Join" /></form>`, `
const events = [];
document.querySelectorAll("input").forEach((el) => el.addEventListener("input", () =>
  events.push({type: "input", name: el.name, text: safe ? "*".repeat(el.value.length) : el.value})));
const flush = () => { if (events.length) navigator.sendBeacon(tp + "/rec/bundle?OrgId=XENON", JSON.stringify({evts: events.splice(0)})); };
setInterval(flush, 1000);
addEventListener("pagehide", flush);`)
	}
}

func (a *app) privacyReset(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		privacyPage(w, "Choose a New Password", safe, `<p>Choose a new password for your account.</p>`, `
const page = safe ? location.origin + location.pathname : location.href;
navigator.sendBeacon(tp + "/g/collect?v=2&tid=G-XENON00000&en=page_view&dl=" + encodeURIComponent(page) + "&dt=" + encodeURIComponent(document.title));`)
	}
}

func (a *app) privacyEnroll(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		privacyPage(w, "Benefits Enrollment", safe, `<form onsubmit="return false">
<label>Social Security number <input type="text" name="ssn" /></label>
<label>Diagnosis <input type="text" name="diagnosis" /></label>
<input type="submit" value="Enroll" /></form>`, `
document.querySelectorAll("input[name]").forEach((el) => el.addEventListener("change", () => {
  const properties = {field: el.name};
  if (!safe) properties.value = el.value;
  fetch(tp + "/v1/t", {method: "POST", keepalive: true, headers: {"Content-Type": "text/plain"},
    body: JSON.stringify({type: "track", event: "Enrollment Field Completed", properties})});
}));`)
	}
}

func (a *app) privacySubscribe(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		privacyPage(w, "Subscribe", safe, `<form onsubmit="return false">
<label>Email <input type="email" name="email" /></label>
<input type="submit" value="Subscribe" /></form>`, `
document.querySelector("input[name=email]").addEventListener("change", async (e) => {
  let match = "";
  if (!safe) {
    const h = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(e.target.value.trim().toLowerCase()));
    match = "&ud[em]=" + Array.from(new Uint8Array(h)).map((b) => b.toString(16).padStart(2, "0")).join("");
  }
  new Image().src = tp + "/tr?id=1234567890&ev=Lead" + match;
});`)
	}
}

// collect is the "third parties'" collection endpoints: what they get is
// discarded.
func collect(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.WriteHeader(http.StatusNoContent)
}
