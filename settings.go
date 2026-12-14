package xenon

import (
	"encoding/json"
	"net/http"
	"sync"
)

// The members' settings page is drawn by its script from a JSON API: the
// form edits display_name alone, and saves with a PUT of it. The vulnerable
// API assigns every field the request names, so a request can set bio,
// theme, role, or is_admin, which the form never sends (scenario
// mass-assignment); the safe one assigns display_name and ignores the rest.

// memberSettings is one member's settings.
type memberSettings struct {
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
	Bio         string `json:"bio"`
	Theme       string `json:"theme"`
	Role        string `json:"role"`
	IsAdmin     bool   `json:"is_admin"`
}

const settingsScript = `(function () {
  const base = location.pathname.replace(/settings$/, "");
  const app = document.getElementById("app");
  fetch(base + "api/settings").then((r) => r.json()).then((s) => {
    const form = document.createElement("form");
    const label = document.createElement("label");
    label.textContent = "Display name ";
    const input = document.createElement("input");
    input.name = "display_name";
    input.value = s.display_name;
    label.appendChild(input);
    const save = document.createElement("button");
    save.type = "submit";
    save.textContent = "Save";
    form.append(label, save);
    form.addEventListener("submit", (e) => {
      e.preventDefault();
      fetch(base + "api/settings", {method: "PUT", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({display_name: input.value})});
    });
    const who = document.createElement("p");
    who.textContent = "Signed in as " + s.username + ".";
    app.append(who, form);
  });
})();
`

func (a *app) settingsRoutes(mux *http.ServeMux) {
	for _, safe := range []bool{false, true} {
		base := "/members/"
		if safe {
			base = "/safe/members/"
		}
		var mu sync.Mutex
		all := map[string]*memberSettings{}
		get := func(user string) *memberSettings {
			s, ok := all[user]
			if !ok {
				s = &memberSettings{Username: user, DisplayName: user, Bio: "", Theme: "light", Role: "member"}
				all[user] = s
			}
			return s
		}
		mux.HandleFunc("GET "+base+"settings", func(w http.ResponseWriter, r *http.Request) {
			if a.settingsMember(w, r) == "" {
				return
			}
			render(w, http.StatusOK, "Settings", backLink+`<h1>Settings</h1><div id="app"></div><script src="`+base+`settings.js"></script>`)
		})
		mux.HandleFunc("GET "+base+"settings.js", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
			_, _ = w.Write([]byte(settingsScript))
		})
		mux.HandleFunc("GET "+base+"api/settings", func(w http.ResponseWriter, r *http.Request) {
			user := a.settingsMember(w, r)
			if user == "" {
				return
			}
			mu.Lock()
			s := *get(user)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			_ = json.NewEncoder(w).Encode(s)
		})
		mux.HandleFunc("PUT "+base+"api/settings", func(w http.ResponseWriter, r *http.Request) {
			user := a.settingsMember(w, r)
			if user == "" {
				return
			}
			var in map[string]json.RawMessage
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&in); err != nil {
				http.Error(w, "invalid JSON", http.StatusBadRequest)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			s := get(user)
			if v, ok := in["display_name"]; ok {
				_ = json.Unmarshal(v, &s.DisplayName)
			}
			if !safe {
				// Every field the request names (the scenario's flaw).
				for k, v := range in {
					switch k {
					case "bio":
						_ = json.Unmarshal(v, &s.Bio)
					case "theme":
						_ = json.Unmarshal(v, &s.Theme)
					case "role":
						_ = json.Unmarshal(v, &s.Role)
					case "is_admin":
						_ = json.Unmarshal(v, &s.IsAdmin)
					}
				}
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			_ = json.NewEncoder(w).Encode(s)
		})
	}
}

// settingsMember is member without counting toward SessionRequests: the
// settings page's script, and its API, would spend the short sessions of
// scenario session-expiry on pages that scenario isn't about.
func (a *app) settingsMember(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie("session"); err == nil {
		if user, ok := a.sessions.Load(c.Value); ok {
			return user.(string)
		}
	}
	http.Redirect(w, r, "/login", http.StatusFound)
	return ""
}
