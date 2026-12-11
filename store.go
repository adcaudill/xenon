package xenon

import (
	"fmt"
	"html"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
)

// The goods store: item pages, as a shopping site shows them, with a section that
// is different on every load: four "customers also viewed" products picked
// at random from forty, and how many people are viewing the item now. A
// scanner comparing two responses sees them differ whatever it sent; it
// must still tell an injection's difference from the section's
// (scenarios store-sqli-boolean, store-item-safe, store-search-safe).

var storeNames = []string{"Argon", "Krypton", "Radon", "Neon", "Helium", "Xenon", "Oganesson", "Nitrogen"}
var storeKinds = []string{"Lamp", "Canister", "Sampler", "Detector", "Kit", "Tube", "Sensor", "Bulb", "Valve", "Gauge"}

// storeProduct is product n of the forty.
func storeProduct(n int) (string, string) {
	name := storeNames[n%len(storeNames)] + " " + storeKinds[(n/len(storeNames)+n)%len(storeKinds)]
	return name, fmt.Sprintf("$%d.%02d", 5+n*3, (n*37)%100)
}

// storeSuggestions is the section that changes on every load.
func storeSuggestions() string {
	var b strings.Builder
	b.WriteString(`<section class="also-viewed"><h3>Customers also viewed</h3><ul>`)
	for _, n := range rand.Perm(40)[:4] { //nolint:gosec // a page that differs, not a secret
		name, price := storeProduct(n)
		fmt.Fprintf(&b, `<li><a href="/goods/item?id=%d">%s</a> <span class="price">%s</span></li>`, n+1, name, price)
	}
	fmt.Fprintf(&b, `</ul><p class="viewing">%d people are viewing this now</p></section>`, 2+rand.IntN(60)) //nolint:gosec // a page that differs, not a secret
	return b.String()
}

const storeIndex = backLink + `<h1>Xenon Goods</h1>
<ul class="links">
  <li><a href="%[1]s/item?id=3">An item</a></li>
  <li><a href="%[1]s/search?q=lamp">Search</a></li>
</ul>`

func storeHome(prefix string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		render(w, http.StatusOK, "Xenon Store", fmt.Sprintf(storeIndex, prefix)+storeSuggestions())
	}
}

func renderStoreItem(w http.ResponseWriter, n int, found bool) {
	body := backLink + `<h1>Item</h1>`
	if found && n >= 1 && n <= 40 {
		name, price := storeProduct(n - 1)
		body += `<div class="item"><h2>` + html.EscapeString(name) + `</h2><p>Price: ` + price + `</p></div>`
	} else {
		body += `<p class="not-found">No item matches that ID.</p>`
	}
	render(w, http.StatusOK, "Xenon Store", body+storeSuggestions())
}

// storeItem simulates SELECT ... FROM items WHERE id = <id>, its errors
// hidden: only whether an item is shown says anything (scenario
// store-sqli-boolean). The safe twin parses the ID (store-item-safe).
func storeItem(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if n, err := strconv.Atoi(strings.TrimSpace(id)); err == nil {
			renderStoreItem(w, n, true)
			return
		}
		if !safe {
			if m := boolCond.FindStringSubmatch(id); m != nil {
				n, _ := strconv.Atoi(m[1])
				cond := m[3] == m[4]
				if strings.EqualFold(m[2], "or") {
					renderStoreItem(w, n, true) // a true OR, or the row itself
					return
				}
				renderStoreItem(w, n, cond)
				return
			}
		}
		renderStoreItem(w, 0, false)
	}
}

// storeSearch shows the query, escaped, and items whose name holds it
// (scenario store-search-safe).
func storeSearch(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	var hits []string
	for n := range 40 {
		if name, _ := storeProduct(n); q != "" && strings.Contains(strings.ToLower(name), strings.ToLower(q)) {
			hits = append(hits, `<li><a href="/goods/item?id=`+strconv.Itoa(n+1)+`">`+html.EscapeString(name)+`</a></li>`)
		}
	}
	body := backLink + `<h1>Search</h1><form method="get"><input name="q" value="` + html.EscapeString(q) + `"><button>Search</button></form>` +
		`<p>Results for ` + html.EscapeString(q) + `:</p><ul>` + strings.Join(hits, "") + `</ul>`
	render(w, http.StatusOK, "Xenon Store", body+storeSuggestions())
}
