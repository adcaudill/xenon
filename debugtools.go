package xenon

import (
	"encoding/base64"
	"net/http"
	"strings"
)

// Debug output and tools left on: a report page whose logger sends its log
// in an X-ChromeLogger-Data header (scenario debug-chromelogger), and
// Clockwork recording requests, its store readable by the ID each
// response gives (scenario debug-clockwork). The logged values and the
// stored record are made up.

const clockworkID = "1797214962-3521-1798397344"

func (a *app) reportsDaily(w http.ResponseWriter, _ *http.Request) {
	log := `{"version":"4.1.0","columns":["log","backtrace","type"],"rows":[[["Report query",` +
		`{"sql":"SELECT * FROM orders WHERE day = ?"}],"/srv/xenon/reports.php : 41",""]]}`
	w.Header().Set("X-ChromeLogger-Data", base64.StdEncoding.EncodeToString([]byte(log)))
	render(w, http.StatusOK, "Xenon Reports", backLink+"<h1>Daily report</h1><p>No orders today.</p>")
}

// safeReportsDaily logs on the server only.
func (a *app) safeReportsDaily(w http.ResponseWriter, _ *http.Request) {
	render(w, http.StatusOK, "Xenon Reports", backLink+"<h1>Daily report</h1><p>No orders today.</p>")
}

func (a *app) shopOffers(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("X-Clockwork-Id", clockworkID)
	w.Header().Set("X-Clockwork-Version", "5.3.5")
	render(w, http.StatusOK, "Xenon Offers", backLink+"<h1>Offers</h1><p>10% off this week.</p>")
}

func (a *app) clockworkRecord(w http.ResponseWriter, r *http.Request) {
	if strings.TrimPrefix(r.URL.Path, "/__clockwork/") != clockworkID {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"id":"` + clockworkID + `","method":"GET","uri":"/shop/offers","controller":"OffersController@index",` +
		`"responseStatus":200,"databaseQueries":[{"query":"SELECT * FROM offers","duration":1.2}]}`))
}
