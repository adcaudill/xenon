package xenon

import (
	"fmt"
	"html"
	"net/http"
	"strconv"
	"strings"
)

// Detailed error message scenarios. The traces are canned text: nothing
// actually fails.

// legacyReport shows an ASP.NET "yellow screen of death" with a stack trace
// (scenario error-aspnet-ysod).
func (a *app) legacyReport(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusInternalServerError)
	_, _ = w.Write([]byte(`<html><head><title>Object reference not set to an instance of an object.</title></head><body>
<h1>Server Error in '/' Application.<hr width=100% size=1 color=silver></h1>
<h2><i>Object reference not set to an instance of an object.</i></h2>
<b>Description: </b>An unhandled exception occurred during the execution of the current web request.<br><br>
<b>Exception Details: </b>System.NullReferenceException: Object reference not set to an instance of an object.<br><br>
<b>Stack Trace:</b><br><br>
<pre>[NullReferenceException: Object reference not set to an instance of an object.]
   Xenon.Legacy.Report.Page_Load(Object sender, EventArgs e) in C:\inetpub\xenon\legacy\Report.aspx.cs:line 42
   System.Web.UI.Control.OnLoad(EventArgs e) +95
   System.Web.UI.Page.ProcessRequestMain(Boolean includeStagesBeforeAsyncPoint, Boolean includeStagesAfterAsyncPoint) +2952
</pre>
<b>Version Information:</b>&nbsp;Microsoft .NET Framework Version:4.0.30319; ASP.NET Version:4.8.4465.0
</body></html>`))
}

// apiOrders fails with a Python traceback (scenario error-python-traceback).
func (a *app) apiOrders(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusInternalServerError)
	_, _ = w.Write([]byte(`Traceback (most recent call last):
  File "/srv/xenon/api/orders.py", line 18, in list_orders
    customer = session["customer_id"]
KeyError: 'customer_id'
`))
}

// safeAPIOrders fails with a generic message (scenario error-python-traceback-safe).
func (a *app) safeAPIOrders(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusInternalServerError)
	_, _ = w.Write([]byte(`{"error":"internal error","reference":"c0ffee42"}`))
}

func calendarBody(month int) string {
	return backLink + fmt.Sprintf(`<h1>Calendar</h1><p>Showing events for month %d.</p>
<p><a href="?month=%d">Next month</a></p>`, month, month%12+1)
}

// calendar parses month without validation; non-numeric input produces a
// Java stack trace (scenario error-java-probe). Only scanner input triggers it.
func (a *app) calendar(w http.ResponseWriter, r *http.Request) {
	raw := r.URL.Query().Get("month")
	month, err := strconv.Atoi(raw)
	if err != nil {
		w.Header().Set("Content-Type", "text/html;charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`<!doctype html><html><head><title>HTTP Status 500 – Internal Server Error</title></head><body>` +
			`<h1>HTTP Status 500 – Internal Server Error</h1><hr class="line" /><p><b>Exception</b></p><pre>` +
			`java.lang.NumberFormatException: For input string: &quot;` + html.EscapeString(strings.TrimSpace(raw)) + `&quot;
	java.base/java.lang.NumberFormatException.forInputString(NumberFormatException.java:67)
	java.base/java.lang.Integer.parseInt(Integer.java:668)
	com.xenon.calendar.CalendarServlet.doGet(CalendarServlet.java:41)
	javax.servlet.http.HttpServlet.service(HttpServlet.java:670)</pre></body></html>`))
		return
	}
	render(w, http.StatusOK, "Xenon Calendar", calendarBody(month))
}

// safeCalendar validates month (scenario error-java-probe-safe).
func (a *app) safeCalendar(w http.ResponseWriter, r *http.Request) {
	month, err := strconv.Atoi(r.URL.Query().Get("month"))
	if err != nil || month < 1 || month > 12 {
		render(w, http.StatusBadRequest, "Xenon Calendar", backLink+alertError("Error:", "Please choose a month from 1 to 12."))
		return
	}
	render(w, http.StatusOK, "Xenon Calendar", calendarBody(month))
}
