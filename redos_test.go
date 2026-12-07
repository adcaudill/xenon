package xenon

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestUsernameCheck(t *testing.T) {
	srv := newServer(t)
	must(t, get(t, srv, "/username-check?username=alice"), 200, "alice is taken")
	slow := "/username-check?username=" + strings.Repeat("a", 26) + "!"
	if r := get(t, srv, slow); r.elapsed < 200*time.Millisecond {
		t.Errorf("26 letters and ! took %v", r.elapsed)
	}
	// Capped at MaxSleep (300ms here).
	if r := get(t, srv, "/username-check?username="+strings.Repeat("a", 60)+"!"); r.elapsed > 2*time.Second {
		t.Errorf("not capped: %v", r.elapsed)
	}
	for _, p := range []string{
		"/username-check?username=" + strings.Repeat("a", 26),            // matches
		"/username-check?username=" + strings.Repeat("a!", 13),           // no long run
		"/safe/username-check?username=" + strings.Repeat("a", 26) + "!", // the safe twin
	} {
		if r := get(t, srv, p); r.elapsed > 100*time.Millisecond {
			t.Errorf("%s took %v", p, r.elapsed)
		}
	}
}

func TestPressReleases(t *testing.T) {
	srv := newServer(t)
	inm := func(path, v string) result {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		req.Header.Set("If-None-Match", v)
		start := time.Now()
		resp, err := noRedirect.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return read(t, resp, start)
	}
	r := get(t, srv, "/press-releases")
	must(t, r, 200, "Press Releases")
	if r.header.Get("ETag") == "" {
		t.Error("no ETag")
	}
	if r := inm("/press-releases", `"x", "press-v1"`); r.status != http.StatusNotModified {
		t.Errorf("matching tag: %d", r.status)
	}
	spaces := "x" + strings.Repeat(" ", 16000) + "x,"
	if r := inm("/press-releases", spaces); r.elapsed < 200*time.Millisecond {
		t.Errorf("16,000 spaces took %v", r.elapsed)
	}
	if r := inm("/press-releases", strings.Repeat("x", 16001)+"x,"); r.elapsed > 100*time.Millisecond {
		t.Errorf("the control took %v", r.elapsed)
	}
	if r := inm("/safe/press-releases", spaces); r.elapsed > 100*time.Millisecond {
		t.Errorf("the safe twin took %v", r.elapsed)
	}
}
