package xenon

import "testing"

func TestDownloadsAlias(t *testing.T) {
	srv := newServer(t)
	must(t, get(t, srv, "/brochures/brochure.txt"), 200, "brochure")
	must(t, get(t, srv, "/brochures../files/brochure.txt"), 200, "brochure")
	must(t, get(t, srv, "/brochures../.env"), 200, "DATABASE_URL")
	must(t, get(t, srv, "/brochures./brochure.txt"), 200, "brochure")
	if r := get(t, srv, "/brochures../../etc/passwd"); r.status == 200 {
		t.Errorf("above the site: %d %s", r.status, r.body)
	}
	must(t, get(t, srv, "/safe/brochures/brochure.txt"), 200, "brochure")
	for _, p := range []string{"/safe/brochures../files/brochure.txt", "/safe/brochures../.env"} {
		if r := get(t, srv, p); r.status != 404 {
			t.Errorf("%s: %d", p, r.status)
		}
	}
}
