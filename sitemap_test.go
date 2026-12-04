package xenon

import (
	"compress/gzip"
	"io"
	"strings"
	"testing"
)

func TestSitemaps(t *testing.T) {
	srv := newServer(t)
	robots := get(t, srv, "/robots.txt").body
	if !strings.Contains(robots, "Sitemap: "+srv.URL+"/sitemap_index.xml") {
		t.Errorf("robots.txt:\n%s", robots)
	}
	if index := get(t, srv, "/sitemap_index.xml").body; !strings.Contains(index, srv.URL+"/sitemaps/archive.xml.gz") {
		t.Errorf("index:\n%s", index)
	}

	resp, err := srv.Client().Get(srv.URL + "/sitemaps/archive.xml.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	zr, err := gzip.NewReader(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	archive, _ := io.ReadAll(zr)
	if !strings.Contains(string(archive), srv.URL+"/archive/entry?title=") {
		t.Errorf("archive sitemap:\n%s", archive)
	}

	if body := get(t, srv, "/archive/entry?title=%3Cb%3Ex").body; !strings.Contains(body, "<h2><b>x</h2>") {
		t.Errorf("archive entry should reflect raw input")
	}
	if body := get(t, srv, "/safe/archive/entry?title=%3Cb%3Ex").body; !strings.Contains(body, "<h2>&lt;b&gt;x</h2>") {
		t.Errorf("safe archive entry should encode input")
	}
}
