package xenon

import (
	"strings"
	"testing"
)

func TestProxiedApp(t *testing.T) {
	srv := newServer(t)
	host := strings.TrimPrefix(srv.URL, "http://")
	uds := strings.Repeat("A", 4096)
	for _, base := range []string{"/app/", "/safe/app/"} {
		safe := strings.HasPrefix(base, "/safe")
		must(t, get(t, srv, base), 200, "Customer App")
		r := get(t, srv, base+"?unix:"+uds+"|http://"+host+base+"status")
		if strings.Contains(r.body, `"status":"ok"`) == safe {
			t.Errorf("%s probe: %d %s", base, r.status, r.body)
		}
		must(t, get(t, srv, base+"?unyx:"+uds+"|http://"+host+base+"status"), 200, "Customer App")
	}
	if r := get(t, srv, "/app/?unix:"+uds+"|http://example.com/"); r.status != 502 {
		t.Errorf("another host: %d", r.status)
	}
	if r := get(t, srv, "/app/?unix:AAAA|http://"+host+"/app/status"); strings.Contains(r.body, "status") && r.status == 200 && strings.Contains(r.body, `"ok"`) {
		t.Errorf("short socket path honoured: %s", r.body)
	}
}
