package xenon

import (
	"net/url"
	"testing"
)

func TestSpringBinding(t *testing.T) {
	srv := newServer(t)
	const valve = "class.module.classLoader.resources.context.parent.pipeline.first"
	for _, c := range []struct {
		path, param string
		want        int
	}{
		{"/spring/greeting", "", 200},
		{"/spring/greeting", "class.module.classLoader.DefaultAssertionStatus=nope", 400},
		{"/spring/greeting", "class.module.classLoader.unknown=1", 200},
		{"/spring/greeting", valve + ".rotatable=nope", 400},
		{"/spring/greeting", valve + ".unknown=1", 200},
		{"/spring/greeting", valve + ".maxDays=nope", 400},
		{"/spring/greeting", valve + ".pattern=" + url.QueryEscape("%{x}i"), 200}, // accepted, discarded
		{"/safe/spring/greeting", "class.module.classLoader.DefaultAssertionStatus=nope", 200},
		{"/safe/spring/greeting", valve + ".rotatable=nope", 200},
	} {
		u := c.path + "?name=friend"
		if c.param != "" {
			u += "&" + c.param
		}
		if got := get(t, srv, u).status; got != c.want {
			t.Errorf("%s: %d, want %d", u, got, c.want)
		}
	}
}
