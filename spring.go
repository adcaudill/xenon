package xenon

import (
	"html"
	"net/http"
	"strings"
)

// The Spring pages bind request parameters to a handler's object the way
// Spring MVC does, following dotted names through properties (scenario
// spring4shell). The vulnerable one lets names start with class., as
// Spring before 5.3.18 did on JDK 9 and later, so
// class.module.classLoader.resources.context.parent.pipeline.first reaches
// Tomcat's access log valve: a value a property can't take (a boolean given
// "yes please") is a 400, and unknown properties are ignored. The safe twin
// ignores class.*, as fixed Spring does.
//
// Nothing is stored: the object graph is a fixed model, and values that
// would be accepted are discarded. It is not exploitable.

// beanProp is a property in the model: a nested object, or a leaf of a type.
type beanProp struct {
	kind  string // "object", "boolean", "string", "int"
	props map[string]beanProp
}

func object(props map[string]beanProp) beanProp { return beanProp{kind: "object", props: props} }

var (
	boolProp   = beanProp{kind: "boolean"}
	stringProp = beanProp{kind: "string"}
	intProp    = beanProp{kind: "int"}
)

// greetingBean is the handler's object, with what Spring could reach from
// it on Tomcat (a few of each object's properties).
var greetingBean = object(map[string]beanProp{
	"name": stringProp,
	"class": object(map[string]beanProp{"module": object(map[string]beanProp{"classLoader": object(map[string]beanProp{
		"DefaultAssertionStatus": boolProp,
		"resources": object(map[string]beanProp{"context": object(map[string]beanProp{
			"reloadable": boolProp,
			"parent": object(map[string]beanProp{"pipeline": object(map[string]beanProp{"first": object(map[string]beanProp{
				"rotatable": boolProp, "buffered": boolProp, "maxDays": intProp,
				"pattern": stringProp, "suffix": stringProp, "prefix": stringProp, "directory": stringProp,
			})})}),
		})}),
	})})}),
})

// convertible reports whether Spring converts v to kind.
func convertible(kind, v string) bool {
	switch kind {
	case "boolean":
		switch strings.ToLower(v) {
		case "true", "false", "on", "off", "yes", "no", "1", "0":
			return true
		}
		return false
	case "int":
		for _, c := range v {
			if c < '0' || c > '9' {
				return false
			}
		}
		return v != ""
	}
	return true
}

// bindError returns the binding error for a parameter, or "": unknown
// properties are ignored, and convertible values are accepted (and
// discarded).
func bindError(name, value string, safe bool) string {
	if safe && (strings.HasPrefix(name, "class.") || strings.Contains(name, ".class.")) {
		return ""
	}
	p := greetingBean
	for _, part := range strings.Split(name, ".") {
		next, ok := p.props[part]
		if !ok || p.kind != "object" {
			return ""
		}
		p = next
	}
	if p.kind == "object" || convertible(p.kind, value) {
		return ""
	}
	return "Failed to convert value of type 'java.lang.String' to required type '" + p.kind + "' for property '" + name + "'"
}

func springGreeting(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		for name, vs := range r.Form {
			for _, v := range vs {
				if msg := bindError(name, v, safe); msg != "" {
					w.Header().Set("Content-Type", "text/html;charset=utf-8")
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`<!doctype html><html lang="en"><head><title>HTTP Status 400 – Bad Request</title></head>` +
						`<body><h1>HTTP Status 400 – Bad Request</h1><p>` + html.EscapeString(msg) + `</p></body></html>`))
					return
				}
			}
		}
		name := r.Form.Get("name")
		if name == "" {
			name = "world"
		}
		render(w, http.StatusOK, "Greeting", backLink+"<h1>Hello, "+html.EscapeString(name)+"</h1>")
	}
}

func springRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/spring/greeting", springGreeting(false))
	mux.HandleFunc("/safe/spring/greeting", springGreeting(true))
}
