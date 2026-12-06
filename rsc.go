package xenon

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// The RSC pages look like Next.js App Router pages (the router's Vary
// header, inline Flight data) and answer Server Action requests the way
// React Server Components decode them (scenario react2shell). The
// vulnerable page resolves a reference path such as "$1:a:b" by reading
// each property in turn, inherited ones included, so a path reaches
// Object and Function through "constructor"; reading from undefined fails
// with a Flight error chunk, as React does. The safe twin skips properties
// an object doesn't have itself, as the fix (React 19.2.1) does.
//
// Nothing is evaluated: values are a fixed model of an empty object,
// Object, and Function, with no code behind them. It is not exploitable.

// jsCtor stands for a constructor function (Object or Function).
type jsCtor string

// undefined is JavaScript's undefined.
type undefinedT struct{}

var undefined = undefinedT{}

// errReadUndefined is reading a property of undefined.
var errReadUndefined = fmt.Errorf("cannot read properties of undefined")

// jsGet reads key from v, following the prototype unless ownOnly (then a
// missing own property leaves v unchanged, as the fix does).
func jsGet(v any, key string, ownOnly bool) (any, error) {
	switch x := v.(type) {
	case undefinedT:
		if ownOnly {
			return v, nil
		}
		return nil, errReadUndefined
	case map[string]any:
		if val, ok := x[key]; ok {
			if val == nil {
				return undefined, nil
			}
			return val, nil
		}
		if ownOnly {
			return v, nil
		}
		if key == "constructor" {
			return jsCtor("Object"), nil
		}
		return undefined, nil
	case jsCtor:
		if ownOnly {
			return v, nil
		}
		switch key {
		case "constructor":
			return jsCtor("Function"), nil
		case "name":
			return string(x), nil
		}
		return undefined, nil
	case string:
		if key == "length" && !ownOnly {
			return float64(len(x)), nil
		}
		if ownOnly {
			return v, nil
		}
		return undefined, nil
	}
	if ownOnly {
		return v, nil
	}
	return undefined, nil
}

// digest is a random error digest, as React writes.
func digest() uint32 {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint32(b[:])
}

func rscBase(safe bool) string {
	if safe {
		return "/safe/rsc/"
	}
	return "/rsc/"
}

func rscPage(w http.ResponseWriter, safe bool) {
	w.Header().Set("Vary", "rsc, next-router-state-tree, next-router-prefetch, next-router-segment-prefetch, Accept-Encoding")
	title := "Storefront"
	if safe {
		title += " (safe)"
	}
	render(w, http.StatusOK, title, backLink+"<h1>"+title+"</h1><p>New arrivals every week.</p>"+
		`<script>(self.__next_f=self.__next_f||[]).push([0]);self.__next_f.push([1,"0:[\"$\",\"main\",null,{}]\n"])</script>`)
}

// rscAction decodes a Server Action request's Flight payload (multipart
// parts "0", the root, and "1"), resolving the root's "$1:..." references,
// then answers as for an unknown action, which every action ID is here.
func rscAction(w http.ResponseWriter, r *http.Request, safe bool) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	if err := r.ParseMultipartForm(1 << 16); err == nil { //nolint:gosec // the body is capped by MaxBytesReader above
		var chunk1 any
		var root []any
		_ = json.Unmarshal([]byte(r.FormValue("1")), &chunk1)
		_ = json.Unmarshal([]byte(r.FormValue("0")), &root)
		for _, item := range root {
			s, ok := item.(string)
			if !ok || !strings.HasPrefix(s, "$1:") {
				continue
			}
			v := chunk1
			if v == nil {
				v = undefined
			}
			for _, key := range strings.Split(s, ":")[1:] {
				var err error
				if v, err = jsGet(v, key, safe); err != nil {
					w.Header().Set("Content-Type", "text/x-component")
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = fmt.Fprintf(w, "0:{\"a\":\"$@1\",\"f\":\"\",\"b\":\"xenon\"}\n1:E{\"digest\":\"%d\"}\n", digest())
					return
				}
			}
		}
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Nextjs-Action-Not-Found", "1")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte("Server action not found."))
}

func rscRoutes(mux *http.ServeMux) {
	for _, safe := range []bool{false, true} {
		mux.HandleFunc(rscBase(safe)+"{$}", func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.Header.Get("Next-Action") != "" {
				rscAction(w, r, safe)
				return
			}
			rscPage(w, safe) // as Next.js does for a POST without an action
		})
	}
}
