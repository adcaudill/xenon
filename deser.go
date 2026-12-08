package xenon

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Serialized objects in cookies and API bodies, as applications keep them.
// Nothing is ever deserialized here: each object is read by a small reader
// that knows only strings and numbers (and, for pickle, two harmless
// callables), so no client input can build an object or run code.
//
//   - /account/preferences: a prefs cookie holding a Java serialized string,
//     which the page doesn't use (scenario deser-java-cookie: a pattern
//     only); the safe twin's cookie is a signed token.
//   - /shop/basket: a basket cookie in PHP's serialize format, read back as
//     unserialize() would and shown (deser-php-cookie); the safe twin's is
//     signed JSON.
//   - /journal/: a journal_session cookie holding a pickle, read by a pickle
//     machine that knows only getattr and str (deser-pickle-cookie): a
//     client's getattr(str, "upper")(...) runs, and nothing else can; the
//     safe twin's is signed.
//   - POST /api/v2/reports/render (in /openapi.json): a JSON body read with
//     Jackson's default typing (deser-jackson-api): ["type", value] in a
//     field is looked up, and an unknown type is named in the error; the
//     safe twin refuses arrays where it wants a string.
//   - /intranet/: Apache Shiro's rememberMe, encrypted with Shiro's
//     published default key (shiro-rememberme-default-key): one that
//     decrypts to a Java object stream is accepted (never read), anything
//     else is deleted (rememberMe=deleteMe); the safe twin's key is random.

// javaPrefs is a Java serialized String, "theme=dark&lang=en".
var javaPrefs = append([]byte{0xac, 0xed, 0x00, 0x05, 0x74, 0x00, 0x12}, "theme=dark&lang=en"...)

// deserKey signs the safe twins' cookies.
var deserKey = func() []byte {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return b
}()

// setCookie sets a cookie as a careful application does (the cookie's
// contents are the point here, not its attributes), and keeps the page out
// of caches.
func setCookie(w http.ResponseWriter, r *http.Request, name, value, path string) {
	w.Header().Set("Cache-Control", "no-store")
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: path, HttpOnly: true, Secure: r.TLS != nil, //nolint:gosec // Secure over HTTPS
		SameSite: http.SameSiteLaxMode})
}

// signed is a value and its HMAC, as a signed-cookie library writes them.
func signed(v []byte) string {
	m := hmac.New(sha256.New, deserKey)
	m.Write(v)
	return base64.RawURLEncoding.EncodeToString(v) + "." + hex.EncodeToString(m.Sum(nil))
}

func (a *app) preferences(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		title, path := "Preferences", "/account/preferences"
		value := base64.StdEncoding.EncodeToString(javaPrefs)
		if safe {
			title, path, value = "Preferences (safe)", "/safe/account/preferences", signed([]byte("theme=dark&lang=en"))
		}
		if _, err := r.Cookie("prefs"); err != nil {
			setCookie(w, r, "prefs", value, path)
		}
		render(w, http.StatusOK, title, backLink+`<h1>`+title+`</h1><p>Theme: dark. Language: English.</p>`)
	}
}

// basket is the PHP basket: a:2:{s:5:"owner";s:5:"guest";s:5:"items";i:3;}.
const basket = `a:2:{s:5:"owner";s:5:"guest";s:5:"items";i:3;}`

// phpBasket reads a basket as unserialize() would: an array of strings and
// integers, each string's length checked. Anything else (an object, a
// length that doesn't match) fails, and the basket is empty.
func phpBasket(s string) (owner string, items int, ok bool) {
	m := regexp.MustCompile(`^a:2:\{s:5:"owner";s:(\d+):"`).FindStringSubmatchIndex(s)
	if m == nil {
		return "", 0, false
	}
	n, _ := strconv.Atoi(s[m[2]:m[3]])
	rest := s[m[1]:]
	if n > len(rest) {
		return "", 0, false
	}
	owner, rest = rest[:n], rest[n:]
	t := regexp.MustCompile(`^";s:5:"items";i:(\d+);\}$`).FindStringSubmatch(rest)
	if t == nil {
		return "", 0, false
	}
	items, _ = strconv.Atoi(t[1])
	return owner, items, true
}

func (a *app) shopBasket(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		owner, items := "guest", 3
		if safe {
			if _, err := r.Cookie("basket"); err != nil {
				b, _ := json.Marshal(map[string]any{"owner": "guest", "items": 3})
				setCookie(w, r, "basket", signed(b), "/safe/shop/")
			}
			render(w, http.StatusOK, "Basket (safe)", backLink+fmt.Sprintf(`<h1>Basket (safe)</h1><p>Basket of %s: %d items.</p>`, owner, items))
			return
		}
		if c, err := r.Cookie("basket"); err == nil {
			v, _ := url.QueryUnescape(c.Value)
			if o, n, ok := phpBasket(v); ok {
				owner, items = o, n
			} else {
				owner, items = "nobody", 0
			}
		} else {
			setCookie(w, r, "basket", url.QueryEscape(basket), "/shop/")
		}
		render(w, http.StatusOK, "Basket", backLink+fmt.Sprintf(`<h1>Basket</h1><p>Basket of %s: %d items.</p>`,
			html.EscapeString(owner), items))
	}
}

// journalPickle is {"owner": "guest"}, pickled (protocol 3).
var journalPickle = []byte("\x80\x03}q\x00X\x05\x00\x00\x00ownerq\x01X\x05\x00\x00\x00guestq\x02s.")

// errUnpickle is the machine's refusal: an opcode or a global it doesn't
// know.
type errUnpickle string

func (e errUnpickle) Error() string { return string(e) }

// unpickle runs a pickle on a machine that knows the opcodes a dict of
// strings needs, and two globals: builtins.getattr and builtins.str, with
// str's only attribute "upper". So getattr(str, "upper")("x") gives "X" (a
// client's call runs), and nothing else can.
func unpickle(d []byte) (map[string]string, error) {
	type upper struct{}
	type strType struct{}
	type getattr struct{}
	var stack []any
	memo := map[uint32]any{}
	pop := func() any {
		if len(stack) == 0 {
			return nil
		}
		v := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		return v
	}
	line := func(i *int) string {
		j := bytes.IndexByte(d[*i:], '\n')
		if j < 0 {
			*i = len(d)
			return ""
		}
		s := string(d[*i : *i+j])
		*i += j + 1
		return s
	}
	for i := 0; i < len(d); {
		op := d[i]
		i++
		need := func(n int) bool { return i+n <= len(d) }
		switch op {
		case 0x80: // PROTO
			i++
		case 0x95: // FRAME
			i += 8
		case '}': // EMPTY_DICT
			stack = append(stack, map[string]string{})
		case 'q': // BINPUT
			if !need(1) {
				return nil, errUnpickle("truncated")
			}
			if len(stack) > 0 {
				memo[uint32(d[i])] = stack[len(stack)-1]
			}
			i++
		case 0x94: // MEMOIZE
			if len(stack) > 0 {
				memo[uint32(len(memo))] = stack[len(stack)-1] //nolint:gosec // a small memo
			}
		case 'X', 0x8c: // BINUNICODE, SHORT_BINUNICODE
			n := 0
			if op == 'X' {
				if !need(4) {
					return nil, errUnpickle("truncated")
				}
				n = int(binary.LittleEndian.Uint32(d[i:]))
				i += 4
			} else {
				if !need(1) {
					return nil, errUnpickle("truncated")
				}
				n = int(d[i])
				i++
			}
			if n < 0 || !need(n) {
				return nil, errUnpickle("truncated")
			}
			stack = append(stack, string(d[i:i+n]))
			i += n
		case 'c': // GLOBAL
			mod, name := line(&i), line(&i)
			switch mod + "." + name {
			case "builtins.getattr":
				stack = append(stack, getattr{})
			case "builtins.str":
				stack = append(stack, strType{})
			default:
				return nil, errUnpickle(fmt.Sprintf("AttributeError: Can't get attribute '%s' on <module '%s'>", name, mod))
			}
		case 0x85: // TUPLE1
			stack = append(stack, []any{pop()})
		case 0x86: // TUPLE2
			b, a := pop(), pop()
			stack = append(stack, []any{a, b})
		case 'R': // REDUCE
			args, _ := pop().([]any)
			switch f := pop().(type) {
			case getattr:
				if len(args) == 2 && args[0] == (strType{}) && args[1] == "upper" {
					stack = append(stack, upper{})
					continue
				}
				return nil, errUnpickle("AttributeError: no such attribute")
			case upper:
				if s, ok := args[0].(string); ok && len(args) == 1 {
					stack = append(stack, strings.ToUpper(s))
					continue
				}
				return nil, errUnpickle("TypeError: descriptor 'upper' requires a 'str' object")
			default:
				return nil, errUnpickle(fmt.Sprintf("TypeError: %T object is not callable", f))
			}
		case 's': // SETITEM
			v, k := pop(), pop()
			m, ok := pop().(map[string]string)
			ks, ok1 := k.(string)
			vs, ok2 := v.(string)
			if !ok || !ok1 || !ok2 {
				return nil, errUnpickle("unsupported value")
			}
			m[ks] = vs
			stack = append(stack, m)
		case '0': // POP
			pop()
		case '.': // STOP
			if m, ok := pop().(map[string]string); ok {
				return m, nil
			}
			return nil, errUnpickle("not a dict")
		default:
			return nil, errUnpickle(fmt.Sprintf("_pickle.UnpicklingError: invalid load key, '\\x%02x'.", op))
		}
	}
	return nil, errUnpickle("pickle data was truncated")
}

func (a *app) journal(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if safe {
			if _, err := r.Cookie("journal_session"); err != nil {
				setCookie(w, r, "journal_session", signed([]byte(`{"owner":"guest"}`)), "/safe/journal/")
			}
			render(w, http.StatusOK, "Journal (safe)", backLink+`<h1>Journal (safe)</h1><p>Journal of guest: no entries yet.</p>`)
			return
		}
		owner := "guest"
		if c, err := r.Cookie("journal_session"); err == nil {
			d, err := base64.StdEncoding.DecodeString(c.Value)
			if err != nil {
				http.Error(w, "Bad Request", http.StatusBadRequest)
				return
			}
			m, err := unpickle(d)
			if err != nil {
				w.Header().Set("Server", "gunicorn")
				http.Error(w, "Internal Server Error", http.StatusInternalServerError)
				return
			}
			owner = m["owner"]
		} else {
			setCookie(w, r, "journal_session", base64.StdEncoding.EncodeToString(journalPickle), "/journal/")
		}
		w.Header().Set("Server", "gunicorn")
		render(w, http.StatusOK, "Journal", backLink+`<h1>Journal</h1><p>Journal of `+html.EscapeString(owner)+`: no entries yet.</p>`)
	}
}

// renderReport reads a report request as Jackson with default typing does:
// a field's ["type", value] names the type to build. No type is ever built:
// a known one is "queued", an unknown one is named in Jackson's error.
func (a *app) renderReport(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
		if json.Unmarshal(b, &body) != nil {
			jsonError(w, http.StatusBadRequest, "JSON parse error: Unexpected character")
			return
		}
		for k, v := range body {
			switch t := v.(type) {
			case []any:
				var name string
				if len(t) > 0 {
					name, _ = t[0].(string)
				}
				switch {
				case safe:
					jsonError(w, http.StatusBadRequest, fmt.Sprintf("JSON parse error: Cannot deserialize value of type "+
						"`java.lang.String` from Array value (token `JsonToken.START_ARRAY`) (through reference chain: "+
						"com.xenon.reports.RenderRequest[\"%s\"])", k))
				case name == "java.lang.String" && len(t) == 2:
					continue
				default:
					jsonError(w, http.StatusBadRequest, fmt.Sprintf("JSON parse error: Could not resolve type id '%s' as a subtype "+
						"of `java.lang.Object`: no such class found (through reference chain: com.xenon.reports.RenderRequest[\"%s\"])", name, k))
				}
				return
			case map[string]any:
				jsonError(w, http.StatusBadRequest, fmt.Sprintf("JSON parse error: Cannot deserialize value of type "+
					"`java.lang.String` from Object value (token `JsonToken.START_OBJECT`) (through reference chain: "+
					"com.xenon.reports.RenderRequest[\"%s\"])", k))
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"queued"}`))
	}
}

// shiroDefaultKey is Apache Shiro's default rememberMe key (before 1.2.5).
var shiroDefaultKey, _ = base64.StdEncoding.DecodeString("kPH+bIxk5D2deZiIxcaaaA==")

// shiroSafeKey is the safe twin's: random, as Shiro 1.2.5 and later make one.
var shiroSafeKey = func() []byte {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return b
}()

// shiroDecrypt is Shiro's AES-CBC decryption: the IV, then the ciphertext,
// PKCS#5 padded.
func shiroDecrypt(key []byte, val string) ([]byte, bool) {
	d, err := base64.StdEncoding.DecodeString(val)
	if err != nil || len(d) < 32 || len(d)%aes.BlockSize != 0 {
		return nil, false
	}
	block, _ := aes.NewCipher(key)
	out := make([]byte, len(d)-16)
	cipher.NewCBCDecrypter(block, d[:16]).CryptBlocks(out, d[16:])
	pad := int(out[len(out)-1])
	if pad == 0 || pad > aes.BlockSize || !bytes.HasSuffix(out, bytes.Repeat([]byte{byte(pad)}, pad)) {
		return nil, false
	}
	return out[:len(out)-pad], true
}

func (a *app) intranet(safe bool) http.HandlerFunc {
	key, title, path := shiroDefaultKey, "Intranet", "/intranet/"
	if safe {
		key, title, path = shiroSafeKey, "Intranet (safe)", "/safe/intranet/"
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("rememberMe"); err == nil {
			// Shiro deserializes what decrypts; xenon only checks it is a
			// Java object stream, and treats the visitor as anonymous.
			if d, ok := shiroDecrypt(key, c.Value); !ok || !bytes.HasPrefix(d, []byte{0xac, 0xed, 0x00, 0x05}) {
				w.Header().Add("Set-Cookie", "rememberMe=deleteMe; Path="+path+"; Max-Age=0; Expires=Thu, 01-Jan-1970 00:00:10 GMT")
			}
		}
		render(w, http.StatusOK, title, backLink+`<h1>`+title+`</h1><p>You are not signed in. Sign in with your company `+
			`account from a company device; "Remember me" keeps you signed in for two weeks.</p>`)
	}
}
