# Xenon

Xenon is a web application that **simulates** security vulnerabilities, for
testing security scanners such as [yawast2](https://github.com/adcaudill/yawast2)
and [yawast-ng](https://github.com/adcaudill/yawast-ng).

Responses look like the real thing (genuine MySQL error messages, shell
command output, timing differences between known and unknown users), but
nothing is executed, queried, or stored. There is no database, no shell, and
no data. The one scenario that reflects input unencoded (XSS) is served with a
Content-Security-Policy that blocks all scripts.

Most vulnerable scenarios have a **safe twin** under `/safe/` that implements
the same feature correctly. A scanner should flag the vulnerable version and
stay quiet on the twin, so false positives get tested as well as detections.

## Scenarios

| ID | Path | Class | Safe twin |
|----|------|-------|-----------|
| `cookie-flags` | `GET /` | Cookies missing Secure / HttpOnly / SameSite (ten combinations) | |
| `sqli-error-search` | `POST /search` (`query`) | SQL injection, error-based (string context) | `/safe/search` |
| `sqli-product` | `GET /product?id=` | SQL injection, numeric context: error, boolean (`AND 1=1` / `AND 1=2`), and time-based (`SLEEP(n)`) | `/safe/product` |
| `xss-reflected-greet` | `GET /greet?name=` | Reflected XSS (CSP prevents execution) | `/safe/greet` |
| `cmdi-ping` | `POST /ping` (`target`) | OS command injection via shell operators and `$()`/backticks, with simulated `id`, `whoami`, `uname -a`, `cat /etc/passwd`, `ls`, `echo`, `env`, `sleep n`, ... | `/safe/ping` |
| `user-enum-login-timing` | `POST /login` | Timing side-channel on known usernames; session cookie without Secure | `/safe/login` |
| `user-enum-reset` | `POST /reset` | Account enumeration by message and timing | `/safe/reset` |
| `phpinfo` | `GET /phpinfo.php` | `phpinfo()` exposure with `X-Powered-By: PHP/5.0.4` (not linked) | |

Known accounts: `admin@example.com` / `admin` and `test@example.com` / `test`.

The full list is in [scenarios.go](scenarios.go), and is also served as JSON at
`/.well-known/xenon/scenarios.json` (not linked from any page). It includes
each scenario's parameter, CWE, twin, and whether it is reachable by crawling
from `/`.

Simulated delays (`SLEEP(n)`, `sleep n`) are capped at 10 seconds by default
(`-max-sleep`).

## Running

```sh
# Docker: HTTP on 5000, HTTPS (self-signed) on 5443
docker build -t xenon .
docker run --rm -p 5000:5000 -p 5443:5443 xenon

# From source
go run ./cmd/xenon -addr :5000 -tls-addr :5443
```

### In Go tests

Xenon is a plain `http.Handler`, so Go projects can run it in-process with no
network setup:

```go
import "github.com/adcaudill/xenon"

srv := httptest.NewServer(xenon.New(xenon.Options{}))
defer srv.Close()
// scan srv.URL ...  (or httptest.NewTLSServer for HTTPS)
```

`xenon.Scenarios()` returns the scenario list for asserting coverage.

## Development

```sh
go test -race ./...
golangci-lint run
```

When adding a scenario: implement it (with a safe twin where it makes sense),
add it to `scenarios.go`, link it from the home page if it should be
discoverable by crawling, and add tests. `TestManifest` checks that twins pair
up and that the `linked` flags match what a crawler can reach.

## License

MIT. See [LICENSE](LICENSE).
