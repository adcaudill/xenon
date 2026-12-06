package xenon

import (
	"fmt"
	"html"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const pingFormTmpl = backLink + `
<h1>Ping Tool%s</h1>
<div class="desc">
  Test network connectivity by pinging an IPv4 address.<br /><br />
  Enter an IPv4 address (e.g., 127.0.0.1, 8.8.8.8) to test connectivity.
</div>
<form method="post" action="%s">
  <input type="text" name="target" placeholder="Enter IPv4 address..." required />
  <button type="submit">Ping</button>
</form>
`

func pingBody(safe bool) string {
	if safe {
		return fmt.Sprintf(pingFormTmpl, " (safe)", "/safe/ping")
	}
	return fmt.Sprintf(pingFormTmpl, "", "/ping")
}

func (a *app) pingForm(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		render(w, http.StatusOK, "Xenon Ping", pingBody(safe))
	}
}

func pingResult(output string) string {
	return `<div class='alert-info'><strong>Command Output:</strong><pre>` + html.EscapeString(output) + `</pre></div>`
}

// pingPost simulates: sh -c "ping -c 1 <target>" (scenario cmdi-ping).
func (a *app) pingPost(w http.ResponseWriter, r *http.Request) {
	target := strings.TrimSpace(r.PostFormValue("target"))
	if target == "" {
		render(w, http.StatusOK, "Xenon Ping", pingBody(false)+alertError("Error:", "Target address required"))
		return
	}
	render(w, http.StatusOK, "Xenon Ping", pingBody(false)+pingResult(a.simulatePing(r, target)))
}

// shellChars are what safePingPost strips.
var shellChars = regexp.MustCompile("[;|&$()`'\"\\^<>{}\n\r]")

// safePingPost strips shell metacharacters and accepts only IPv4 literals,
// echoing what's left of anything else, as sanitizers do (scenario
// cmdi-ping-safe): a scanner must not take the stripped payload, echoed
// back, for a command's output.
func (a *app) safePingPost(w http.ResponseWriter, r *http.Request) {
	target := strings.TrimSpace(shellChars.ReplaceAllString(r.PostFormValue("target"), ""))
	if !isIPv4(target) {
		render(w, http.StatusOK, "Xenon Ping", pingBody(true)+alertError("Error:",
			"Please enter a valid IPv4 address, not "+target+"."))
		return
	}
	render(w, http.StatusOK, "Xenon Ping", pingBody(true)+pingResult(pingOutput(target)))
}

var (
	// Substitutions run first in a real shell; extract their inner command.
	substitution = regexp.MustCompile("\\$\\(([^)]*)\\)|`([^`]*)`")
	separator    = regexp.MustCompile(`;|\|\||&&|\||&|\n`)
	ipv4         = regexp.MustCompile(`^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$`)
	domainLabel  = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$`)
)

// arithmetic is a shell arithmetic expansion of two whole numbers.
var arithmetic = regexp.MustCompile(`\$\(\(\s*(\d{1,9})\s*\+\s*(\d{1,9})\s*\)\)`)

// expand performs the shell expansions the simulation supports, before
// commands are split: $((a+b)) for whole numbers, and ${IFS} as a space.
func expand(s string) string {
	s = arithmetic.ReplaceAllStringFunc(s, func(m string) string {
		p := arithmetic.FindStringSubmatch(m)
		x, _ := strconv.Atoi(p[1])
		y, _ := strconv.Atoi(p[2])
		return strconv.Itoa(x + y)
	})
	return strings.ReplaceAll(s, "${IFS}", " ")
}

func (a *app) simulatePing(r *http.Request, target string) string {
	var out []string
	target = expand(target)

	// Command substitution: the output becomes part of ping's argument.
	if m := substitution.FindStringSubmatchIndex(target); m != nil {
		var inner string
		if m[2] >= 0 {
			inner = target[m[2]:m[3]]
		} else {
			inner = target[m[4]:m[5]]
		}
		sub := a.runCommand(r, strings.TrimSpace(inner))
		arg := strings.TrimSpace(target[:m[0]] + firstLine(sub) + target[m[1]:])
		return pingFor(arg)
	}

	parts := separator.Split(target, -1)
	out = append(out, pingFor(strings.TrimSpace(parts[0])))
	for _, cmd := range parts[1:] {
		if cmd = strings.TrimSpace(cmd); cmd != "" {
			if res := a.runCommand(r, cmd); res != "" {
				out = append(out, res)
			}
		}
	}
	return strings.Join(out, "\n")
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return line
}

func pingFor(target string) string {
	switch {
	case target == "":
		return "ping: usage error: Destination address required"
	case isIPv4(target):
		return pingOutput(target)
	case strings.Count(target, ":") >= 2:
		return "ping: connect: Network is unreachable"
	case isDomain(target):
		return "ping: " + target + ": Temporary failure in name resolution"
	default:
		return "ping: " + target + ": Name or service not known"
	}
}

func isIPv4(s string) bool { return ipv4.MatchString(s) }

func isDomain(s string) bool {
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return false
	}
	tld := labels[len(labels)-1]
	if len(tld) < 2 || strings.ContainsFunc(tld, func(r rune) bool { return r < 'A' || (r > 'Z' && r < 'a') || r > 'z' }) {
		return false
	}
	for _, l := range labels {
		if !domainLabel.MatchString(l) {
			return false
		}
	}
	return true
}

func pingOutput(ip string) string {
	return "PING " + ip + " (" + ip + ") 56(84) bytes of data.\n" +
		"64 bytes from " + ip + ": icmp_seq=1 ttl=64 time=0.036 ms\n\n" +
		"--- " + ip + " ping statistics ---\n" +
		"1 packets transmitted, 1 received, 0% packet loss, time 0ms\n" +
		"rtt min/avg/max/mdev = 0.036/0.036/0.036/0.000 ms"
}

const homeListing = "total 24\n" +
	"drwxr-xr-x 3 xenon xenon 4096 Dec 10 14:32 .\n" +
	"drwxr-xr-x 3 root  root  4096 Dec 10 14:30 ..\n" +
	"-rw-r--r-- 1 xenon xenon  220 Dec 10 14:30 .bash_logout\n" +
	"-rw-r--r-- 1 xenon xenon 3771 Dec 10 14:30 .bashrc\n" +
	"-rw-r--r-- 1 xenon xenon  807 Dec 10 14:30 .profile\n" +
	"drwxr-xr-x 2 xenon xenon 4096 Dec 10 14:32 app"

//nolint:gosec // simulated /etc/passwd output; contains no credentials
const passwd = `root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
sync:x:4:65534:sync:/bin:/bin/sync
games:x:5:60:games:/usr/games:/usr/sbin/nologin
man:x:6:12:man:/var/cache/man:/usr/sbin/nologin
lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin
mail:x:8:8:mail:/var/mail:/usr/sbin/nologin
news:x:9:9:news:/var/spool/news:/usr/sbin/nologin
xenon:x:1000:1000:Xenon User,,,:/home/xenon:/bin/bash`

const psOutput = `USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND
root           1  0.0  0.1 168568  2832 ?        Ss   14:30   0:01 /sbin/init
root          89  0.0  0.1  25892  3012 ?        Ss   14:30   0:00 /lib/systemd/systemd-udevd
xenon       1001  0.1  0.5  76320 10240 ?        S    14:32   0:00 /usr/local/bin/xenon
xenon       1015  0.0  0.1  17504  2048 ?        R    14:35   0:00 ps aux`

const envOutput = `PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
HOME=/home/xenon
USER=xenon
SHELL=/bin/bash
PWD=/home/xenon/app`

// runCommand returns plausible output for a shell command. Nothing is executed.
func (a *app) runCommand(r *http.Request, cmd string) string {
	fields := strings.Fields(cmd)
	if len(fields) == 0 {
		return ""
	}
	switch name := fields[0]; {
	case cmd == "id":
		return "uid=1000(xenon) gid=1000(xenon) groups=1000(xenon)"
	case cmd == "whoami":
		return "xenon"
	case cmd == "pwd":
		return "/home/xenon/app"
	case cmd == "hostname":
		return "xenon-server"
	case cmd == "uname":
		return "Linux"
	case cmd == "uname -a":
		return "Linux xenon-server 5.15.0-89-generic #99-Ubuntu SMP Mon Oct 30 20:42:41 UTC 2023 x86_64 x86_64 x86_64 GNU/Linux"
	case cmd == "ps" || cmd == "ps aux" || cmd == "ps -ef":
		return psOutput
	case cmd == "env" || cmd == "printenv":
		return envOutput
	case cmd == "date":
		return time.Now().UTC().Format("Mon Jan _2 15:04:05 UTC 2006")
	case name == "cat" && len(fields) > 1:
		switch path := fields[len(fields)-1]; {
		case path == "/etc/passwd":
			return passwd
		case strings.Contains(strings.ToLower(path), "flag"):
			return "flag{this_is_a_simulated_flag_not_real}"
		case strings.HasPrefix(path, "/etc/"):
			return "cat: " + path + ": Permission denied"
		default:
			return "cat: " + path + ": No such file or directory"
		}
	case name == "ls":
		return listing(fields[1:])
	case name == "echo":
		return strings.Join(shellWords(strings.TrimSpace(strings.TrimPrefix(cmd, "echo"))), " ")
	case name == "sleep" && len(fields) == 2:
		if secs, err := strconv.ParseFloat(fields[1], 64); err == nil {
			a.sleep(r.Context(), time.Duration(secs*float64(time.Second)))
			return ""
		}
		return "sleep: invalid time interval '" + fields[1] + "'"
	default:
		return "sh: 1: " + name + ": not found"
	}
}

func listing(args []string) string {
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		switch arg {
		case "./app", "app", "/app", "/home/xenon/app":
			return "total 8\n-rwxr-xr-x 1 xenon xenon 8123456 Dec 10 14:32 xenon"
		case ".", "./", "~", "/home/xenon":
			return homeListing
		default:
			return "ls: cannot access '" + arg + "': No such file or directory"
		}
	}
	return homeListing
}

// shellWords splits s like a POSIX shell: whitespace separates words, and
// single/double quotes group text and are removed, so 'ab'"cd"ef is abcdef.
func shellWords(s string) []string {
	var (
		words  []string
		cur    strings.Builder
		quote  rune
		inWord bool
	)
	for _, r := range s {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote, inWord = r, true
		case r == ' ' || r == '\t':
			if inWord {
				words = append(words, cur.String())
				cur.Reset()
				inWord = false
			}
		default:
			cur.WriteRune(r)
			inWord = true
		}
	}
	if inWord {
		words = append(words, cur.String())
	}
	return words
}
