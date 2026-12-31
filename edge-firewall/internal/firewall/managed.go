package firewall

import (
	"bytes"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// The managed rule set: our own signatures for the attacks that matter on PHP
// and MySQL sites. Each match adds to a request's anomaly score; the site's
// threshold (5 by default) decides when it is blocked, so one weak signal on
// its own lets the request through and two of them don't.

// Where a signature looks.
const (
	tPath    = 1 << iota // the decoded path
	tArgs                // query and form values (and their names)
	tUA                  // User-Agent
	tHeaders             // other request headers
	tBody                // the raw body (JSON, XML)
	tCookies
)

type Signature struct {
	ID       string
	Name     string
	Paranoia int // switched on from this paranoia level
	Score    int
	targets  int
	re       *regexp.Regexp
}

func sig(id, name string, paranoia, score, targets int, re string) Signature {
	return Signature{ID: id, Name: name, Paranoia: paranoia, Score: score, targets: targets, re: regexp.MustCompile(re)}
}

const shellCmds = `(?:cat|wget|curl|bash|sh|zsh|nc|ncat|netcat|python[0-9.]*|perl|php|ruby|chmod|rm|id|whoami|uname|busybox|base64)`

// Signatures is the whole managed set, in the order they're tried.
var Signatures = []Signature{
	// SQL injection
	sig("WFW-SQLI-UNION", "SQL injection: UNION SELECT", 1, 5, tArgs|tCookies|tBody, `\bunion\b(?:\s+(?:all|distinct))?\s+select\b`),
	sig("WFW-SQLI-TAUT", "SQL injection: always-true comparison", 1, 5, tArgs|tCookies, `(?:'|"|\d)\s*\b(?:or|and)\b\s+['"(]?\s*(\w+)\s*['")]?\s*(?:=|like)\s*['"(]?\s*(\w+)\b`),
	sig("WFW-SQLI-TIME", "SQL injection: time delay", 1, 5, tArgs|tCookies|tBody|tHeaders, `\b(?:sleep|benchmark|pg_sleep)\s*\(|\bwaitfor\s+delay\b`),
	sig("WFW-SQLI-SCHEMA", "SQL injection: schema probing", 1, 5, tArgs|tCookies|tBody, `\binformation_schema\b|\bmysql\.user\b|\bsysobjects\b|\bpg_catalog\b|\bsqlite_master\b`),
	sig("WFW-SQLI-STACK", "SQL injection: stacked statement", 1, 5, tArgs|tCookies, `;\s*(?:drop|delete|insert|update|alter|create|truncate|exec)\s+\w`),
	sig("WFW-SQLI-FUNC", "SQL injection: file and string functions", 1, 4, tArgs|tCookies|tBody, `\b(?:load_file|into\s+(?:out|dump)file|extractvalue|updatexml|group_concat|concat_ws)\s*\(`),
	sig("WFW-SQLI-COMMENT", "SQL injection: quote then comment", 2, 3, tArgs|tCookies, `['"]\s*(?:--|#|/\*)`),
	// Cross-site scripting
	sig("WFW-XSS-SCRIPT", "XSS: script tag", 1, 5, tArgs|tPath|tBody|tHeaders, `<\s*script\b`),
	sig("WFW-XSS-HANDLER", "XSS: event handler", 1, 5, tArgs|tPath|tBody, `<[^>]*\bon(?:error|load|mouseover|focus|click|toggle|begin|animationstart|pointerenter)\s*=`),
	sig("WFW-XSS-JSURL", "XSS: javascript: address", 1, 4, tArgs|tPath, `\bjavascript\s*:`),
	sig("WFW-XSS-TAGS", "XSS: embedding tags", 2, 3, tArgs|tBody, `<\s*(?:iframe|object|embed|svg|math|base|form)\b`),
	// Files and paths
	sig("WFW-LFI-TRAVERSAL", "Path traversal", 1, 5, tPath|tArgs|tCookies, `(?:\.\.[/\\]){2,}|[/\\]\.\.[/\\]`),
	sig("WFW-LFI-FILES", "System file access", 1, 5, tPath|tArgs|tCookies|tBody, `/etc/(?:passwd|shadow|hosts|group)\b|/proc/self/|\bwin\.ini\b|\bboot\.ini\b|c:\\windows`),
	sig("WFW-PHP-WRAPPER", "PHP stream wrapper", 1, 5, tArgs|tCookies|tBody, `\b(?:php|phar|expect|zip|glob|data)://`),
	sig("WFW-PHP-FUNC", "PHP code injection", 1, 5, tArgs|tCookies|tBody, `\b(?:base64_decode|eval|assert|system|passthru|shell_exec|proc_open|popen|create_function|call_user_func(?:_array)?|preg_replace)\s*\(`),
	sig("WFW-PHP-OBJECT", "PHP object injection", 2, 5, tArgs|tCookies, `\bo:\d+:"[a-z_\\][\w\\]*":\d+:\{`),
	// Remote code execution
	sig("WFW-RCE-SHELL", "Shell command injection", 1, 5, tArgs|tCookies|tBody, `(?:[;|&]|\$\(|`+"`"+`)\s*`+shellCmds+`\b`),
	sig("WFW-RCE-JNDI", "Log4Shell lookup", 1, 5, tArgs|tPath|tUA|tHeaders|tBody|tCookies, `\$\{\s*(?:jndi|env|sys|lower|upper|::-)`),
	sig("WFW-RCE-SHELLSHOCK", "Shellshock", 1, 5, tUA|tHeaders, `\(\s*\)\s*\{`),
	sig("WFW-SSTI", "Template injection", 2, 4, tArgs|tBody, `\{\{.*(?:__class__|__globals__|config|self|request\.application).*\}\}|\$\{.*getruntime\(\)`),
	sig("WFW-XXE", "XML external entity", 1, 5, tBody, `<!entity\s+[^>]*\bsystem\b`),
	sig("WFW-SSRF-META", "Cloud metadata address", 2, 4, tArgs|tBody, `\b169\.254\.169\.254\b|\bmetadata\.google\.internal\b|\[fd00:ec2::254\]`),
	// Probing for things that should never be public
	sig("WFW-SENSITIVE", "Secret or backup file", 1, 5, tPath, `/\.(?:env|git|svn|hg|htpasswd|htaccess|aws|ssh|ds_store)(?:/|$|\.)|/(?:wp-config|config|settings|database)\.php\.(?:bak|old|save|orig|swp|txt)$|\.(?:sql|sql\.gz|bak|old|swp)$|/(?:phpinfo|info|test)\.php$|/(?:id_rsa|id_ed25519)(?:\.pub)?$`),
	sig("WFW-SCANNER", "Attack tool", 1, 5, tUA, `(?i)\b(?:sqlmap|nikto|nmap|masscan|zgrab|nuclei|wpscan|acunetix|dirbuster|gobuster|ffuf|feroxbuster|whatweb|jaeles|netsparker|havij|openvas|arachni|skipfish|w3af|commix|hydra|artex|scopeweaver|spa-api-recon|reconprobe|hexstrike|cyberstrikeai)\b|\bnorma/`),
	sig("WFW-NO-UA", "No User-Agent", 3, 2, tUA, `^$`),
}

// Inspection is the parts of a request the signatures read, decoded once.
type Inspection struct {
	parts map[int][]string
}

// maxBody is how much of a body is read for inspection; the rest passes unread.
const maxBody = 128 << 10

// Inspect decodes the parts of a request that signatures look at. A form,
// JSON or XML body of up to 128 KiB is read and put back for the origin.
func Inspect(r *http.Request) *Inspection {
	in := &Inspection{parts: map[int][]string{}}
	add := func(t int, s string) {
		if s != "" {
			in.parts[t] = append(in.parts[t], normalise(s))
		}
	}
	add(tPath, r.URL.EscapedPath())
	// The whole query as well as its parts: Go's parser drops pairs with a ";"
	// in them, and attackers know which parsers do what.
	add(tArgs, rawPairs(r.URL.RawQuery))
	for k, vs := range r.URL.Query() {
		add(tArgs, k)
		for _, v := range vs {
			add(tArgs, v)
		}
	}
	in.parts[tUA] = []string{normalise(r.UserAgent())}
	for name, vs := range r.Header {
		switch name {
		case "User-Agent", "Cookie", "Authorization":
			continue
		}
		for _, v := range vs {
			add(tHeaders, v)
		}
	}
	for _, c := range r.Cookies() {
		add(tCookies, c.Value)
	}
	if r.Body != nil && r.Body != http.NoBody && r.ContentLength != 0 {
		ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		inspectable := ct == "application/x-www-form-urlencoded" || strings.Contains(ct, "json") || strings.Contains(ct, "xml") || strings.HasPrefix(ct, "text/")
		if inspectable {
			head, _ := io.ReadAll(io.LimitReader(r.Body, maxBody))
			r.Body = struct {
				io.Reader
				io.Closer
			}{io.MultiReader(bytes.NewReader(head), r.Body), r.Body}
			if ct == "application/x-www-form-urlencoded" {
				add(tArgs, rawPairs(string(head)))
				if vals, err := url.ParseQuery(string(head)); err == nil || len(vals) > 0 {
					for k, vs := range vals {
						add(tArgs, k)
						for _, v := range vs {
							add(tArgs, v)
						}
					}
				}
			} else {
				add(tBody, string(head))
			}
		}
	}
	return in
}

// rawPairs readies a raw query string or form body for matching: a literal "&"
// there only separates fields (an "&" inside a value arrives as %26, which is
// still decoded and matched), so it becomes a space. Otherwise a field named
// id, cat or php after another one ("&id=12") reads as a shell command.
func rawPairs(s string) string {
	return strings.ReplaceAll(s, "&", " ")
}

var spaces = regexp.MustCompile(`\s+`)
var sqlComments = regexp.MustCompile(`/\*.*?\*/`)

// normalise undoes the usual disguises: double URL-encoding, case, inline
// SQL comments, and runs of whitespace.
func normalise(s string) string {
	for i := 0; i < 2; i++ {
		d, err := url.PathUnescape(strings.ReplaceAll(s, "+", " "))
		if err != nil || d == s {
			break
		}
		s = d
	}
	s = strings.ToLower(s)
	s = strings.ReplaceAll(s, "\x00", "")
	s = sqlComments.ReplaceAllString(s, " ")
	return spaces.ReplaceAllString(s, " ")
}

// Match is one signature's hit.
type Match struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Score int    `json:"score"`
}

// Everything is lower-cased before matching, so the patterns are written in lower case.

// Score runs the managed set over an inspection at a paranoia level, without
// the excluded ids. The always-true rule only counts when both sides are the
// same (1=1, 'a'='a'), which keeps ordinary prose out.
func (in *Inspection) Score(paranoia int, exclude map[string]bool) (int, []Match) {
	total := 0
	var hits []Match
	for _, s := range Signatures {
		if s.Paranoia > paranoia || exclude[s.ID] {
			continue
		}
		if in.matches(s) {
			total += s.Score
			hits = append(hits, Match{ID: s.ID, Name: s.Name, Score: s.Score})
		}
	}
	return total, hits
}

func (in *Inspection) matches(s Signature) bool {
	for t := tPath; t <= tCookies; t <<= 1 {
		if s.targets&t == 0 {
			continue
		}
		for _, v := range in.parts[t] {
			if s.ID == "WFW-SQLI-TAUT" {
				for _, m := range s.re.FindAllStringSubmatch(v, -1) {
					if m[1] == m[2] {
						return true
					}
				}
				continue
			}
			if s.re.MatchString(v) {
				return true
			}
		}
	}
	return false
}
