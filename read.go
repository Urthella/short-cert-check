package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Found is what one file says about renewing certificates.
type Found struct {
	Policies  []Policy
	Schedules []Schedule
	// NotChecked lists what this tool saw and could not judge.
	NotChecked []string
	// Notes are about certificates that this change does not touch.
	Notes []string
	// Cron holds the clients that some crontab line starts, understood or not.
	Cron []string
}

func (f *Found) add(g Found) {
	f.Policies = append(f.Policies, g.Policies...)
	f.Schedules = append(f.Schedules, g.Schedules...)
	f.NotChecked = append(f.NotChecked, g.NotChecked...)
	f.Notes = append(f.Notes, g.Notes...)
	f.Cron = append(f.Cron, g.Cron...)
}

func (f *Found) skip(where, why string) { f.NotChecked = append(f.NotChecked, where+": "+why) }

// readFile decides by the content what kind of file it is.
func readFile(name, text string) Found {
	var f Found
	switch {
	case strings.Contains(text, "[renewalparams]"):
		f.certbot(name, text)
	case regexp.MustCompile(`(?m)^Le_Domain=`).MatchString(text):
		script, err := os.ReadFile(filepath.Join(filepath.Dir(name), "..", "acme.sh"))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			f.skip(name, err.Error())
			break
		}
		f.acmeConf(name, text, string(script))
	case strings.HasSuffix(name, ".yaml"), strings.HasSuffix(name, ".yml"):
		if strings.Contains(text, "cert-manager.io/") || strings.Contains(text, tlsACME) { // other YAML may be a template, and is not our business
			f.certManager(name, text)
		}
	default:
		f.crontab(name, text)
		folder := filepath.Base(filepath.Dir(name))
		own := strings.TrimSuffix(folder, "_ecc") + ".conf" // acme.sh keeps more .conf files beside this one
		if filepath.Ext(name) == ".conf" && (folder == "renewal" || filepath.Base(name) == own) {
			f.skip(name, "it should say how a certificate is renewed, and does not")
		}
	}
	return f
}

// anotherCA notes a certificate that this change is not about. A server that is not named is Let's Encrypt.
func (f *Found) anotherCA(where, server string) bool {
	if server == "" || strings.Contains(server, "letsencrypt") {
		return false
	}
	f.Notes = append(f.Notes, where+": its CA is not Let's Encrypt: "+server)
	return true
}

// profile returns the ACME profile that applies, or false if this tool does not know it.
func (f *Found) profile(where, name string) (string, bool) {
	if name == "" || name == "None" {
		return "classic", true
	}
	if profiles[name] == nil {
		f.skip(where, "unknown profile "+name)
		return "", false
	}
	return name, true
}

// certName is the name that certbot and acme.sh give a certificate: that of its file.
func certName(path string) string { return strings.TrimSuffix(filepath.Base(path), ".conf") }

func (f *Found) certbot(name, text string) {
	set := map[string]string{}
	for line := range strings.Lines(text) {
		if key, value, ok := strings.Cut(line, "="); ok { // "# key" is another key
			value, _, _ = strings.Cut(value, " #")
			set[strings.TrimSpace(key)] = strings.Trim(strings.TrimSpace(value), `"'`)
		}
	}
	if f.anotherCA(name, set["server"]) {
		return
	}
	named := set["required_profile"]
	if named == "" || named == "None" {
		named = set["preferred_profile"]
	}
	profile, ok := f.profile(name, named)
	if !ok {
		return
	}
	p := Policy{Where: name, Client: "certbot", Name: certName(name), Says: strings.TrimSpace("certbot " + set["version"]), Profile: profile, Due: twoThirds}
	if set["version"] != "" && !atLeast(set["version"], 4, 0) {
		p.Due = beforeExpiry(30 * day)
	}
	if v := set["renew_before_expiry"]; v != "" {
		left, err := interval(v)
		if err != nil {
			f.skip(name, "renew_before_expiry = "+v+" is not understood")
			return
		}
		p.Says, p.Due = p.Says+", renew_before_expiry = "+v, beforeExpiry(left)
		if atLeast(set["version"], 4, 1) { // asks ARI too, and goes by the earlier of the two
			p.Due = func(life time.Duration) time.Duration { return min(life-left, twoThirds(life)) }
		}
	}
	switch auto := set["autorenew"]; {
	case slices.Contains([]string{"false", "no", "off", "0"}, strings.ToLower(auto)):
		p.ByHand = "autorenew = " + auto
	case auto != "" && !slices.Contains([]string{"true", "yes", "on", "1"}, strings.ToLower(auto)):
		f.skip(name, "autorenew = "+auto+" is not understood")
		return
	case set["authenticator"] == "manual" && (set["manual_auth_hook"] == "" || set["manual_auth_hook"] == "None"):
		p.ByHand = "authenticator = manual, without a manual_auth_hook"
	}
	if p.ByHand != "" {
		p.Says += ", " + p.ByHand
	}
	f.Policies = append(f.Policies, p)
}

func atLeast(version string, major, minor int) bool {
	var a, b int
	fmt.Sscanf(version, "%d.%d", &a, &b)
	return a > major || a == major && b >= minor
}

var units = map[string]time.Duration{"hour": time.Hour, "day": day, "week": 7 * day, "month": 30 * day, "year": 365 * day}

// interval reads what certbot accepts: "30", "30 days", "3 weeks", "1 month 2 days".
func interval(s string) (time.Duration, error) {
	if n, err := strconv.Atoi(s); err == nil {
		return time.Duration(n) * day, nil
	}
	words := strings.Fields(strings.ToLower(s))
	var total time.Duration
	for i := 0; i+1 < len(words); i += 2 {
		n, err := strconv.Atoi(words[i])
		unit, ok := units[strings.TrimSuffix(words[i+1], "s")]
		if err != nil || !ok {
			return 0, fmt.Errorf("%q is not an interval", s)
		}
		total += time.Duration(n) * unit
	}
	if len(words) == 0 || len(words)%2 != 0 {
		return 0, fmt.Errorf("%q is not an interval", s)
	}
	return total, nil
}

func shellValue(text, name string) string {
	m := regexp.MustCompile(`(?m)^` + name + `=['"]?([^'"\n\r]*)`).FindStringSubmatch(text)
	if m == nil {
		return ""
	}
	return m[1]
}

// acmeRule is how an acme.sh renews. Up to 3.1.2 it counts 60 days from issue, and 3.1.3 counts 30.
// Since 3.1.4 it asks ARI and never plans past the expiry. All of that is read from the script itself.
func acmeRule(script, renewalDays string) (says string, due func(time.Duration) time.Duration, err error) {
	version, isNew := shellValue(script, "VER"), strings.Contains(script, "suggestedWindow")
	m := regexp.MustCompile(`(?m)^DEFAULT_RENEW="?(?:\$\{DEFAULT_RENEW:-)?(\d+)`).FindStringSubmatch(script)
	if m == nil || version == "" {
		return "", nil, errors.New("the acme.sh that renews it is not in the folder above, so its version is unknown")
	}
	n, _ := strconv.Atoi(m[1])
	says = "acme.sh " + version
	pinned := renewalDays != ""
	if pinned {
		if n, err = strconv.Atoi(renewalDays); err != nil {
			return "", nil, fmt.Errorf("Le_RenewalDays=%s is not understood", renewalDays)
		}
		says += ", --days " + renewalDays
	}
	age := func(life time.Duration) time.Duration {
		if n < 0 {
			return life + time.Duration(n)*day
		}
		return time.Duration(n-1) * day
	}
	switch {
	case isNew && !pinned:
		return says, twoThirds, nil
	case isNew:
		return says, func(life time.Duration) time.Duration { return min(age(life), twoThirds(life)) }, nil
	}
	return says, age, nil
}

func (f *Found) acmeConf(name, text, script string) {
	if f.anotherCA(name, shellValue(text, "Le_API")) {
		return
	}
	profile, ok := f.profile(name, shellValue(text, "Le_Certificate_Profile"))
	if !ok {
		return
	}
	says, due, err := acmeRule(script, shellValue(text, "Le_RenewalDays"))
	if err != nil {
		f.skip(name, err.Error())
		return
	}
	f.Policies = append(f.Policies, Policy{Where: name, Client: "acme.sh", Name: certName(name), Says: says, Profile: profile, Due: due})
}

var (
	cronLine = regexp.MustCompile(`^\s*(@\w+|(?:\S+\s+){4}\S+)\s+(.+)$`)
	clients  = regexp.MustCompile(`\b(certbot|certbot-auto|letsencrypt|acme\.sh|lego)["']?\s`)
	word     = regexp.MustCompile(`(?:"[^"]*"|'[^']*'|[^\s"';&|])+|[;&|]+`)
)

// command finds a client in a shell command, and the words that follow it up to the end of its command.
// Of several, it takes the first that is told to renew something: others are often there to test for the file.
func command(line string) (client string, args []string) {
	for _, m := range clients.FindAllStringSubmatchIndex(line, -1) {
		var words []string
		for _, w := range word.FindAllString(line[m[1]:], -1) {
			if strings.ContainsAny(w[:1], ";&|") {
				break
			}
			words = append(words, strings.Trim(w, `"'`))
		}
		name := line[m[2]:m[3]]
		if name == "certbot-auto" || name == "letsencrypt" {
			name = "certbot"
		}
		if client == "" || has(words, does[name]...) {
			client, args = name, words
		}
		if has(args, does[client]...) {
			break
		}
	}
	return client, args
}

var does = map[string][]string{
	"certbot": {"renew", "certonly", "run"},
	"acme.sh": {"--cron", "--renew", "-r", "--renew-all", "--renewAll"},
	"lego":    {"renew", "run"},
}
var forces = map[string][]string{
	"certbot": {"--force-renewal", "--force-renew", "--renew-by-default"},
	"acme.sh": {"--force", "-f"},
	"lego":    {"--renew-force"},
}

func has(words []string, any ...string) bool {
	return slices.ContainsFunc(words, func(w string) bool { return slices.Contains(any, w) })
}

// option returns the value of --name value or --name=value.
func option(words []string, names ...string) (string, bool) {
	for i, w := range words {
		name, value, joined := strings.Cut(w, "=")
		if !slices.Contains(names, name) {
			continue
		}
		if !joined && i+1 < len(words) {
			value = words[i+1]
		}
		return strings.Trim(value, `"'`), true
	}
	return "", false
}

func (f *Found) crontab(name, text string) {
	n := 0
	for line := range strings.Lines(text) {
		n++
		m := cronLine.FindStringSubmatch(strings.TrimRight(line, "\r\n"))
		if m == nil || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		client, args := command(m[2])
		if client == "" {
			continue
		}
		f.Cron = append(f.Cron, client)
		f.cronJob(fmt.Sprintf("%s:%d", name, n), m[1], client, args)
	}
}

func (f *Found) cronJob(where, when, client string, args []string) {
	server, _ := option(args, "--server", "-s")
	if f.anotherCA(where, server) {
		return
	}
	named, _ := option(args, "--profile", "--cert-profile", "--certificate-profile", "--required-profile", "--preferred-profile")
	profile, ok := f.profile(where, named)
	if !ok {
		return
	}
	s := Schedule{Own: has(args, forces[client]...), Policy: Policy{Where: where, Client: client, Says: client, Profile: profile, Due: twoThirds}}
	switch {
	case has(args, "--dry-run", "--staging", "--test-cert", "--test"):
		f.skip(where, "a test run renews nothing")
		return
	case client == "certbot" && !has(args, "renew") && !s.Own:
		f.skip(where, "only `certbot renew` is understood")
		return
	case client == "certbot":
		s.Only, _ = option(args, "--cert-name", "-d", "--domains", "--domain")
	case !has(args, does[client]...):
		f.skip(where, "only "+strings.Join(does[client], ", ")+" of "+client+" are understood")
		return
	case client == "acme.sh":
		s.Policy.Due = nil // it is in its own folder, not here
		s.Only, _ = option(args, "-d", "--domain")
	default:
		if !s.Own && !f.lego(&s.Policy, args) {
			return
		}
	}
	if s.Own {
		s.Policy.Says, s.Policy.Due = client+", forced at every run", func(time.Duration) time.Duration { return 0 }
	}
	s.Only, _, _ = strings.Cut(s.Only, ",")
	var err error
	if s.Gap, s.Week, err = cadence(when); err != nil {
		f.skip(where, err.Error())
		return
	}
	f.Schedules = append(f.Schedules, s)
}

// lego reads when it renews. Version 4 does it 30 days before the expiry, and version 5 after two thirds.
func (f *Found) lego(p *Policy, args []string) bool {
	left, ok := option(args, "--days", "-days", "--renew-days", "-renew-days")
	switch {
	case ok:
		n, err := strconv.Atoi(left)
		if err != nil || n < 0 {
			f.skip(p.Where, "--days "+left+" is not understood")
			return false
		}
		p.Says, p.Due = "lego, --days "+left, beforeExpiry(time.Duration(n)*day)
	case has(args, "--dynamic", "--dynamic=true"):
		p.Says = "lego, --dynamic"
	case has(args, "renew"):
		p.Due = beforeExpiry(30 * day)
	default:
		f.skip(p.Where, "`lego run` renews with version 5, but gets a new certificate at every run with version 4. --renew-days would tell")
		return false
	}
	return true
}
