package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var today = date(2026, 12, 27)

func check(t *testing.T, now time.Time, stdin string, args ...string) (code int, out, errOut string) {
	t.Helper()
	var o, e strings.Builder
	code = run(args, strings.NewReader(stdin), &o, &e, now)
	return code, filepath.ToSlash(o.String()), filepath.ToSlash(e.String())
}

func write(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, text := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestReport(t *testing.T) {
	code, out, errOut := check(t, today, "", "testdata/renewal", "testdata/acme-3.1.2", "testdata/acme-3.1.8", "testdata/crontab")
	want, err := os.ReadFile("testdata/report.txt")
	if err != nil {
		t.Fatal(err)
	}
	if out != string(want) || code != 1 || errOut != "" {
		t.Errorf("exit %d, stderr %q, got:\n%s", code, errOut, out)
	}
}

// levels returns the verdicts of the only policy found, in the order now, 2027, 2028.
func levels(out string) string {
	var got []string
	for line := range strings.Lines(out) {
		if f := strings.Fields(line); len(f) > 3 && f[2] == "days" {
			got = append(got, f[3])
		}
	}
	return strings.Join(got, " ")
}

const certbotHead = "[renewalparams]\nserver = https://acme-v02.api.letsencrypt.org/directory\n"

func TestCertbot(t *testing.T) {
	for _, c := range []struct{ name, conf, want string }{
		{"default since 4.0", "version = 5.1.0\n" + certbotHead, "OK OK OK"},
		{"default before 4.0", "version = 2.9.0\n" + certbotHead, "OK OK OK"},
		{"commented out", "# renew_before_expiry = 1 day\n" + certbotHead, "OK OK OK"},
		{"late, and an old one does not ask ARI", "renew_before_expiry = 5 days\nversion = 2.9.0\n" + certbotHead, "RISKY RISKY RISKY"},
		{"late, but ARI is earlier", "renew_before_expiry = 5 days\nversion = 4.1.0\n" + certbotHead, "OK OK OK"},
		{"last day", "renew_before_expiry = 24 hours\nversion = 2.9.0\n" + certbotHead, "BREAKS BREAKS BREAKS"},
		{"before it is issued", "renew_before_expiry = 9 weeks\nversion = 5.1.0\n" + certbotHead, "OK RISKY RISKY"},
		{"months", "renew_before_expiry = 1 month 15 days\nversion = 2.9.0\n" + certbotHead, "OK OK RISKY"},
		{"a bare number is days", "renew_before_expiry = 45\nversion = 2.9.0\n" + certbotHead, "OK OK RISKY"},
		{"switched off", certbotHead + "autorenew = False\n", "RISKY RISKY RISKY"},
		{"switched off in other words", certbotHead + "autorenew = no # moved\n", "RISKY RISKY RISKY"},
		{"switched on", certbotHead + "autorenew = True\n", "OK OK OK"},
		{"manual with a hook", certbotHead + "authenticator = manual\nmanual_auth_hook = /etc/dns.sh\n", "OK OK OK"},
		{"already on 45 days", certbotHead + "preferred_profile = tlsserver\n", "OK"},
		{"six days", certbotHead + "required_profile = shortlived\npreferred_profile = classic\n", "OK"},
		{"six days, preferred", certbotHead + "required_profile = None\npreferred_profile = shortlived\n", "OK"},
	} {
		_, out, errOut := check(t, today, "", filepath.Join(write(t, map[string]string{"a.conf": c.conf}), "a.conf"))
		if got := levels(out); got != c.want || errOut != "" {
			t.Errorf("%s: got %s, want %s\n%s%s", c.name, got, c.want, out, errOut)
		}
	}
}

func TestAcme(t *testing.T) {
	script := func(version, renew, more string) string {
		return "VER=" + version + "\nDEFAULT_RENEW=" + renew + "\n" + more
	}
	const ari = "# suggestedWindow\n"
	for _, c := range []struct{ name, script, days, want string }{
		{"3.1.2 default", script("3.1.2", "60", ""), "", "OK RISKY BREAKS"},
		{"3.1.2 with --days 30", script("3.1.2", "60", ""), "Le_RenewalDays='30'\n", "OK OK OK"},
		{"3.1.3 default", script("3.1.3", `"${DEFAULT_RENEW:-30}"`, ""), "", "OK OK OK"},
		{"3.1.3 with --days 60", script("3.1.3", `"${DEFAULT_RENEW:-30}"`, ""), "Le_RenewalDays='60'\n", "OK RISKY BREAKS"},
		{"3.1.3 with six-day certificates", script("3.1.3", "30", ""), "Le_Certificate_Profile='shortlived'\n", "BREAKS"},
		{"3.1.8 with --days 60", script("3.1.8", `"${DEFAULT_RENEW:-30}"`, ari), "Le_RenewalDays='60'\n", "OK OK OK"},
		{"3.1.8 with --days 1", script("3.1.8", `"${DEFAULT_RENEW:-30}"`, ari), "Le_RenewalDays='1'\n", "RISKY RISKY RISKY"},
		{"3.1.8 with --days -50", script("3.1.8", `"${DEFAULT_RENEW:-30}"`, ari), "Le_RenewalDays='-50'\n", "OK OK RISKY"},
	} {
		dir := write(t, map[string]string{"acme.sh": c.script, "a_ecc/a.conf": "Le_Domain='a'\n" + c.days})
		_, out, errOut := check(t, today, "", dir)
		if got := levels(out); got != c.want || errOut != "" {
			t.Errorf("%s: got %s, want %s\n%s%s", c.name, got, c.want, out, errOut)
		}
	}
}

func TestCrontabAlone(t *testing.T) {
	const more = "renews is in its own folder, so name that one too"
	for _, c := range []struct{ line, want, err string }{
		{"0 */12 * * * root test -x /usr/bin/certbot -a \\! -d /run/systemd/system && certbot -q renew", "OK OK OK", more},
		{"@monthly certbot renew", "BREAKS BREAKS BREAKS", more},
		{"@weekly certbot renew", "OK OK OK", more},
		{"0 0 1,15 * * certbot renew", "RISKY RISKY BREAKS", more},
		{"0 0 */3 * * certbot renew --preferred-profile=shortlived", "RISKY", more}, // 0.3 days left, and no second try
		{"@daily sh -c 'certbot renew --renew-hook \"a; b\"'", "OK OK OK", more},
		{"@daily certbot-auto renew", "OK OK OK", more},
		{"0 0 * * * certbot certonly --force-renewal -d a.example", "RISKY RISKY RISKY", ""},
		{"0 0,12 * * 1-5 certbot renew --force-renewal", "RISKY RISKY RISKY", ""}, // ten a week
		{"0 0 * * 1-5 certbot renew --force-renewal", "OK OK OK", ""},             // five a week
		{"@daily acme.sh --cron -f", "RISKY RISKY RISKY", ""},
		{"@daily certbot renew --force-interactive", "OK OK OK", more},
		{"0 0 * * * lego renew", "OK OK OK", ""},
		{"0 0 */2 * * lego renew", "OK OK OK", ""},                 // version 4: 30 days before the expiry
		{"0 0 * * * lego renew --profile shortlived", "RISKY", ""}, // so a six-day certificate at every run
		{"0 0 * * * lego renew --profile shortlived --dynamic", "OK", ""},
		{"0 0 * * * lego renew --days=20", "OK OK OK", ""},
		{"0 0 * * * lego renew -days 2", "RISKY RISKY RISKY", ""},
		{"0 0 * * * lego run --renew-days \"5\"", "RISKY RISKY RISKY", ""},
		{"0 0 * * * lego run --renew-force", "RISKY RISKY RISKY", ""},
	} {
		_, out, errOut := check(t, today, c.line+"\n", "-")
		if got := levels(out); got != c.want || !strings.Contains(errOut, c.err) || c.err == "" && errOut != "" {
			t.Errorf("%s: got %s, want %s\n%s%s", c.line, got, c.want, out, errOut)
		}
	}
}

func TestWhichScheduleCounts(t *testing.T) {
	conf := write(t, map[string]string{"a.example.conf": certbotHead})
	const daily = "taking it that it runs every day"
	for _, c := range []struct {
		cron, want, levels string
		code               int
	}{
		{"@monthly certbot renew\n@daily certbot renew\n", "run by stdin:2, up to 1 day apart", "OK OK OK", 0},
		{"@daily certbot renew\n@monthly certbot renew\n", "run by stdin:1, up to 1 day apart", "OK OK OK", 0},
		// Another client's schedule says nothing about certbot.
		{"@daily lego renew\n", daily, "OK OK OK OK OK OK", 0},
		// Neither does a line for another certificate, or one that renews nothing. But then there is no reason to hope for a better one.
		{"@daily certbot renew --cert-name b.example\n", "stdin:1\n", "OK OK OK", 2},
		{"@daily certbot renew --cert-name a.example\n", "run by stdin:1", "OK OK OK", 0},
		{"@daily certbot renew --dry-run\n", "", "", 2},
		{"@reboot certbot renew\n", "", "", 2},
		// A forced run is shown for the certificate and on its own, unless there is a usual one.
		{"0 0 1 * * certbot renew --force-renewal\n", "forced at every run, run by stdin:1", "OK OK RISKY OK OK RISKY", 1},
		{"0 0 1 * * certbot certonly --force-renewal -d a.example,www.a.example\n", "forced at every run, run by stdin:1", "OK OK RISKY OK OK RISKY", 1},
		{"@weekly certbot renew\n@daily certbot renew --force-renewal\n", "run by stdin:1", "OK OK OK RISKY RISKY RISKY", 1},
		{"0 0 1 * * certbot renew --force-renewal\n@daily certbot renew\n", "run by stdin:2", "OK OK OK OK OK RISKY", 1},
	} {
		code, out, errOut := check(t, today, c.cron, conf, "-")
		if code != c.code || !strings.Contains(out, c.want) || levels(out) != c.levels {
			t.Errorf("%s: exit %d, %s\n%s%s", c.cron, code, levels(out), out, errOut)
		}
		if c.code == 2 && !strings.Contains(errOut, "a.example.conf: no crontab line that this tool understands renews it") {
			t.Errorf("%s: %s", c.cron, errOut)
		}
	}
	// acme.sh --renew is for one certificate as well.
	acme := write(t, map[string]string{"acme.sh": "VER=3.1.8\nDEFAULT_RENEW=30\n# suggestedWindow\n", "a_ecc/a.conf": "Le_Domain='a'\n", "b/b.conf": "Le_Domain='b'\n"})
	_, out, errOut := check(t, today, "@daily acme.sh --renew -d a --ecc\n", acme, "-")
	if !strings.Contains(out, "a.conf\n  acme.sh 3.1.8, run by stdin:1") || !strings.Contains(errOut, "b.conf: no crontab line") {
		t.Error(out, errOut)
	}
}

func TestPhases(t *testing.T) {
	for _, c := range []struct {
		now  time.Time
		want string
	}{{date(2027, 2, 9), "OK OK OK"}, {date(2027, 2, 10), "OK OK"}, {date(2028, 2, 16), "OK"}} {
		if _, out, _ := check(t, c.now, "@daily lego renew", "-"); levels(out) != c.want {
			t.Errorf("%s: %s", c.now, out)
		}
	}
}

func TestWhenItIsRenewed(t *testing.T) {
	dir := write(t, map[string]string{
		"short.conf": certbotHead + "required_profile = shortlived\n", "other-ca.conf": "[renewalparams]\nserver = https://acme.zerossl.com/v2/DV90\n",
		"acme.sh": "VER=3.1.8\nDEFAULT_RENEW=30\n# suggestedWindow\n", "a/a.conf": "Le_Domain='a'\n",
	})
	for name, want := range map[string]string{
		"short.conf":    "6.7 days  OK      renewed at most 4.3 days after issue",
		"a/a.conf":      "64 days  OK      renewed at most 43.7 days after issue",
		"other-ca.conf": "other-ca.conf: its CA is not Let's Encrypt: https://acme.zerossl.com/v2/DV90",
	} {
		if _, out, _ := check(t, today, "", filepath.Join(dir, name)); !strings.Contains(out, want) {
			t.Errorf("%s: want %s\n%s", name, want, out)
		}
	}
}

func TestExitCodes(t *testing.T) {
	dir := write(t, map[string]string{
		"ok.conf": certbotHead, "other-ca.conf": "[renewalparams]\nserver = https://acme.zerossl.com/v2/DV90\n",
		"odd.conf": "renew_before_expiry = soon\n" + certbotHead, "profile.conf": certbotHead + "preferred_profile = weekly\n",
		"auto.conf": certbotHead + "autorenew = perhaps\n", "renewal/a.conf": certbotHead, "renewal/cut.conf": "", "privkey.pem": certbotHead,
		"home/acme.sh": "VER=3.1.8\nDEFAULT_RENEW=30\n# suggestedWindow\n", "home/account.conf": "", "home/a/a.conf": "Le_Domain='a'\n", "home/a/a.csr.conf": "", "home/c_ecc/c.conf": "",
		"empty.conf": "", "late.conf": "renew_before_expiry = 5 days\nversion = 2.9.0\n" + certbotHead, "lonely/a/a.conf": "Le_Domain='a'\n",
	})
	at := func(name string) string { return filepath.Join(dir, name) }
	for _, c := range []struct {
		args []string
		code int
		err  string
	}{
		{[]string{at("ok.conf")}, 0, ""},
		{[]string{at("other-ca.conf")}, 0, ""},
		{[]string{at("late.conf")}, 1, ""},
		{[]string{at("late.conf"), at("odd.conf")}, 1, "NOT CHECKED"},
		{[]string{at("odd.conf")}, 2, "renew_before_expiry = soon is not understood"},
		{[]string{at("profile.conf")}, 2, "unknown profile weekly"},
		{[]string{at("empty.conf")}, 2, "nothing about renewing certificates in it"},
		{[]string{at("none.conf")}, 2, "NOT CHECKED"},
		{[]string{at("auto.conf")}, 2, "autorenew = perhaps is not understood"},
		{[]string{at("renewal")}, 2, "renewal/cut.conf: it should say how a certificate is renewed"},
		{[]string{at("home")}, 2, "home/c_ecc/c.conf: it should say how"},
		{[]string{at("privkey.pem")}, 2, "it looks like a key or a certificate, so it was not opened"},
		{[]string{at("lonely")}, 2, "its version is unknown"},
		{[]string{}, 2, "Usage"},
		{[]string{"-what"}, 2, "Usage"},
		{[]string{"-h"}, 0, "Usage"},
	} {
		code, out, errOut := check(t, today, "", c.args...)
		if code != c.code || !strings.Contains(errOut, c.err) || c.err == "" && errOut != "" {
			t.Errorf("%v: exit %d, want %d\n%s%s", c.args, code, c.code, out, errOut)
		}
	}
	for _, c := range []struct{ line, err string }{
		{"@daily acme.sh --cron", "is in its own folder, so name that one too"},
		{"@daily acme.sh --upgrade", "only --cron, --renew"},
		{"@daily acme.sh --install-cronjob --renew-hook x", "only --cron, --renew"},
		{"@daily certbot renew --dry-run", "a test run renews nothing"},
		{"@daily certbot renew --post-hook 'a; b' --dry-run", "a test run renews nothing"},
		{"@daily certbot certonly -d a.example", "only `certbot renew` is understood"},
		{"@daily certbot certonly --renew-hook x -d a.example", "only `certbot renew` is understood"},
		{"@daily lego list", "only renew, run of lego are understood"},
		{"@daily lego run", "gets a new certificate at every run with version 4"},
		{"@daily lego renew --days $DAYS", "--days $DAYS is not understood"},
		{"@daily lego renew --days -3", "--days -3 is not understood"},
		{"@daily acme.sh --cron && rm -f x", "name that one too"},
		{"@daily lego renew --profile weekly", "unknown profile weekly"},
		{"@reboot certbot renew", `"@reboot" is not a cron schedule`},
		{"0 0 30 2 * certbot renew", "never runs"},
		{"# @daily certbot renew", "nothing about renewing certificates in it"},
	} {
		if code, _, errOut := check(t, today, c.line, "-"); code != 2 || !strings.Contains(errOut, c.err) {
			t.Errorf("%s: exit %d, %s", c.line, code, errOut)
		}
	}
}

func TestAnotherCA(t *testing.T) {
	code, out, errOut := check(t, today, "@monthly lego --server=https://acme.zerossl.com/v2/DV90 renew\n@daily lego -s letsencrypt renew\n", "-")
	if code != 0 || errOut != "" || levels(out) != "OK OK OK" || !strings.Contains(out, "NOTE stdin:1: its CA is not Let's Encrypt") {
		t.Errorf("exit %d\n%s%s", code, out, errOut)
	}
}

func TestKeysAreNeverOpened(t *testing.T) {
	// Both would be read as a certbot file if they were opened.
	dir := write(t, map[string]string{"a/a.key": certbotHead, "a/privkey.pem": certbotHead})
	if code, out, _ := check(t, today, "", dir); code != 2 || out != "" {
		t.Errorf("exit %d\n%s", code, out)
	}
}

func TestLongestGap(t *testing.T) {
	for _, c := range []struct {
		schedule string
		days     float64
	}{
		{"0 0 * * *", 1},
		{"0 0,12 * * *", 0.5},
		{"0 0,18 * * *", 0.75},
		{"0 0 1 * *", 31},
		{"0 0 */60 * *", 31},         // "every 60 days" is the first of every month
		{"0 0 */2 * *", 2},           // the 31st, then the 1st
		{"0 0 31 * *", 61},           // March 31 to May 31
		{"0 0 1 */2 *", 62},          // July 1 to September 1
		{"0 0 29 2 *", 1461},         // leap days only
		{"0 0 1 * mon", 7},           // both restricted: either
		{"0 0 */2 * mon", 21},        // a star: both. Mondays on the 23rd, 30th, 6th and 13th
		{"0 0 * jan-mar,JUL *", 154}, // July 31 to January 1
		{"0 0 * * 7", 7},
		{"0 0 * * 0", 7},
		{"30 6 * * mon-fri", 3},
		{"0 0 5-31/10 * *", 11},
	} {
		got, _, err := cadence(c.schedule)
		if want := time.Duration(c.days * float64(day)); err != nil || got != want {
			t.Errorf("%s: %v %v, want %v", c.schedule, got.Hours()/24, err, c.days)
		}
	}
	for _, bad := range []string{"", "* * * *", "60 * * * *", "* 24 * * *", "* * 0 * *", "* * 0,5 * *", "* * * 13 *", "* * * * 8", "*/0 * * * *", "5-1 * * * *", "a * * * *", "@reboot", "* * * * * *", "0 0 5/10 * *"} {
		if gap, _, err := cadence(bad); err == nil {
			t.Errorf("%q: %v, want an error", bad, gap)
		}
	}
}

func TestRunsInAWeek(t *testing.T) {
	for schedule, want := range map[string]int{"@weekly": 1, "@daily": 7, "0 0,12 * * 1-5": 10, "0 0 1-3 * *": 3, "@monthly": 1, "0,30 * * * 0": 48} {
		if _, got, err := cadence(schedule); err != nil || got != want {
			t.Errorf("%s: %d %v, want %d", schedule, got, err, want)
		}
	}
	// February 29 on a Sunday comes once in 28 years.
	if gap, _, err := cadence("0 0 29 2 */7"); err != nil || gap < 365*day {
		t.Errorf("%v %v", gap, err)
	}
}
