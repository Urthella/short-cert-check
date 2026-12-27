// short-cert-check says which certificate renewals stop working when Let's Encrypt shortens its certificates.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"time"
)

const usage = `Usage: short-cert-check FILE|FOLDER|- ...

Reads how your certificates are renewed and says what stops working when Let's Encrypt goes from 90-day
certificates to 64 days (2027-02-10) and 45 days (2028-02-16). It only reads, and it never uses the network.

  /etc/letsencrypt/renewal   certbot
  ~/.acme.sh                 acme.sh
  manifests/                 cert-manager Certificates, and annotated Ingresses and Gateways
  /etc/cron.d, -             crontabs, for how often certbot, acme.sh or lego runs (crontab -l | short-cert-check -)
`

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, time.Now())) }

// run returns 0 when all is well, 1 when something is not, and 2 when something could not be checked.
func run(args []string, stdin io.Reader, out, errOut io.Writer, now time.Time) int {
	flags := flag.NewFlagSet("short-cert-check", flag.ContinueOnError)
	flags.SetOutput(errOut)
	flags.Usage = func() { fmt.Fprint(errOut, usage) }
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		return 0
	} else if err != nil {
		return 2
	}
	if flags.NArg() == 0 {
		flags.Usage()
		return 2
	}
	var all Found
	for _, path := range flags.Args() {
		f := read(path, stdin)
		if len(f.Policies)+len(f.Schedules)+len(f.NotChecked)+len(f.Notes) == 0 {
			f.skip(path, "nothing about renewing certificates in it")
		}
		all.add(f)
	}
	trouble := report(&all, out, now)
	for _, s := range all.Notes {
		fmt.Fprintln(out, "NOTE", s)
	}
	for _, s := range all.NotChecked {
		fmt.Fprintln(errOut, "NOT CHECKED", s)
	}
	switch {
	case trouble:
		return 1
	case len(all.NotChecked) > 0:
		return 2
	}
	return 0
}

func read(path string, stdin io.Reader) Found {
	var f Found
	if path == "-" {
		b, err := io.ReadAll(stdin)
		if err != nil {
			f.skip("stdin", err.Error())
			return f
		}
		return readFile("stdin", string(b))
	}
	err := filepath.WalkDir(path, func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			f.skip(name, err.Error())
			return nil
		}
		// Keys and certificates live in the same folders. They have other extensions, and are not opened.
		if name != path && (d.IsDir() || !slices.Contains([]string{"", ".conf", ".yaml", ".yml"}, filepath.Ext(name))) || d.IsDir() {
			return nil
		}
		if slices.Contains([]string{".pem", ".key", ".crt", ".cer", ".csr", ".pfx", ".p12"}, filepath.Ext(name)) {
			f.skip(name, "it looks like a key or a certificate, so it was not opened")
			return nil
		}
		b, err := os.ReadFile(name)
		if err != nil {
			f.skip(name, err.Error())
			return nil
		}
		f.add(readFile(name, string(b)))
		return nil
	})
	if err != nil {
		f.skip(path, err.Error())
	}
	return f
}

func report(all *Found, out io.Writer, now time.Time) (trouble bool) {
	show := func(p Policy, gap time.Duration, week float64, runs string) {
		says := p.Says
		if runs != "" && p.ByHand == "" {
			says += ", " + runs
		}
		fmt.Fprintf(out, "%s\n  %s\n", p.Where, says)
		for i, phase := range phases(p.Profile, now) {
			from := "now"
			if i > 0 {
				from = phase.From.Format(time.DateOnly)
			}
			v := judge(p, gap, week, phase)
			trouble = trouble || v.Level != "OK"
			fmt.Fprintf(out, "  %-10s  %8s  %-6s  %s\n", from, days(phase.Life), v.Level, v.Text)
		}
		fmt.Fprintln(out)
	}
	for _, p := range all.Policies {
		if p.Watched {
			show(p, 0, math.Inf(1), "")
			continue
		}
		var best *Schedule
		for i, s := range all.Schedules {
			if s.Policy.Client != p.Client || s.Only != "" && s.Only != p.Name {
				continue
			}
			if best == nil || best.Own && !s.Own || best.Own == s.Own && s.Gap < best.Gap {
				best = &all.Schedules[i]
			}
		}
		switch {
		case best != nil:
			if best.Own {
				p.Due, p.Says = best.Policy.Due, p.Says+", forced at every run"
			}
			show(p, best.Gap, float64(best.Week), fmt.Sprintf("run by %s, up to %s apart", best.Policy.Where, days(best.Gap)))
		case slices.Contains(all.Cron, p.Client):
			all.skip(p.Where, "no crontab line that this tool understands renews it")
		default:
			show(p, day, 7, "taking it that it runs every day")
		}
	}
	for _, s := range all.Schedules {
		known := slices.ContainsFunc(all.Policies, func(p Policy) bool {
			return p.Client == s.Policy.Client && (s.Only == "" || s.Only == p.Name)
		})
		if known && !s.Own {
			continue
		}
		if s.Policy.Due != nil {
			show(s.Policy, s.Gap, float64(s.Week), "up to "+days(s.Gap)+" apart")
		}
		if !s.Own && s.Policy.Client != "lego" {
			all.skip(s.Policy.Where, "when "+s.Policy.Client+" renews is in its own folder, so name that one too")
		}
	}
	return trouble
}
