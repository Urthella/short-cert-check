package main

import (
	"fmt"
	"strings"
	"time"
)

const day = 24 * time.Hour

// Phase is a certificate lifetime and the day Let's Encrypt starts to use it.
type Phase struct {
	From time.Time
	Life time.Duration
}

func date(y int, m time.Month, d int) time.Time { return time.Date(y, m, d, 0, 0, 0, 0, time.UTC) }

// https://letsencrypt.org/2025/12/02/from-90-to-45 and https://letsencrypt.org/docs/profiles/
var profiles = map[string][]Phase{
	"classic":    {{time.Time{}, 90 * day}, {date(2027, 2, 10), 64 * day}, {date(2028, 2, 16), 45 * day}},
	"tlsserver":  {{time.Time{}, 45 * day}},
	"shortlived": {{time.Time{}, 160 * time.Hour}},
}

// phases returns what applies on the day now, and what comes after it.
func phases(profile string, now time.Time) []Phase {
	all := profiles[profile]
	i := 0
	for i+1 < len(all) && !all[i+1].From.After(now) {
		i++
	}
	return all[i:]
}

// Policy is one place that decides when a certificate is renewed.
type Policy struct {
	Where, Client, Says string
	// Name of the certificate, where there is one.
	Name    string
	Profile string
	// Due is the age at which a certificate is renewed. Zero or less means at every run. Nil: it is not known here.
	Due func(life time.Duration) time.Duration
	// ByHand says why nothing renews it, if nothing does.
	ByHand string
	// Watched: the client keeps running, so no schedule is needed.
	Watched bool
}

// Schedule is a crontab line that starts a client.
type Schedule struct {
	// Gap is the longest time between two runs, and Week the most runs in seven days.
	Gap  time.Duration
	Week int
	// Only is the one certificate it renews, if it does not renew all.
	Only string
	// Policy is what the line itself says about when to renew, or the client's default.
	Policy Policy
	// Own is true when the line alone decides, whatever the client's files say.
	Own bool
}

// twoThirds is what Let's Encrypt recommends, what its ARI answers come to, and certbot's own default since 4.0.
func twoThirds(life time.Duration) time.Duration {
	if life < 10*day {
		return life / 2
	}
	return life * 2 / 3
}

func beforeExpiry(left time.Duration) func(time.Duration) time.Duration {
	return func(life time.Duration) time.Duration { return life - left }
}

type Verdict struct {
	Level string // OK, RISKY or BREAKS
	Text  string
}

const (
	// Less than this to notice that a renewal failed is RISKY.
	tight = 7 * day
	// Let's Encrypt issues 5 certificates a week for the same names. Only renewals that go through ARI are exempt.
	perWeek = 5
)

// judge takes the longest time between two runs, and the most runs in a week.
func judge(p Policy, gap time.Duration, week float64, phase Phase) Verdict {
	v := Verdict{Level: "OK"}
	if p.ByHand != "" {
		v.Level, v.Text = "RISKY", fmt.Sprintf("someone has to renew it by hand every %s", days(phase.Life))
		return v
	}
	due := max(p.Due(phase.Life), 0)
	worst := due + gap
	if due > 0 {
		week = min(week, float64(7*day)/float64(due))
	}
	switch left := phase.Life - worst; {
	case left <= 0:
		v.Level = "BREAKS"
		v.Text = fmt.Sprintf("renewed up to %s after issue, when it has already expired", days(worst))
	case week > perWeek:
		v.Level = "RISKY"
		v.Text = "renewed at almost every run, and Let's Encrypt refuses the sixth certificate in a week"
	case left < gap || left < tight && phase.Life > 2*tight: // less than gap means no second try
		v.Level = "RISKY"
		v.Text = fmt.Sprintf("renewed up to %s after issue, with %s left if that fails", days(worst), days(left))
	default:
		v.Text = fmt.Sprintf("renewed at most %s after issue, %s before it expires", days(worst), days(left))
	}
	return v
}

func days(d time.Duration) string {
	s := strings.TrimSuffix(fmt.Sprintf("%.1f", d.Hours()/24), ".0")
	if s == "1" {
		return "1 day"
	}
	return s + " days"
}
