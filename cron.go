package main

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

var macros = map[string]string{
	"@yearly": "0 0 1 1 *", "@annually": "0 0 1 1 *", "@monthly": "0 0 1 * *",
	"@weekly": "0 0 * * 0", "@daily": "0 0 * * *", "@midnight": "0 0 * * *", "@hourly": "0 * * * *",
}

const months, weekdays = "jan feb mar apr may jun jul aug sep oct nov dec", "sun mon tue wed thu fri sat"

// cadence returns the longest time between two runs of a crontab schedule (five fields or a macro), and the most runs
// in seven days. Runs are compared by day, first and last of each: only gaps of a day or more matter for certificates.
func cadence(schedule string) (longest time.Duration, week int, err error) {
	if m, ok := macros[strings.ToLower(schedule)]; ok {
		schedule = m
	}
	f := strings.Fields(schedule)
	if len(f) != 5 {
		return 0, 0, fmt.Errorf("%q is not a cron schedule", schedule)
	}
	var sets [5]map[int]bool
	for i, r := range [5]struct {
		lo, hi int
		names  string
	}{{0, 59, ""}, {0, 23, ""}, {1, 31, ""}, {1, 12, months}, {0, 7, weekdays}} {
		set, err := parseField(f[i], r.lo, r.hi, strings.Fields(r.names))
		if err != nil {
			return 0, 0, err
		}
		sets[i] = set
	}
	minute, hour, dom, month, dow := sets[0], sets[1], sets[2], sets[3], sets[4]
	dow[0] = dow[0] || dow[7]
	first := time.Duration(least(hour))*time.Hour + time.Duration(least(minute))*time.Minute
	last := time.Duration(most(hour))*time.Hour + time.Duration(most(minute))*time.Minute

	longest = last - first
	var days [7]int // runs on each of the last seven days
	var previous time.Time
	// Eight years hold every mix of leap days, month lengths and most weekdays.
	start := date(2027, 1, 1)
	end := start.AddDate(8, 0, 0)
	for d := start; d.Before(end); d = d.AddDate(0, 0, 1) {
		today := &days[int(d.Weekday())]
		*today = 0
		inMonth, inWeek := dom[d.Day()], dow[int(d.Weekday())]
		day := inMonth && inWeek
		if !strings.HasPrefix(f[2], "*") && !strings.HasPrefix(f[4], "*") {
			day = inMonth || inWeek // cron's rule when both are restricted
		}
		if !day || !month[int(d.Month())] {
			continue
		}
		*today = len(hour) * len(minute)
		sum := 0
		for _, n := range days {
			sum += n
		}
		week = max(week, sum)
		if previous.IsZero() {
			previous = start
		}
		longest = max(longest, d.Add(first).Sub(previous))
		previous = d.Add(last)
	}
	if previous.IsZero() {
		return 0, 0, fmt.Errorf("%q never runs", schedule)
	}
	return longest, week, nil
}

func parseField(field string, lo, hi int, names []string) (map[int]bool, error) {
	bad := fmt.Errorf("%q is not a cron field", field)
	number := func(s string) (int, error) {
		for i, name := range names {
			if strings.EqualFold(s, name) {
				return lo + i, nil
			}
		}
		n, err := strconv.Atoi(s)
		if err != nil || n < lo || n > hi {
			return 0, bad
		}
		return n, nil
	}
	set := map[int]bool{}
	for part := range strings.SplitSeq(field, ",") {
		span, stepText, stepped := strings.Cut(part, "/")
		step := 1
		if stepped {
			n, err := strconv.Atoi(stepText)
			if err != nil || n < 1 {
				return nil, bad
			}
			step = n
		}
		from, to := lo, hi
		if span != "*" {
			a, b, ranged := strings.Cut(span, "-")
			var err error
			if from, err = number(a); err != nil {
				return nil, err
			}
			if ranged {
				if to, err = number(b); err != nil || to < from {
					return nil, bad
				}
			} else if stepped {
				return nil, bad // 5/10: from the 5th on, or only the 5th? Crons differ
			} else {
				to = from
			}
		}
		for n := from; n <= to; n += step {
			set[n] = true
		}
	}
	return set, nil
}

func least(set map[int]bool) int {
	n := 60
	for k := range set {
		n = min(n, k)
	}
	return n
}

func most(set map[int]bool) int {
	n := 0
	for k := range set {
		n = max(n, k)
	}
	return n
}
