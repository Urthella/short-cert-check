package main

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestCertManager(t *testing.T) {
	certificate := func(spec string) string {
		return "apiVersion: cert-manager.io/v1\nkind: Certificate\nmetadata: {name: a}\nspec:\n  secretName: a\n" + spec
	}
	for _, c := range []struct{ name, yaml, want string }{
		{"default", certificate(""), "OK OK OK"},
		{"30 days", certificate("  renewBefore: 720h\n"), "OK OK OK"},
		{"3 days", certificate("  renewBefore: 72h\n"), "RISKY RISKY RISKY"},
		{"44 of 45 days", certificate("  renewBefore: 1056h0m0s\n"), "OK OK RISKY"},
		{"45 of 45 days goes back to the default", certificate("  renewBefore: 1080h\n"), "OK OK OK"},
		{"10 percent", certificate("  renewBeforePercentage: 10\n"), "OK RISKY RISKY"},
		{"98 percent", certificate("  renewBeforePercentage: 98\n"), "OK RISKY RISKY"},
		{"switched off", certificate("  renewal: {policy: Disabled}\n"), "RISKY RISKY RISKY"},
		{"a list", "kind: List\nitems:\n- apiVersion: cert-manager.io/v1\n  kind: Certificate\n  spec: {renewBefore: 72h}\n", "RISKY RISKY RISKY"},
		{"an Ingress for the default issuer", "kind: Ingress\nmetadata:\n  annotations: {kubernetes.io/tls-acme: \"true\"}\n", "OK OK OK"},
		{"an Ingress that names no issuer", "kind: Ingress\nmetadata:\n  annotations: {cert-manager.io/renew-before: 24h}\n", "RISKY RISKY RISKY"},
		{"an Ingress", "kind: Ingress\nmetadata:\n  annotations:\n    cert-manager.io/issuer: le\n    cert-manager.io/renew-before-percentage: \"10\"\n", "OK RISKY RISKY"},
	} {
		_, out, errOut := check(t, today, "", filepath.Join(write(t, map[string]string{"a.yaml": c.yaml}), "a.yaml"))
		if got := levels(out); got != c.want || errOut != "" {
			t.Errorf("%s: got %s, want %s\n%s%s", c.name, got, c.want, out, errOut)
		}
	}
	for _, c := range []struct{ yaml, err string }{
		{certificate("  renewBefore: 30d\n"), "Certificate/a: renewBefore: 30d is not understood"},
		{certificate("  renewBefore: -5h\n"), "renewBefore: -5h is not understood"},
		{certificate("  renewBeforePercentage: 100\n"), "renewBeforePercentage: 100 is not understood"},
		{certificate("  {{ if .Values.x }}\n"), "not plain YAML"},
		{certificate("  renewal:\n    windows:\n    - {cron: \"0 0 1 * *\", windowDuration: 1h}\n"), "Certificate/a: renewal.windows is not understood"},
		{"kind: Ingress\nmetadata:\n  annotations: {kubernetes.io/tls-acme: \"false\"}\n", "nothing about renewing certificates in it"},
		{"kind: Ingress\nmetadata:\n  annotations: {cert-manager.io/foo: a}\n", "nothing about renewing certificates in it"},
		{"kind: ConfigMap\ndata:\n  {{ if .Values.x }}\n  a: b\n", "nothing about renewing certificates in it"},
	} {
		if code, _, errOut := check(t, today, "", filepath.Join(write(t, map[string]string{"a.yml": c.yaml}), "a.yml")); code != 2 || !strings.Contains(errOut, c.err) {
			t.Errorf("%s\nexit %d, %s", c.yaml, code, errOut)
		}
	}
}

func TestCertManagerNeedsNoSchedule(t *testing.T) {
	_, out, _ := check(t, today, "", "testdata/certificates.yaml")
	for _, want := range []string{
		"testdata/certificates.yaml Certificate/default\n  cert-manager\n  now          90 days  OK      renewed at most 60 days after issue, 30 days before it expires\n",
		"Certificate/late\n  cert-manager, renewBefore: 72h\n", "Ingress/shop\n  cert-manager, renewBefore: 1056h\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("want %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "no-certificate") {
		t.Error(out)
	}
}
