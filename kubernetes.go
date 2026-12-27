package main

import (
	"errors"
	"io"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

type object struct {
	Kind     string
	Metadata struct {
		Name        string
		Annotations map[string]string
	}
	Spec struct {
		RenewBefore           string `yaml:"renewBefore"`
		RenewBeforePercentage string `yaml:"renewBeforePercentage"`
		Renewal               struct {
			Policy  string
			Windows []any
		}
	}
	Items []object
}

const tlsACME = "kubernetes.io/tls-acme"

// certManager reads Certificates, and the annotations from which cert-manager makes Certificates.
func (f *Found) certManager(name, text string) {
	docs := yaml.NewDecoder(strings.NewReader(text))
	for {
		var o object
		if err := docs.Decode(&o); errors.Is(err, io.EOF) {
			return
		} else if err != nil {
			f.skip(name, "not plain YAML: "+err.Error())
			return
		}
		f.object(name, o)
	}
}

func (f *Found) object(name string, o object) {
	for _, item := range o.Items {
		f.object(name, item)
	}
	before, percentage := o.Spec.RenewBefore, o.Spec.RenewBeforePercentage
	if o.Kind != "Certificate" {
		const prefix = "cert-manager.io/"
		notes := o.Metadata.Annotations
		before, percentage = notes[prefix+"renew-before"], notes[prefix+"renew-before-percentage"]
		// tls-acme asks for the default issuer.
		if notes[prefix+"issuer"]+notes[prefix+"cluster-issuer"]+before+percentage == "" && notes[tlsACME] != "true" {
			return
		}
	}
	// Its default. Unlike certbot, it has no other rule for short certificates.
	third := func(life time.Duration) time.Duration { return life * 2 / 3 }
	p := Policy{Where: name + " " + o.Kind + "/" + o.Metadata.Name, Client: "cert-manager", Says: "cert-manager", Profile: "classic", Due: third, Watched: true}
	switch {
	case o.Spec.Renewal.Policy == "Disabled":
		p.ByHand = "renewal.policy: Disabled"
		p.Says += ", " + p.ByHand
	case len(o.Spec.Renewal.Windows) > 0:
		f.skip(p.Where, "renewal.windows is not understood")
		return
	case before != "":
		left, err := time.ParseDuration(before)
		if err != nil || left <= 0 {
			f.skip(p.Where, "renewBefore: "+before+" is not understood")
			return
		}
		p.Says += ", renewBefore: " + before
		p.Due = func(life time.Duration) time.Duration {
			if left >= life { // cert-manager then goes back to its default
				return third(life)
			}
			return life - left
		}
	case percentage != "":
		n, err := strconv.Atoi(percentage)
		if err != nil || n <= 0 || n >= 100 {
			f.skip(p.Where, "renewBeforePercentage: "+percentage+" is not understood")
			return
		}
		p.Says += ", renewBeforePercentage: " + percentage
		p.Due = func(life time.Duration) time.Duration { return life * time.Duration(100-n) / 100 }
	}
	f.Policies = append(f.Policies, p)
}
