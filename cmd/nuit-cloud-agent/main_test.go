package main

import (
	"bytes"
	"errors"
	"flag"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/nuit-cloud/nuit-cloud-agent/internal/client"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestEnrollTakesControlPlaneResolversAndFallbacks(t *testing.T) {
	o, err := parseEnroll([]string{"--url", "https://agent.example", "--code", "nce_x", "--resolver", "10.10.10.140:53", "--resolver", "10.10.10.141", "--resolver", "10.10.10.140:53", "--fallback", "10.10.10.140:8443"}, env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(o.resolvers, ",") != "10.10.10.140:53,10.10.10.141:53" || strings.Join(o.fallbacks, ",") != "10.10.10.140:8443" {
		t.Errorf("resolvers %v fallbacks %v", o.resolvers, o.fallbacks)
	}
	// none given: none (enrolment as before)
	o, err = parseEnroll([]string{"--url", "https://agent.example", "--code", "nce_x"}, env(nil))
	if err != nil || len(o.resolvers) != 0 || len(o.fallbacks) != 0 {
		t.Errorf("%v %v %v", o.resolvers, o.fallbacks, err)
	}
}

func TestEnrollTakesThemFromTheEnvironmentWhenNoFlagIsGiven(t *testing.T) {
	e := env(map[string]string{"NUIT_CLOUD_PLATFORM_URL": "https://agent.example", "NUIT_CLOUD_ENROLLMENT_CODE": "nce_x",
		"NUIT_CLOUD_CONTROL_PLANE_RESOLVERS": "10.10.10.140:53, 10.10.10.141", "NUIT_CLOUD_FALLBACK_ADDRESSES": "10.10.10.140:8443 192.168.1.5:443"})
	o, err := parseEnroll(nil, e)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(o.resolvers, ",") != "10.10.10.140:53,10.10.10.141:53" || strings.Join(o.fallbacks, ",") != "10.10.10.140:8443,192.168.1.5:443" {
		t.Errorf("resolvers %v fallbacks %v", o.resolvers, o.fallbacks)
	}
	// a flag replaces the environment's list
	o, err = parseEnroll([]string{"--resolver", "10.0.0.9:5353"}, e)
	if err != nil || strings.Join(o.resolvers, ",") != "10.0.0.9:5353" {
		t.Errorf("%v %v", o.resolvers, err)
	}
}

func TestEnrollRefusesAResolverOrFallbackItWouldNotUse(t *testing.T) {
	base := []string{"--url", "https://agent.example", "--code", "nce_x"}
	for _, bad := range [][]string{
		{"--resolver", "8.8.8.8:53"}, {"--resolver", "127.0.0.1:53"}, {"--resolver", "resolver.example:53"}, {"--resolver", "10.0.0.1:0"},
		{"--resolver", "10.0.0.1:53;reboot"}, {"--resolver", ""}, {"--fallback", "10.0.0.1"}, {"--fallback", "1.1.1.1:443"},
		{"--resolver", "10.0.0.1:53", "--resolver", "10.0.0.2:53", "--resolver", "10.0.0.3:53", "--resolver", "10.0.0.4:53", "--resolver", "10.0.0.5:53"},
	} {
		if _, err := parseEnroll(append(append([]string(nil), base...), bad...), env(nil)); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	if _, err := parseEnroll(base, env(map[string]string{"NUIT_CLOUD_CONTROL_PLANE_RESOLVERS": "8.8.8.8"})); err == nil {
		t.Error("a public resolver from the environment was accepted")
	}
}

// The platform's installer asks `enroll -h` whether this build takes --resolver before passing it (nuit-cloud-servers install-script.ts).
func TestEnrollHelpNamesTheResolverFlag(t *testing.T) {
	r, w, _ := os.Pipe()
	old := os.Stderr
	os.Stderr = w
	_, err := parseEnroll([]string{"-h"}, env(nil))
	os.Stderr = old
	w.Close()
	var out bytes.Buffer
	_, _ = io.Copy(&out, r)
	if !errors.Is(err, flag.ErrHelp) || !strings.Contains(out.String(), "-resolver") {
		t.Errorf("err %v, help %q", err, out.String())
	}
}

func TestEnrolmentKeepsThePlatformsListsOverWhatWasGiven(t *testing.T) {
	c, _ := client.New("https://agent.example", "0.0.0", false)
	given := enrollOptions{resolvers: []string{"10.0.0.1:53"}, fallbacks: []string{"10.0.0.1:8443"}}
	// an older platform names neither: what was given is kept
	f, r := enrolledRoutes(c, given, &client.EnrollResponse{})
	if strings.Join(f, ",") != "10.0.0.1:8443" || strings.Join(r, ",") != "10.0.0.1:53" {
		t.Errorf("older platform: %v %v", f, r)
	}
	// the platform names both: its lists win
	f, r = enrolledRoutes(c, given, &client.EnrollResponse{FallbackAddresses: []string{"10.0.0.2:8443"}, ControlPlaneResolvers: []string{"10.0.0.2:53", "8.8.8.8:53"}})
	if strings.Join(f, ",") != "10.0.0.2:8443" || strings.Join(r, ",") != "10.0.0.2:53" {
		t.Errorf("platform's lists: %v %v", f, r)
	}
	// nothing given and nothing named: none, as before
	f, r = enrolledRoutes(c, enrollOptions{}, &client.EnrollResponse{})
	if len(f) != 0 || len(r) != 0 {
		t.Errorf("none: %v %v", f, r)
	}
}
