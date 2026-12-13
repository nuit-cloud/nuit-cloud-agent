package client

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/nuit-cloud/nuit-cloud-agent/internal/cpresolver"
	"github.com/nuit-cloud/nuit-cloud-agent/internal/cpresolver/fakedns"
)

// allowLoopbackResolvers lets a test use a fake resolver on 127.0.0.1 (real ones must be private addresses).
func allowLoopbackResolvers(t *testing.T) {
	t.Helper()
	old := validResolver
	validResolver = func(s string) bool {
		host, _, err := net.SplitHostPort(s)
		return err == nil && (host == "127.0.0.1" || old(s))
	}
	t.Cleanup(func() { validResolver = old })
	oldWait := cpresolver.PerServer
	cpresolver.PerServer = 300 * time.Millisecond
	t.Cleanup(func() { cpresolver.PerServer = oldWait })
}

func port(t *testing.T, rawURL string) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	return u.Port()
}

func TestWithAControlPlaneResolverTheNameIsLookedUpThere(t *testing.T) {
	allowLoopbackResolvers(t)
	srv, hits := platform(t, 200)
	dns := fakedns.Start(t, map[string]string{"agent.platform.test": "127.0.0.1"})
	c, _ := New("http://agent.platform.test:"+port(t, srv.URL), "0.0.0", true) // a name only the fake resolver knows
	if got := c.SetResolvers([]string{dns.Addr}); len(got) != 1 {
		t.Fatalf("resolver not kept: %v", got)
	}
	if _, err := c.CheckIn(context.Background()); err != nil {
		t.Fatalf("the name should have been found through the control plane resolver: %v", err)
	}
	if hits.Load() != 1 || dns.Questions.Load() == 0 {
		t.Errorf("hits %d, questions %d", hits.Load(), dns.Questions.Load())
	}
	if c.Route() != "by name through the control plane resolver" {
		t.Errorf("route %q", c.Route())
	}
	// downloads (a new agent build, the runtime) take the same path
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, c.BaseURL+"/api/agent/download/VERSION", nil)
	res, err := c.Do(req)
	if err != nil {
		t.Fatalf("download through the control plane resolver failed: %v", err)
	}
	res.Body.Close()
	if hits.Load() != 2 {
		t.Errorf("download hits %d", hits.Load())
	}
}

func TestWhenTheControlPlaneResolverFailsTheFallbackAddressIsUsed(t *testing.T) {
	allowLoopbackResolvers(t)
	allowLoopback(t)
	srv, hits := platform(t, 200)
	for name, resolver := range map[string]string{"silent": fakedns.Silent(t), "does not know the name": fakedns.Start(t, nil).Addr} {
		c, _ := New("http://agent.platform.test", "0.0.0", true)
		c.SetResolvers([]string{resolver})
		c.SetFallbacks([]string{strings.TrimPrefix(srv.URL, "http://")})
		before := hits.Load()
		if _, err := c.CheckIn(context.Background()); err != nil {
			t.Fatalf("%s: the fallback should have worked: %v", name, err)
		}
		if hits.Load() != before+1 || !strings.HasPrefix(c.Route(), "by address ") {
			t.Errorf("%s: hits %d, route %q", name, hits.Load()-before, c.Route())
		}
	}
}

func TestWithAControlPlaneResolverThatFailsAndNoFallbackTheCallFails(t *testing.T) {
	allowLoopbackResolvers(t)
	c, _ := New("http://agent.platform.test", "0.0.0", true)
	c.SetResolvers([]string{fakedns.Start(t, nil).Addr})
	if _, err := c.CheckIn(context.Background()); err == nil {
		t.Fatal("a name no control plane resolver knows was reached")
	}
}

func TestOnlyPrivateIPv4ResolversAreKeptAtMostFour(t *testing.T) {
	c, _ := New("https://agent.example", "0.0.0", false)
	got := c.SetResolvers([]string{"10.10.10.140:53", "8.8.8.8:53", "10.10.10.140:53", "10.10.10.141", "resolver.example:53", "127.0.0.1:53", "192.168.1.2:5353", "172.16.0.9:53", "10.0.0.1:53", "10.0.0.2:53"})
	if strings.Join(got, ",") != "10.10.10.140:53,192.168.1.2:5353,172.16.0.9:53,10.0.0.1:53" {
		t.Errorf("kept %v", got)
	}
	if c.Route() != "by name through the control plane resolver" {
		t.Errorf("route %q", c.Route())
	}
	if got := c.SetResolvers(nil); len(got) != 0 || c.Route() != "by name" {
		t.Errorf("an empty list should clear them: %v, %q", got, c.Route())
	}
}

func TestTheAnswersCarryTheControlPlaneResolvers(t *testing.T) {
	var enrolled EnrollResponse
	_ = json.Unmarshal([]byte(`{"machineId":"m","fallbackAddresses":["10.0.0.1:8443"],"controlPlaneResolvers":["10.0.0.2:53"]}`), &enrolled)
	if strings.Join(enrolled.ControlPlaneResolvers, ",") != "10.0.0.2:53" {
		t.Errorf("enroll: %v", enrolled.ControlPlaneResolvers)
	}
	var absent, empty, some CheckInResponse
	_ = json.Unmarshal([]byte(`{"machineId":"m"}`), &absent)
	_ = json.Unmarshal([]byte(`{"machineId":"m","controlPlaneResolvers":[]}`), &empty)
	_ = json.Unmarshal([]byte(`{"machineId":"m","controlPlaneResolvers":["10.0.0.2:53"]}`), &some)
	if absent.ControlPlaneResolvers != nil || empty.ControlPlaneResolvers == nil || len(*empty.ControlPlaneResolvers) != 0 || some.ControlPlaneResolvers == nil || (*some.ControlPlaneResolvers)[0] != "10.0.0.2:53" {
		t.Errorf("absent %v, empty %v, some %v", absent.ControlPlaneResolvers, empty.ControlPlaneResolvers, some.ControlPlaneResolvers)
	}
}

func TestProofRoutesFollowTheAgentsOwnOrder(t *testing.T) {
	allowLoopbackResolvers(t)
	allowLoopback(t)
	ctx := context.Background()

	c, _ := New("https://agent.ops.example", "0.0.0", false)
	if got := strings.Join(c.ProofRoutes(ctx), " "); got != "name" {
		t.Errorf("nothing known: %q", got)
	}
	c.SetFallbacks([]string{"10.10.10.140:8443", "10.10.10.141:8443"})
	if got := strings.Join(c.ProofRoutes(ctx), " "); got != "name connect-to=agent.ops.example:443:10.10.10.140:8443 connect-to=agent.ops.example:443:10.10.10.141:8443" {
		t.Errorf("fallbacks: %q", got)
	}

	dns := fakedns.Start(t, map[string]string{"agent.ops.example": "10.32.0.254"})
	c.SetResolvers([]string{dns.Addr})
	if got := strings.Join(c.ProofRoutes(ctx), " "); got != "resolve=agent.ops.example:443:10.32.0.254 connect-to=agent.ops.example:443:10.10.10.140:8443 connect-to=agent.ops.example:443:10.10.10.141:8443" {
		t.Errorf("resolver: %q", got)
	}

	// a resolver that does not answer: no name route at all (the machine's own resolvers are not used), only the fallbacks
	c.SetResolvers([]string{fakedns.Silent(t)})
	if got := strings.Join(c.ProofRoutes(ctx), " "); got != "connect-to=agent.ops.example:443:10.10.10.140:8443 connect-to=agent.ops.example:443:10.10.10.141:8443" {
		t.Errorf("silent resolver: %q", got)
	}
	c.SetFallbacks(nil)
	if got := c.ProofRoutes(ctx); got == nil || len(got) != 0 {
		t.Errorf("no route: %#v", got)
	}

	// the route that worked last comes first, as for the agent's own calls; a port in the address is kept
	srv, _ := platform(t, 200)
	d, _ := New("http://agent.platform.test:8099", "0.0.0", true)
	d.SetResolvers([]string{fakedns.Start(t, nil).Addr})
	d.SetFallbacks([]string{"127.0.0.1:1", strings.TrimPrefix(srv.URL, "http://")}) // the first refuses at once (nothing on a real network is dialled)
	if _, err := d.CheckIn(ctx); err != nil {
		t.Fatal(err)
	}
	got := d.ProofRoutes(ctx)
	if len(got) != 2 || got[0] != "connect-to=agent.platform.test:8099:"+strings.TrimPrefix(srv.URL, "http://") || got[1] != "connect-to=agent.platform.test:8099:127.0.0.1:1" {
		t.Errorf("preferred first: %q", got)
	}
}
