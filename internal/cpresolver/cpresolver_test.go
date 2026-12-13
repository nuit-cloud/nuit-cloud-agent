package cpresolver

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nuit-cloud/nuit-cloud-agent/internal/cpresolver/fakedns"
)

func TestValidAddressIsAPrivateIPv4AndAPort(t *testing.T) {
	for _, s := range []string{"10.10.10.140:53", "192.168.1.2:5353", "172.16.0.9:53", "172.31.255.1:1", "10.0.0.1:65535"} {
		if !ValidAddress(s) {
			t.Errorf("%s refused", s)
		}
	}
	for _, s := range []string{"8.8.8.8:53", "1.1.1.1:53", "127.0.0.1:53", "169.254.1.1:53", "0.0.0.0:53", "172.32.0.1:53", "100.64.0.1:53", "10.0.0.1",
		"10.0.0.1:0", "10.0.0.1:65536", "10.0.0.1:053", "10.0.0.1:+53", "[fe80::1]:53", "resolver.example:53", "10.0.0.1:53 ", "", "10.1:53", "::ffff:10.0.0.1:53"} {
		if ValidAddress(s) {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestKeepIsValidDistinctAndAtMostFour(t *testing.T) {
	got := Keep([]string{"10.0.0.1:53", "8.8.8.8:53", "10.0.0.1:53", "10.0.0.2:53", "nonsense", "10.0.0.3:53", "10.0.0.4:53", "10.0.0.5:53"}, ValidAddress)
	if strings.Join(got, ",") != "10.0.0.1:53,10.0.0.2:53,10.0.0.3:53,10.0.0.4:53" {
		t.Errorf("kept %v", got)
	}
	if got := Keep(nil, ValidAddress); len(got) != 0 {
		t.Errorf("kept %v from nothing", got)
	}
}

func TestLookupAsksOnlyTheGivenServers(t *testing.T) {
	dns := fakedns.Start(t, map[string]string{"agent.ops.example": "10.32.0.254"})
	ips, err := Lookup(context.Background(), []string{dns.Addr}, "agent.ops.example")
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 1 || ips[0].String() != "10.32.0.254" {
		t.Errorf("got %v", ips)
	}
	if dns.Questions.Load() == 0 {
		t.Error("the fake resolver was never asked")
	}
}

// The control plane resolver refuses UDP from the machines (Docker Desktop gives it a public source address), so it is asked over TCP only.
func TestLookupAsksOverTCPAndNeverUDP(t *testing.T) {
	dns := fakedns.StartRefusingUDP(t, map[string]string{"agent.ops.example": "10.32.0.254"})
	ips, err := Lookup(context.Background(), []string{dns.Addr}, "agent.ops.example")
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 1 || ips[0].String() != "10.32.0.254" {
		t.Errorf("got %v", ips)
	}
	if dns.TCPQuestions.Load() == 0 {
		t.Error("the fake resolver was never asked over TCP")
	}
	if n := dns.UDPQuestions.Load(); n != 0 {
		t.Errorf("asked %d questions over UDP", n)
	}
}

func TestLookupGoesOnToTheNextServerWhenOneIsSilentOrDoesNotKnowTheName(t *testing.T) {
	old := PerServer
	PerServer = 300 * time.Millisecond
	t.Cleanup(func() { PerServer = old })
	silent := fakedns.Silent(t)
	ignorant := fakedns.Start(t, map[string]string{})
	good := fakedns.Start(t, map[string]string{"agent.ops.example": "10.32.0.254"})
	start := time.Now()
	ips, err := Lookup(context.Background(), []string{silent, ignorant.Addr, good.Addr}, "agent.ops.example")
	if err != nil || len(ips) == 0 || ips[0].String() != "10.32.0.254" {
		t.Fatalf("got %v, %v", ips, err)
	}
	if time.Since(start) > 2*time.Second {
		t.Errorf("a silent resolver held the lookup up for %s", time.Since(start))
	}
	if ignorant.Questions.Load() == 0 {
		t.Error("the second resolver was skipped")
	}
}

func TestLookupFailsWhenNoServerAnswers(t *testing.T) {
	old := PerServer
	PerServer = 200 * time.Millisecond
	t.Cleanup(func() { PerServer = old })
	_, err := Lookup(context.Background(), []string{fakedns.Silent(t), fakedns.Start(t, nil).Addr}, "agent.ops.example")
	if err == nil {
		t.Fatal("no resolver knew the name, yet the lookup succeeded")
	}
	if _, err := Lookup(context.Background(), nil, "agent.ops.example"); !errors.Is(err, ErrNoServers) {
		t.Errorf("no servers: %v", err)
	}
}

func TestLookupOfAnAddressAsksNobody(t *testing.T) {
	ips, err := Lookup(context.Background(), nil, "10.0.0.7")
	if err != nil || len(ips) != 1 || ips[0].String() != "10.0.0.7" {
		t.Errorf("got %v, %v", ips, err)
	}
}
