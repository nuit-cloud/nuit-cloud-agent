// Package cpresolver looks names up through the control plane resolver (nuit-cloud/nuit-cloud#259, #260): the control plane's own DNS server,
// which the platform names to the agent by its addresses. The agent is a control plane service on the machine, so the platform's name is looked up
// there and never through the machine's own resolvers (/etc/resolv.conf stays the platform resolvers, for everything else on the machine).
//
// The control plane resolver is always asked over TCP, never UDP: it runs in Docker Desktop on the control plane Mac, which hands published UDP
// to the container with a public source address, so its private-only access list refuses UDP from the machines; TCP keeps the machine's own
// address (nuit-cloud/nuit-cloud#259).
package cpresolver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// Max is how many control plane resolver addresses are kept.
const Max = 4

// PerServer bounds one resolver's answer (both the A and AAAA questions); a resolver that does not answer in time is passed over for the next.
var PerServer = 3 * time.Second

// ValidAddress reports whether s is `a.b.c.d:port` with a private IPv4 host and a port from 1 to 65535. The control plane resolver and the
// platform's fallback addresses are both on the platform's own network; a public address is refused.
func ValidAddress(s string) bool {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() == nil || !ip.IsPrivate() || strings.Count(host, ".") != 3 {
		return false
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535 && strconv.Itoa(n) == port
}

// Keep returns the entries of list that valid accepts, each once, in order, at most Max.
func Keep(list []string, valid func(string) bool) []string {
	var kept []string
	seen := map[string]bool{}
	for _, a := range list {
		if len(kept) < Max && valid(a) && !seen[a] {
			kept = append(kept, a)
			seen[a] = true
		}
	}
	return kept
}

// ErrNoServers is returned by Lookup when it is given no resolver to ask.
var ErrNoServers = errors.New("no control plane resolver is known")

// Lookup asks each server in turn (a.b.c.d:port, over TCP) for host's addresses and returns the first non-empty answer, IPv4 addresses first.
// Only the given servers are asked: the machine's /etc/resolv.conf servers and search domains are not used (the name is asked as an absolute
// name). A server that fails, times out (PerServer) or knows no address for the name is passed over for the next. An IP address is returned as
// it is.
func Lookup(ctx context.Context, servers []string, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	if len(servers) == 0 {
		return nil, ErrNoServers
	}
	name := host
	if !strings.HasSuffix(name, ".") {
		name += "." // absolute: no search domain is tried
	}
	var lastErr error
	for _, server := range servers {
		ips, err := lookupOne(ctx, server, name)
		if err == nil && len(ips) > 0 {
			return ips, nil
		}
		if err == nil {
			err = fmt.Errorf("no address for %s", host)
		}
		lastErr = fmt.Errorf("control plane resolver %s: %w", server, err)
		if ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}

func lookupOne(ctx context.Context, server, name string) ([]net.IP, error) {
	ctx, cancel := context.WithTimeout(ctx, PerServer)
	defer cancel()
	r := &net.Resolver{
		PreferGo:     true,
		StrictErrors: true,
		// Every question goes to this server, whatever server the resolver would have picked from the machine's configuration, and over TCP
		// whatever network the resolver asks for (it tries udp first): a Conn that is not a PacketConn is spoken to with TCP's length-prefixed
		// framing (RFC 7766; net.Resolver.Dial's documentation and Resolver.exchange in Go's net/dnsclient_unix.go).
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: PerServer}
			return d.DialContext(ctx, "tcp", server)
		},
	}
	addrs, err := r.LookupIPAddr(ctx, name)
	if err != nil {
		return nil, err
	}
	var v4, v6 []net.IP
	for _, a := range addrs {
		if a.IP.To4() != nil {
			v4 = append(v4, a.IP)
		} else {
			v6 = append(v6, a.IP)
		}
	}
	return append(v4, v6...), nil
}
