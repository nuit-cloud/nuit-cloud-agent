package client

import (
	"context"
	"net"
	"regexp"

	"github.com/nuit-cloud/nuit-cloud-agent/internal/cpresolver"
)

// platformHostRe is a host name a route may name: what curl is given must be letters, digits, dots and hyphens only.
var platformHostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

// ProofRoutes says how a script on this machine can reach the platform the way the agent itself does, without the machine's own resolvers
// (the network features' proofs, features.sh `platform_reach`, given as NCS_PLATFORM_ROUTES). Each entry is one route, in the order the agent
// would try them now (the route that worked last first):
//
//   - `name`: curl looks the platform's name up itself (no control plane resolver is known, so the agent does the same);
//   - `resolve=<host>:<port>:<address>`: the platform's name at an address the control plane resolver gave just now (curl --resolve);
//   - `connect-to=<host>:<port>:<address>:<port>`: a fallback address (curl --connect-to).
//
// On every route the request is still for the platform's name, so TLS is checked against it. With a control plane resolver known but not
// answering, there is no name route at all (the agent would not use the machine's resolvers either), so the list may be empty.
func (c *Client) ProofRoutes(ctx context.Context) []string {
	if net.ParseIP(c.host) == nil && !platformHostRe.MatchString(c.host) {
		return []string{"name"} // nothing curl could be given safely: by name, as before
	}
	if ip := net.ParseIP(c.host); ip != nil && ip.To4() == nil {
		return []string{"name"} // an IPv6 address needs no lookup, and does not fit curl's host:port:address
	}
	c.mu.Lock()
	fallbacks := append([]string(nil), c.fallbacks...)
	resolvers := append([]string(nil), c.resolvers...)
	c.mu.Unlock()
	var out []string
	for _, r := range c.order() {
		if r > 0 {
			if r <= len(fallbacks) {
				out = append(out, "connect-to="+c.host+":"+c.port+":"+fallbacks[r-1])
			}
			continue
		}
		if len(resolvers) == 0 || net.ParseIP(c.host) != nil {
			out = append(out, "name")
			continue
		}
		ips, err := cpresolver.Lookup(ctx, resolvers, c.host)
		if err != nil {
			continue
		}
		n := 0
		for _, ip := range ips {
			if v4 := ip.To4(); v4 != nil && n < MaxResolvers {
				out = append(out, "resolve="+c.host+":"+c.port+":"+v4.String())
				n++
			}
		}
	}
	if out == nil {
		out = []string{}
	}
	return out
}
