package server

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxClientLength is the most characters stored of a User-Agent.
const maxClientLength = 512

// client is what Ilune itself can see about the sender of a request.
type client struct {
	// Address is the caller's IP address, or the zero Addr if unknown.
	Address netip.Addr
	// Agent is the User-Agent, without control characters and cut to size.
	Agent string
}

type clientKey struct{}

func clientFrom(ctx context.Context) client {
	c, _ := ctx.Value(clientKey{}).(client)
	return c
}

// ParseTrustedProxies reads ILUNE_TRUSTED_PROXIES, a comma-separated list of IP
// addresses or prefixes such as 10.0.0.0/8. Ilune believes X-Forwarded-For only
// from these proxies.
func ParseTrustedProxies(value string) ([]netip.Prefix, error) {
	var proxies []netip.Prefix
	for entry := range strings.SplitSeq(value, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if prefix, err := netip.ParsePrefix(entry); err == nil {
			proxies = append(proxies, prefix.Masked())
			continue
		}
		addr, err := netip.ParseAddr(entry)
		if err != nil {
			return nil, fmt.Errorf("ILUNE_TRUSTED_PROXIES: %q is neither an IP address nor a CIDR "+
				"prefix such as 10.0.0.0/8", entry)
		}
		proxies = append(proxies, netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen()))
	}
	return proxies, nil
}

// clientOf returns who sent the request. The address is the one that connected,
// unless it is a trusted proxy. Then X-Forwarded-For is read from the right,
// and the first address that is not a trusted proxy is used. Entries further
// left could be forged, so they are never read. If an entry is not an address,
// the proxy that sent it is used.
func clientOf(r *http.Request, trusted []netip.Prefix) client {
	c := client{Agent: boundedAgent(r.UserAgent())}
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return c
	}
	c.Address = plain(peer.Addr())
	if !isTrusted(c.Address, trusted) {
		return c
	}
	var hops []string
	for _, header := range r.Header.Values("X-Forwarded-For") {
		hops = append(hops, strings.Split(header, ",")...)
	}
	for _, hop := range slices.Backward(hops) {
		addr, ok := parseHop(hop)
		if !ok {
			return c
		}
		c.Address = addr
		if !isTrusted(c.Address, trusted) {
			return c
		}
	}
	return c
}

// Some proxies add a port to the address.
func parseHop(hop string) (netip.Addr, bool) {
	hop = strings.TrimSpace(hop)
	if addr, err := netip.ParseAddr(hop); err == nil {
		return plain(addr), true
	}
	if addrPort, err := netip.ParseAddrPort(hop); err == nil {
		return plain(addrPort.Addr()), true
	}
	return netip.Addr{}, false
}

// plain removes an IPv6 zone, which the database cannot store, and turns an
// IPv4-mapped IPv6 address into IPv4.
func plain(addr netip.Addr) netip.Addr {
	return addr.WithZone("").Unmap()
}

func isTrusted(addr netip.Addr, trusted []netip.Prefix) bool {
	for _, prefix := range trusted {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// boundedAgent removes invalid UTF-8 and control characters, then cuts the
// User-Agent to maxClientLength, so that it is safe to store and show.
func boundedAgent(agent string) string {
	var b strings.Builder
	count := 0
	for _, r := range agent {
		if r == utf8.RuneError || unicode.IsControl(r) {
			continue
		}
		if count == maxClientLength {
			break
		}
		b.WriteRune(r)
		count++
	}
	return b.String()
}
