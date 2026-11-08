package server

import (
	"fmt"
	"net"
	"net/http"
	"strings"
)

// TrustedProxies is the set of peers allowed to set X-Forwarded-For on behalf
// of a client.
//
// The zero value trusts nobody. That is the safe default: if the server can be
// reached directly, anyone can send X-Forwarded-For, and honoring it would let
// a caller choose the address written to the audit log and used as the login
// rate-limit key. Behind an ingress, the operator opts in explicitly.
type TrustedProxies struct {
	any  bool
	nets []*net.IPNet
}

// ParseTrustedProxies reads a comma-separated list of CIDRs, or a bare IP
// (treated as a single-host network). The special values "true" and "*" trust
// every peer, which is only safe when the server is not directly reachable;
// "false" and the empty string trust nobody.
func ParseTrustedProxies(spec string) (TrustedProxies, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" || strings.EqualFold(spec, "false") {
		return TrustedProxies{}, nil
	}
	if spec == "*" || strings.EqualFold(spec, "true") {
		return TrustedProxies{any: true}, nil
	}

	var out TrustedProxies
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if !strings.Contains(part, "/") {
			ip := net.ParseIP(part)
			if ip == nil {
				return TrustedProxies{}, fmt.Errorf("COFFER_TRUSTED_PROXIES: %q is not an IP address or CIDR", part)
			}
			bits := 128
			if ip.To4() != nil {
				bits = 32
			}
			out.nets = append(out.nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			continue
		}
		_, n, err := net.ParseCIDR(part)
		if err != nil {
			return TrustedProxies{}, fmt.Errorf("COFFER_TRUSTED_PROXIES: %q is not a CIDR: %w", part, err)
		}
		out.nets = append(out.nets, n)
	}
	if len(out.nets) == 0 && !out.any {
		return TrustedProxies{}, fmt.Errorf("COFFER_TRUSTED_PROXIES is set but contains no entries")
	}
	return out, nil
}

func (t TrustedProxies) trusted(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if t.any {
		return true
	}
	for _, n := range t.nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// clientIP returns the address a request should be attributed to.
//
// It uses RemoteAddr unless that peer is a configured trusted proxy and the
// request carries X-Forwarded-For. In that case it walks the header from right
// to left, skipping trusted proxies, and returns the first untrusted hop — the
// entry an edge proxy actually appended. The leftmost value is attacker
// controlled and is never trusted on its own.
func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	remote := net.ParseIP(host)
	if remote == nil || !s.trustedProxies.trusted(remote) {
		return host
	}

	var hops []string
	for _, header := range r.Header.Values("X-Forwarded-For") {
		for _, part := range strings.Split(header, ",") {
			if part = strings.TrimSpace(part); part != "" {
				hops = append(hops, part)
			}
		}
	}

	// "*" means "the immediate peer is a trusted proxy", not "every hop is
	// trusted". The address that proxy appended is the rightmost hop; taking
	// the leftmost one instead would hand the client control of the value,
	// because a caller can send a forged X-Forwarded-For that the proxy then
	// appends to.
	if s.trustedProxies.any {
		for i := len(hops) - 1; i >= 0; i-- {
			if ip := parseHop(hops[i]); ip != nil {
				return ip.String()
			}
		}
		return host
	}

	for i := len(hops) - 1; i >= 0; i-- {
		ip := parseHop(hops[i])
		if ip == nil {
			continue
		}
		if s.trustedProxies.trusted(ip) {
			continue
		}
		return ip.String()
	}
	// Every hop was a trusted proxy. The leftmost valid entry is then the
	// origin the chain saw; returning it is still better than attributing the
	// request to the last proxy. Unparseable input falls back to the peer.
	for _, hop := range hops {
		if ip := parseHop(hop); ip != nil {
			return ip.String()
		}
	}
	return host
}

func parseHop(s string) net.IP {
	if ip := net.ParseIP(s); ip != nil {
		return ip
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		return net.ParseIP(host)
	}
	return nil
}
