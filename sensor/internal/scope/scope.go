// Package scope enforces the engagement allowlist before events leave the sensor.
package scope

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

const MaxEntries = 64

// Scope is the operator-approved engagement scope received at pairing time.
type Scope struct {
	networks []netip.Prefix
	ports    map[uint16]struct{}
}

// Parse validates CIDRs and optional ports. A /0 network is rejected: an
// engagement scope must be narrower than "the whole internet".
func Parse(cidrs []string, ports []int) (*Scope, error) {
	if len(cidrs) == 0 {
		return nil, errors.New("scope requires at least one CIDR")
	}
	if len(cidrs) > MaxEntries {
		return nil, fmt.Errorf("scope accepts at most %d CIDRs", MaxEntries)
	}
	if len(ports) > MaxEntries {
		return nil, fmt.Errorf("scope accepts at most %d ports", MaxEntries)
	}
	sc := &Scope{ports: make(map[uint16]struct{})}
	for _, raw := range cidrs {
		text := strings.TrimSpace(raw)
		prefix, err := netip.ParsePrefix(text)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", raw, err)
		}
		prefix = prefix.Masked()
		if prefix.Bits() == 0 {
			return nil, errors.New("scope must not include a /0 network")
		}
		sc.networks = append(sc.networks, prefix)
	}
	for _, port := range ports {
		if port < 1 || port > 65535 {
			return nil, fmt.Errorf("port %d is outside 1-65535", port)
		}
		sc.ports[uint16(port)] = struct{}{}
	}
	return sc, nil
}

// Match reports whether either endpoint IP is inside the scope and, when
// ports are configured, whether either endpoint port is allowed.
func (s *Scope) Match(src, dst netip.Addr, srcPort, dstPort uint16) bool {
	if s == nil {
		return false
	}
	src = src.Unmap()
	dst = dst.Unmap()
	inNetwork := false
	for _, prefix := range s.networks {
		if (src.IsValid() && prefix.Contains(src)) || (dst.IsValid() && prefix.Contains(dst)) {
			inNetwork = true
			break
		}
	}
	if !inNetwork {
		return false
	}
	if len(s.ports) > 0 {
		_, srcOK := s.ports[srcPort]
		_, dstOK := s.ports[dstPort]
		if !srcOK && !dstOK {
			return false
		}
	}
	return true
}
