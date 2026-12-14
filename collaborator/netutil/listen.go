// Package netutil binds listeners on the first available port.
//
// Nyx starts several helpers (API, proxy, CA portal, collaborator) next to
// whatever else is already running on the machine. A helper must not die
// because its preferred port is taken: it walks forward until it finds a free
// one and reports which port it actually owns.
package netutil

import (
	"fmt"
	"net"
)

const defaultAttempts = 50

func portOf(addr net.Addr) int {
	switch a := addr.(type) {
	case *net.TCPAddr:
		return a.Port
	case *net.UDPAddr:
		return a.Port
	default:
		return 0
	}
}

// TCP listens on start, then on the following ports, and returns the listener
// together with the port it bound.
func TCP(start, attempts int) (net.Listener, int, error) {
	if attempts <= 0 {
		attempts = defaultAttempts
	}
	var lastErr error
	for i := 0; i < attempts; i++ {
		port := start + i
		if port < 0 || port > 65535 {
			break
		}
		ln, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
		if err == nil {
			return ln, portOf(ln.Addr()), nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("start port %d is outside 0-65535", start)
	}
	return nil, 0, fmt.Errorf(
		"no free TCP port from %d (%d attempts): %w", start, attempts, lastErr,
	)
}

// UDP listens on start, then on the extra candidates (used for the DNS port:
// 5353 and 15353 are the useful fallbacks when 53 is taken), then on the
// following ports. It returns the socket and the bound port.
func UDP(start, attempts int, extras ...int) (net.PacketConn, int, error) {
	if attempts <= 0 {
		attempts = defaultAttempts
	}

	ports := make([]int, 0, attempts+len(extras))
	seen := make(map[int]bool, attempts+len(extras))
	add := func(port int) {
		if port < 0 || port > 65535 || seen[port] {
			return
		}
		seen[port] = true
		ports = append(ports, port)
	}

	add(start)
	for _, port := range extras {
		add(port)
	}
	for i := 1; i < attempts; i++ {
		add(start + i)
	}

	var lastErr error
	for _, port := range ports {
		pc, err := net.ListenPacket("udp", fmt.Sprintf(":%d", port))
		if err == nil {
			return pc, portOf(pc.LocalAddr()), nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no valid candidate ports from %d", start)
	}
	return nil, 0, fmt.Errorf(
		"no free UDP port from %d (%d candidates): %w", start, len(ports), lastErr,
	)
}
