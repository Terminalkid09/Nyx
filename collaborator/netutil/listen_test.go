package netutil

import (
	"fmt"
	"net"
	"testing"
)

func holdTCP(t *testing.T) (net.Listener, int) {
	t.Helper()
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatalf("hold tcp: %v", err)
	}
	return ln, portOf(ln.Addr())
}

func holdUDP(t *testing.T) (net.PacketConn, int) {
	t.Helper()
	pc, err := net.ListenPacket("udp", ":0")
	if err != nil {
		t.Fatalf("hold udp: %v", err)
	}
	return pc, portOf(pc.LocalAddr())
}

func TestTCPMovesPastABusyPort(t *testing.T) {
	held, port := holdTCP(t)
	defer held.Close()

	ln, bound, err := TCP(port, 5)
	if err != nil {
		t.Fatalf("TCP(%d): %v", port, err)
	}
	defer ln.Close()
	if bound == port {
		t.Fatalf("bound the busy port %d", port)
	}
	if bound != port+1 {
		t.Fatalf("expected the next port %d, got %d", port+1, bound)
	}
}

func TestUDPMovesPastABusyPort(t *testing.T) {
	held, port := holdUDP(t)
	defer held.Close()

	pc, bound, err := UDP(port, 5)
	if err != nil {
		t.Fatalf("UDP(%d): %v", port, err)
	}
	defer pc.Close()
	if bound == port {
		t.Fatalf("bound the busy port %d", port)
	}
	if bound != port+1 {
		t.Fatalf("expected the next port %d, got %d", port+1, bound)
	}
}

func TestUDPPrefersAnExplicitFallback(t *testing.T) {
	held, port := holdUDP(t)
	defer held.Close()

	preferred := port + 500
	if preferred > 65535 {
		preferred = port - 500
	}
	pc, bound, err := UDP(port, 5, preferred)
	if err != nil {
		t.Fatalf("UDP(%d, extra %d): %v", port, preferred, err)
	}
	defer pc.Close()
	if bound != preferred {
		t.Fatalf("expected explicit fallback %d, got %d", preferred, bound)
	}
}

func TestTCPReportsWhenNothingIsFree(t *testing.T) {
	ln, port, err := TCP(65534, 1)
	if err != nil {
		t.Skipf("65534 is already busy: %v", err)
	}
	defer ln.Close()

	if _, _, err := TCP(port, 1); err == nil {
		t.Fatalf("expected an error when %d is the only candidate", port)
	}
	if _, _, err := TCP(70000, 1); err == nil {
		t.Fatal("expected an error for an invalid port")
	}
}

func TestBindPortIsReported(t *testing.T) {
	ln, port, err := TCP(0, 1)
	if err != nil {
		t.Fatalf("TCP(0): %v", err)
	}
	defer ln.Close()
	if port == 0 {
		t.Fatal("TCP(0) did not report the kernel-assigned port")
	}
	if got := ln.Addr().String(); got != fmt.Sprintf("[::]:%d", port) && got != fmt.Sprintf("0.0.0.0:%d", port) {
		t.Fatalf("listener %s does not match reported port %d", got, port)
	}
}
