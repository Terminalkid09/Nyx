package scope

import (
	"net/netip"
	"testing"
)

func TestParseRejectsUnsafeScopes(t *testing.T) {
	cases := []struct {
		name  string
		cidrs []string
		ports []int
	}{
		{"empty", nil, nil},
		{"zero network", []string{"0.0.0.0/0"}, nil},
		{"zero v6", []string{"::/0"}, nil},
		{"bad cidr", []string{"not-a-cidr"}, nil},
		{"bad port low", []string{"10.0.0.0/24"}, []int{0}},
		{"bad port high", []string{"10.0.0.0/24"}, []int{65536}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse(tc.cidrs, tc.ports); err == nil {
				t.Fatalf("Parse(%v, %v) should fail", tc.cidrs, tc.ports)
			}
		})
	}
}

func TestMatchAllowsEitherSideAndPort(t *testing.T) {
	sc, err := Parse([]string{"10.0.0.0/24", "2001:db8::/32"}, []int{53, 443})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	scNoPorts, err := Parse([]string{"10.0.0.42/24"}, nil)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	cases := []struct {
		name     string
		scope    *Scope
		src      string
		dst      string
		srcPort  uint16
		dstPort  uint16
		expected bool
	}{
		{"src in scope port matches", sc, "10.0.0.5", "8.8.8.8", 40000, 53, true},
		{"dst in scope port matches", sc, "192.168.1.5", "10.0.0.53", 53000, 53, true},
		{"v6 in scope", sc, "2001:db8::1", "2001:db8::2", 40000, 443, true},
		{"out of scope", sc, "192.168.1.5", "8.8.8.8", 53000, 53, false},
		{"port out of scope", sc, "10.0.0.5", "8.8.8.8", 40000, 80, false},
		{"no port filter", scNoPorts, "10.0.0.42", "8.8.8.8", 12345, 80, true},
		{"host bits masked", scNoPorts, "10.0.1.1", "8.8.8.8", 1, 2, false},
		{"mapped ipv4", scNoPorts, "::ffff:10.0.0.42", "8.8.8.8", 1, 2, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := netip.MustParseAddr(tc.src)
			dst := netip.MustParseAddr(tc.dst)
			if got := tc.scope.Match(src, dst, tc.srcPort, tc.dstPort); got != tc.expected {
				t.Fatalf("Match = %v, want %v", got, tc.expected)
			}
		})
	}
}
