package packet

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func ethernetIPv4UDP(src, dst string, sport, dport uint16) []byte {
	eth := make([]byte, 14)
	binary.BigEndian.PutUint16(eth[12:14], 0x0800)
	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], 28)
	ip[8] = 64
	ip[9] = 17
	if src != "" {
		copy(ip[12:16], net.ParseIP(src).To4())
	}
	if dst != "" {
		copy(ip[16:20], net.ParseIP(dst).To4())
	}
	udp := make([]byte, 8)
	binary.BigEndian.PutUint16(udp[0:2], sport)
	binary.BigEndian.PutUint16(udp[2:4], dport)
	return append(append(eth, ip...), udp...)
}

func TestParseEthernetIPv4UDPAndVLAN(t *testing.T) {
	raw := ethernetIPv4UDP("10.0.0.1", "10.0.0.2", 40000, 53)
	ep, err := Parse(raw, LinkTypeEthernet)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if ep.Src.String() != "10.0.0.1" || ep.Dst.String() != "10.0.0.2" {
		t.Fatalf("bad IPs: %v -> %v", ep.Src, ep.Dst)
	}
	if ep.SrcPort != 40000 || ep.DstPort != 53 {
		t.Fatalf("bad ports: %d -> %d", ep.SrcPort, ep.DstPort)
	}

	// Insert an 802.1Q tag after the Ethernet header.
	vlan := append([]byte{}, raw[:12]...)
	vlan = append(vlan, 0x81, 0x00, 0x00, 0x64)
	vlan = append(vlan, 0x08, 0x00)
	vlan = append(vlan, raw[14:]...)
	ep, err = Parse(vlan, LinkTypeEthernet)
	if err != nil {
		t.Fatalf("Parse VLAN: %v", err)
	}
	if ep.Src.String() != "10.0.0.1" || ep.DstPort != 53 {
		t.Fatalf("bad VLAN endpoints: %+v", ep)
	}
}

func TestParseRawIPv4TCP(t *testing.T) {
	raw := ethernetIPv4UDP("10.0.0.1", "10.0.0.2", 1234, 80)[14:] // bare IPv4
	raw[9] = 6                                                    // TCP
	ep, err := Parse(raw, LinkTypeRaw)
	if err != nil {
		t.Fatalf("Parse raw IPv4: %v", err)
	}
	if ep.Src.String() != "10.0.0.1" || ep.DstPort != 80 {
		t.Fatalf("bad endpoints: %+v", ep)
	}
}

func TestParseIPv6UDPAndExtensionHeader(t *testing.T) {
	// IPv6 header (next header = 60 Destination Options), 8-byte ext header,
	// then UDP ports.
	ip6 := make([]byte, 40)
	ip6[0] = 0x60
	ip6[6] = 60
	copy(ip6[8:24], hexBytes(t, "20010db8000000000000000000000001"))
	copy(ip6[24:40], hexBytes(t, "20010db8000000000000000000000002"))
	ext := []byte{17, 0, 0, 0, 0, 0, 0, 0}
	udp := []byte{0x9c, 0x40, 0x01, 0xbb, 0, 12, 0, 0}
	raw := append(append(ip6, ext...), udp...)
	ep, err := Parse(raw, LinkTypeRaw)
	if err != nil {
		t.Fatalf("Parse IPv6: %v", err)
	}
	if ep.Src.String() != "2001:db8::1" || ep.Dst.String() != "2001:db8::2" {
		t.Fatalf("bad IPv6: %+v", ep)
	}
	if ep.SrcPort != 40000 || ep.DstPort != 443 {
		t.Fatalf("bad ports behind extension header: %+v", ep)
	}
}

func TestParseRejectsMalformed(t *testing.T) {
	cases := []struct {
		name     string
		raw      []byte
		linkType uint32
	}{
		{"empty", nil, LinkTypeEthernet},
		{"short ethernet", []byte{1, 2, 3}, LinkTypeEthernet},
		{"arp", append(ethernetIPv4UDP("10.0.0.1", "10.0.0.2", 1, 2)[:12], 0x08, 0x06), LinkTypeEthernet},
		{"short ipv4", append(make([]byte, 14), 0x45), LinkTypeEthernet},
		{"raw unknown version", []byte{0x00, 1, 2}, LinkTypeRaw},
		{"unsupported linktype", []byte{0x45}, 113},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse(tc.raw, tc.linkType); err == nil {
				t.Fatalf("Parse should fail")
			}
		})
	}
}

func hexBytes(t *testing.T, text string) []byte {
	t.Helper()
	out, err := hex.DecodeString(text)
	if err != nil {
		t.Fatalf("bad hex %q: %v", text, err)
	}
	return out
}

func writePCAP(t *testing.T, path string, order binary.ByteOrder, magic uint32, linkType uint32, records []struct {
	ts   time.Time
	data []byte
}) {
	t.Helper()
	header := make([]byte, 24)
	order.PutUint32(header[0:4], magic)
	order.PutUint16(header[4:6], 2)
	order.PutUint16(header[6:8], 4)
	order.PutUint32(header[16:20], 65535)
	order.PutUint32(header[20:24], linkType)
	body := make([]byte, 0)
	for _, rec := range records {
		ph := make([]byte, 16)
		order.PutUint32(ph[0:4], uint32(rec.ts.Unix()))
		frac := uint32(rec.ts.Nanosecond())
		if magic == 0xa1b2c3d4 {
			frac /= 1000
		}
		order.PutUint32(ph[4:8], frac)
		order.PutUint32(ph[8:12], uint32(len(rec.data)))
		order.PutUint32(ph[12:16], uint32(len(rec.data)))
		body = append(body, ph...)
		body = append(body, rec.data...)
	}
	if err := os.WriteFile(path, append(header, body...), 0o600); err != nil {
		t.Fatalf("write pcap: %v", err)
	}
}

func TestOpenPCAPMicroAndNanoBothByteOrders(t *testing.T) {
	raw := ethernetIPv4UDP("10.0.0.1", "10.0.0.2", 40000, 53)
	fixtures := []struct {
		name  string
		order binary.ByteOrder
		magic uint32
	}{
		{"le-micro", binary.LittleEndian, 0xa1b2c3d4},
		{"be-micro", binary.BigEndian, 0xa1b2c3d4},
		{"le-nano", binary.LittleEndian, 0xa1b23c4d},
		{"be-nano", binary.BigEndian, 0xa1b23c4d},
	}
	for _, fx := range fixtures {
		t.Run(fx.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "capture.pcap")
			ts := time.Date(2026, 1, 2, 3, 4, 5, 123456789, time.UTC)
			writePCAP(t, path, fx.order, fx.magic, LinkTypeEthernet, []struct {
				ts   time.Time
				data []byte
			}{{ts, raw}})
			src, err := OpenPCAP(path)
			if err != nil {
				t.Fatalf("OpenPCAP: %v", err)
			}
			defer src.Close()
			rec, err := src.Next(context.Background())
			if err != nil {
				t.Fatalf("Next: %v", err)
			}
			if rec.LinkType != LinkTypeEthernet {
				t.Fatalf("link type = %d", rec.LinkType)
			}
			if string(rec.Data) != string(raw) {
				t.Fatalf("payload changed")
			}
			wantNsec := 123456000
			if fx.magic == 0xa1b23c4d {
				wantNsec = 123456789
			}
			if rec.Timestamp.UnixNano() != time.Unix(ts.Unix(), int64(wantNsec)).UnixNano() {
				t.Fatalf("timestamp = %v, want nsec %d", rec.Timestamp, wantNsec)
			}
			if _, err := src.Next(context.Background()); !errors.Is(err, io.EOF) {
				t.Fatalf("second Next err = %v, want EOF", err)
			}
		})
	}
}

func TestOpenPCAPRejectsTruncatedAndUnsupported(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.pcap")
	if err := os.WriteFile(bad, []byte{1, 2, 3}, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenPCAP(bad); err == nil {
		t.Fatal("truncated header should fail")
	}

	unsupported := filepath.Join(dir, "raw.pcap")
	writePCAP(t, unsupported, binary.LittleEndian, 0xa1b2c3d4, 113, nil)
	if _, err := OpenPCAP(unsupported); err == nil {
		t.Fatal("unsupported linktype should fail")
	}

	truncated := filepath.Join(dir, "truncated.pcap")
	raw := ethernetIPv4UDP("10.0.0.1", "10.0.0.2", 40000, 53)
	writePCAP(t, truncated, binary.LittleEndian, 0xa1b2c3d4, LinkTypeEthernet, []struct {
		ts   time.Time
		data []byte
	}{{time.Now(), raw}})
	payload, _ := os.ReadFile(truncated)
	if err := os.WriteFile(truncated, payload[:len(payload)-4], 0o600); err != nil {
		t.Fatal(err)
	}
	src, err := OpenPCAP(truncated)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer src.Close()
	if _, err := src.Next(context.Background()); err == nil {
		t.Fatal("truncated packet data should fail")
	}
}
