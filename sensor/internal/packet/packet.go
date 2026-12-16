// Package packet parses link/IP headers, reads PCAP files and captures live
// frames on Linux without external dependencies.
package packet

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

const (
	LinkTypeEthernet uint32 = 1
	LinkTypeRaw      uint32 = 101
	MaxPacketSize           = 262144
)

var ErrMalformed = errors.New("malformed packet")

// Endpoints are the fields needed for scope filtering.
type Endpoints struct {
	Src     netip.Addr
	Dst     netip.Addr
	SrcPort uint16
	DstPort uint16
}

func parseIPv4(raw []byte, off int) (Endpoints, error) {
	var ep Endpoints
	if len(raw) < off+20 {
		return ep, fmt.Errorf("%w: short IPv4 header", ErrMalformed)
	}
	ihl := int(raw[off]&0x0f) * 4
	if raw[off]>>4 != 4 || ihl < 20 || len(raw) < off+ihl {
		return ep, fmt.Errorf("%w: invalid IPv4 header", ErrMalformed)
	}
	proto := raw[off+9]
	ep.Src = netip.AddrFrom4([4]byte(raw[off+12 : off+16]))
	ep.Dst = netip.AddrFrom4([4]byte(raw[off+16 : off+20]))
	frag := binary.BigEndian.Uint16(raw[off+6 : off+8])
	if (proto == 6 || proto == 17) && frag&0x1fff == 0 && len(raw) >= off+ihl+4 {
		ep.SrcPort = binary.BigEndian.Uint16(raw[off+ihl : off+ihl+2])
		ep.DstPort = binary.BigEndian.Uint16(raw[off+ihl+2 : off+ihl+4])
	}
	return ep, nil
}

func parseIPv6(raw []byte, off int) (Endpoints, error) {
	var ep Endpoints
	if len(raw) < off+40 {
		return ep, fmt.Errorf("%w: short IPv6 header", ErrMalformed)
	}
	if raw[off]>>4 != 6 {
		return ep, fmt.Errorf("%w: invalid IPv6 header", ErrMalformed)
	}
	next := raw[off+6]
	ep.Src = netip.AddrFrom16([16]byte(raw[off+8 : off+24]))
	ep.Dst = netip.AddrFrom16([16]byte(raw[off+24 : off+40]))
	cursor := off + 40
	for i := 0; i < 8; i++ {
		switch next {
		case 0, 43, 60: // Hop-by-Hop, Routing, Destination Options
			if len(raw) < cursor+8 {
				return ep, nil
			}
			next = raw[cursor]
			headerLen := (int(raw[cursor+1]) + 1) * 8
			cursor += headerLen
		case 44: // Fragment
			if len(raw) < cursor+8 {
				return ep, nil
			}
			frag := binary.BigEndian.Uint16(raw[cursor+2 : cursor+4])
			next = raw[cursor]
			cursor += 8
			if frag&0xfff8 != 0 {
				return ep, nil
			}
		default:
			i = 8
		}
	}
	if (next == 6 || next == 17) && len(raw) >= cursor+4 {
		ep.SrcPort = binary.BigEndian.Uint16(raw[cursor : cursor+2])
		ep.DstPort = binary.BigEndian.Uint16(raw[cursor+2 : cursor+4])
	}
	return ep, nil
}

// Parse extracts IP addresses and TCP/UDP ports from an Ethernet frame (with
// optional VLAN tags) or a raw IP datagram.
func Parse(raw []byte, linkType uint32) (Endpoints, error) {
	var ep Endpoints
	if len(raw) == 0 {
		return ep, fmt.Errorf("%w: empty frame", ErrMalformed)
	}
	switch linkType {
	case LinkTypeRaw:
		switch raw[0] >> 4 {
		case 4:
			return parseIPv4(raw, 0)
		case 6:
			return parseIPv6(raw, 0)
		default:
			return ep, fmt.Errorf("%w: unknown IP version", ErrMalformed)
		}
	case LinkTypeEthernet:
		if len(raw) < 14 {
			return ep, fmt.Errorf("%w: short Ethernet frame", ErrMalformed)
		}
		etherType := binary.BigEndian.Uint16(raw[12:14])
		off := 14
		for i := 0; i < 2; i++ {
			if etherType != 0x8100 && etherType != 0x88a8 && etherType != 0x9100 {
				break
			}
			if len(raw) < off+4 {
				return ep, fmt.Errorf("%w: truncated VLAN tag", ErrMalformed)
			}
			etherType = binary.BigEndian.Uint16(raw[off+2 : off+4])
			off += 4
		}
		switch etherType {
		case 0x0800:
			return parseIPv4(raw, off)
		case 0x86dd:
			return parseIPv6(raw, off)
		default:
			return ep, fmt.Errorf("%w: unsupported EtherType 0x%04x", ErrMalformed, etherType)
		}
	default:
		return ep, fmt.Errorf("%w: unsupported link type %d", ErrMalformed, linkType)
	}
}
