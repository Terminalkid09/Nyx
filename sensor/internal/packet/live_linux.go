//go:build linux

package packet

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"syscall"
	"time"
)

var ErrClosed = errors.New("capture closed")

type liveSource struct {
	fd     int
	closed atomic.Bool
}

func htons(v uint16) uint16 {
	return v<<8 | v>>8
}

// OpenLive captures raw Ethernet frames with an AF_PACKET socket. It needs
// CAP_NET_RAW (root or the cap_net_raw file capability).
func OpenLive(iface string) (Source, error) {
	if iface == "" {
		return nil, errors.New("interface is required")
	}
	ifaceObj, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, fmt.Errorf("interface %q: %w", iface, err)
	}
	protocol := int(htons(syscall.ETH_P_ALL))
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, protocol)
	if err != nil {
		return nil, fmt.Errorf("raw socket: %w", err)
	}
	if err := syscall.SetNonblock(fd, true); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("nonblocking socket: %w", err)
	}
	addr := &syscall.SockaddrLinklayer{
		Protocol: uint16(protocol),
		Ifindex:  ifaceObj.Index,
	}
	if err := syscall.Bind(fd, addr); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("bind %s: %w", iface, err)
	}
	return &liveSource{fd: fd}, nil
}

func (s *liveSource) Next(ctx context.Context) (Record, error) {
	buf := make([]byte, 65536)
	for {
		if s.closed.Load() {
			return Record{}, ErrClosed
		}
		select {
		case <-ctx.Done():
			return Record{}, ctx.Err()
		default:
		}
		n, _, err := syscall.Recvfrom(s.fd, buf, 0)
		if err == nil && n > 0 {
			data := make([]byte, n)
			copy(data, buf[:n])
			return Record{
				Timestamp: time.Now().UTC(),
				Data:      data,
				LinkType:  LinkTypeEthernet,
			}, nil
		}
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EINTR) {
				select {
				case <-ctx.Done():
					return Record{}, ctx.Err()
				case <-time.After(50 * time.Millisecond):
				}
				continue
			}
			if errors.Is(err, syscall.EBADF) || s.closed.Load() {
				return Record{}, ErrClosed
			}
			return Record{}, fmt.Errorf("recv: %w", err)
		}
	}
}

func (s *liveSource) Close() error {
	if s.closed.CompareAndSwap(false, true) {
		return syscall.Close(s.fd)
	}
	return nil
}

var _ Source = (*liveSource)(nil)
