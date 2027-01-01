package packet

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"time"
)

// Record is one captured frame with its timestamp.
type Record struct {
	Timestamp time.Time
	Data      []byte
	LinkType  uint32
}

// Source yields captured records. Next returns io.EOF for a finished file.
type Source interface {
	Next(ctx context.Context) (Record, error)
	Close() error
}

type pcapSource struct {
	file     *os.File
	order    binary.ByteOrder
	nano     bool
	linkType uint32
}

// OpenPCAP opens a classic PCAP file (microsecond or nanosecond, either byte
// order). Supported link types are Ethernet and raw IP.
func OpenPCAP(path string) (Source, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	var header [24]byte
	if _, err := io.ReadFull(f, header[:]); err != nil {
		f.Close()
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, errors.New("truncated PCAP global header")
		}
		return nil, err
	}
	le := binary.LittleEndian.Uint32(header[0:4])
	be := binary.BigEndian.Uint32(header[0:4])
	var order binary.ByteOrder
	var nano bool
	switch {
	case le == 0xa1b2c3d4:
		order = binary.LittleEndian
	case be == 0xa1b2c3d4:
		order = binary.BigEndian
	case le == 0xa1b23c4d:
		order = binary.LittleEndian
		nano = true
	case be == 0xa1b23c4d:
		order = binary.BigEndian
		nano = true
	default:
		f.Close()
		return nil, fmt.Errorf("unsupported PCAP magic 0x%08x", be)
	}
	linkType := order.Uint32(header[20:24])
	if linkType != LinkTypeEthernet && linkType != LinkTypeRaw {
		f.Close()
		return nil, fmt.Errorf("unsupported PCAP link type %d (expected Ethernet=1 or raw IP=101)", linkType)
	}
	return &pcapSource{file: f, order: order, nano: nano, linkType: linkType}, nil
}

func (s *pcapSource) Next(ctx context.Context) (Record, error) {
	select {
	case <-ctx.Done():
		return Record{}, ctx.Err()
	default:
	}
	var header [16]byte
	if _, err := io.ReadFull(s.file, header[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return Record{}, io.EOF
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return Record{}, errors.New("truncated PCAP packet header")
		}
		return Record{}, err
	}
	tsSec := s.order.Uint32(header[0:4])
	tsFrac := s.order.Uint32(header[4:8])
	inclLen := s.order.Uint32(header[8:12])
	if inclLen > MaxPacketSize {
		return Record{}, fmt.Errorf("PCAP packet length %d exceeds limit %d", inclLen, MaxPacketSize)
	}
	data := make([]byte, inclLen)
	if _, err := io.ReadFull(s.file, data); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return Record{}, errors.New("truncated PCAP packet data")
		}
		return Record{}, err
	}
	nsec := int64(tsFrac)
	if !s.nano {
		nsec *= 1000
	}
	return Record{
		Timestamp: time.Unix(int64(tsSec), nsec).UTC(),
		Data:      data,
		LinkType:  s.linkType,
	}, nil
}

func (s *pcapSource) Close() error {
	return s.file.Close()
}
