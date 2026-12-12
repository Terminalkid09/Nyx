package dns

import "testing"

func TestHandleIgnoresTruncatedQuestionInsteadOfPanicking(t *testing.T) {
	// qdcount=1, then an empty QNAME at offset 12. The old code read
	// data[12] as QTYPE and panicked on data[13]; parseName returns next=13
	// and the handler must stop before touching QTYPE/QCLASS.
	packet := []byte{0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	server := &Server{domain: "oast.test"}
	server.handle(nil, nil, packet)
}

func TestParseNameReturnsTheOffsetOfTheNextField(t *testing.T) {
	packet := []byte("\x03www\x07example\x03com\x00\x00\x01\x00\x01")
	name, next, err := parseName(packet, 0)
	if err != nil {
		t.Fatalf("parseName: %v", err)
	}
	if string(name) != "www.example.com" {
		t.Fatalf("name = %q", name)
	}
	if next != 17 {
		t.Fatalf("next = %d, want 17", next)
	}
}
