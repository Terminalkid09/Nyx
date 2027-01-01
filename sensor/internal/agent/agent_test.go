package agent

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Terminalkid09/nyx/sensor/internal/packet"
	"github.com/Terminalkid09/nyx/sensor/internal/scope"
	"github.com/Terminalkid09/nyx/sensor/internal/wire"
)

func udpFrame(src, dst string, sport, dport uint16) []byte {
	eth := make([]byte, 14)
	binary.BigEndian.PutUint16(eth[12:14], 0x0800)
	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], 28)
	ip[8] = 64
	ip[9] = 17
	copy(ip[12:16], []byte{10, 0, 0, 1})
	copy(ip[16:20], []byte{10, 0, 0, 2})
	parseIPv4(ip[12:16], src)
	parseIPv4(ip[16:20], dst)
	udp := make([]byte, 8)
	binary.BigEndian.PutUint16(udp[0:2], sport)
	binary.BigEndian.PutUint16(udp[2:4], dport)
	return append(append(eth, ip...), udp...)
}

func parseIPv4(out []byte, text string) {
	parts := strings.Split(text, ".")
	for i, part := range parts {
		var n int
		fmt.Sscanf(part, "%d", &n)
		out[i] = byte(n)
	}
}

func writeTestPCAP(t *testing.T, path string, frames ...[]byte) {
	t.Helper()
	header := make([]byte, 24)
	binary.LittleEndian.PutUint32(header[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(header[4:6], 2)
	binary.LittleEndian.PutUint16(header[6:8], 4)
	binary.LittleEndian.PutUint32(header[16:20], 65535)
	binary.LittleEndian.PutUint32(header[20:24], packet.LinkTypeEthernet)
	body := make([]byte, 0)
	base := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	for i, frame := range frames {
		ph := make([]byte, 16)
		binary.LittleEndian.PutUint32(ph[0:4], uint32(base.Unix()))
		binary.LittleEndian.PutUint32(ph[4:8], uint32(i*1000))
		binary.LittleEndian.PutUint32(ph[8:12], uint32(len(frame)))
		binary.LittleEndian.PutUint32(ph[12:16], uint32(len(frame)))
		body = append(body, ph...)
		body = append(body, frame...)
	}
	if err := os.WriteFile(path, append(header, body...), 0o600); err != nil {
		t.Fatalf("write pcap: %v", err)
	}
}

func testScope(t *testing.T) *scope.Scope {
	t.Helper()
	sc, err := scope.Parse([]string{"10.0.0.0/24"}, []int{53})
	if err != nil {
		t.Fatalf("scope: %v", err)
	}
	return sc
}

func TestPairExchangesCodeForToken(t *testing.T) {
	var gotReq wire.PairRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/sensors/pair" {
			http.NotFound(w, r)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&gotReq); err != nil {
			t.Errorf("decode pair request: %v", err)
		}
		if r.Header.Get("X-Sensor-Token") != "" {
			t.Error("pair request must not send a token")
		}
		json.NewEncoder(w).Encode(wire.PairResponse{
			SensorID:   "sensor-abc123",
			Token:      "nyxs_secret",
			Name:       "rpi-lab",
			ScopeCIDRs: []string{"10.0.0.0/24"},
			Ports:      []int{53},
			IngestPath: "/api/sensors/ingest",
		})
	}))
	defer server.Close()

	resp, err := NewClient(server.URL, 5*time.Second).Pair(context.Background(), "one-time-code")
	if err != nil {
		t.Fatalf("Pair: %v", err)
	}
	if gotReq.Code != "one-time-code" || gotReq.AgentVersion != AgentVersion {
		t.Fatalf("bad pair request: %+v", gotReq)
	}
	if resp.Token != "nyxs_secret" || resp.SensorID != "sensor-abc123" {
		t.Fatalf("bad pair response: %+v", resp)
	}
	if len(resp.ScopeCIDRs) != 1 || resp.ScopeCIDRs[0] != "10.0.0.0/24" {
		t.Fatalf("bad scope: %+v", resp.ScopeCIDRs)
	}
}

type ingestRecorder struct {
	mu       sync.Mutex
	token    string
	batches  []wire.Batch
	failCode int
	calls    int
}

func (rec *ingestRecorder) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/sensors/ingest" {
			http.NotFound(w, r)
			return
		}
		rec.mu.Lock()
		rec.calls++
		rec.token = r.Header.Get("X-Sensor-Token")
		fail := rec.failCode
		rec.mu.Unlock()
		if fail != 0 {
			http.Error(w, "unavailable", fail)
			return
		}
		var batch wire.Batch
		if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
			t.Errorf("decode batch: %v", err)
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		rec.mu.Lock()
		rec.batches = append(rec.batches, batch)
		rec.mu.Unlock()
		json.NewEncoder(w).Encode(wire.Result{
			SensorID: "sensor-1", Accepted: len(batch.Packets), PacketsReceived: len(batch.Packets),
		})
	}
}

func (rec *ingestRecorder) snapshot() ([]wire.Batch, string, int) {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	batches := append([]wire.Batch(nil), rec.batches...)
	return batches, rec.token, rec.calls
}

func (rec *ingestRecorder) setFail(code int) {
	rec.mu.Lock()
	rec.failCode = code
	rec.mu.Unlock()
}

func newTestAgent(t *testing.T, url string, spoolDir string, batchSize int) *Agent {
	t.Helper()
	spool, err := NewSpool(spoolDir)
	if err != nil {
		t.Fatalf("spool: %v", err)
	}
	return &Agent{
		Client:    NewClient(url, 5*time.Second),
		Scope:     testScope(t),
		Token:     "nyxs_sensor_token",
		Spool:     spool,
		BatchSize: batchSize,
	}
}

func TestRunFiltersOutOfScopeAndMalformedBeforeSending(t *testing.T) {
	rec := &ingestRecorder{}
	server := httptest.NewServer(rec.handler(t))
	defer server.Close()

	inScope := udpFrame("10.0.0.5", "10.0.0.53", 40000, 53)
	outOfScopeIP := udpFrame("192.168.1.5", "8.8.8.8", 40000, 53)
	outOfScopePort := udpFrame("10.0.0.5", "10.0.0.9", 40000, 80)
	malformed := []byte{1, 2, 3}
	path := filepath.Join(t.TempDir(), "lab.pcap")
	writeTestPCAP(t, path, inScope, outOfScopeIP, outOfScopePort, malformed)

	src, err := packet.OpenPCAP(path)
	if err != nil {
		t.Fatalf("OpenPCAP: %v", err)
	}
	defer src.Close()

	ag := newTestAgent(t, server.URL, filepath.Join(t.TempDir(), "spool"), 64)
	stats, err := ag.Run(context.Background(), src, time.Second)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if stats.Read != 4 || stats.Sent != 1 || stats.Queued != 0 {
		t.Fatalf("stats = %+v", stats)
	}
	if stats.DroppedOutOfScope != 2 || stats.DroppedInvalid != 1 {
		t.Fatalf("drops = %+v", stats)
	}

	batches, token, calls := rec.snapshot()
	if calls != 1 || len(batches) != 1 {
		t.Fatalf("calls=%d batches=%d, want 1/1", calls, len(batches))
	}
	if token != "nyxs_sensor_token" {
		t.Fatalf("token header = %q", token)
	}
	batch := batches[0]
	if batch.AgentVersion != AgentVersion || len(batch.Packets) != 1 {
		t.Fatalf("batch = %+v", batch)
	}
	gotRaw, err := base64.StdEncoding.DecodeString(batch.Packets[0].Data)
	if err != nil {
		t.Fatalf("base64: %v", err)
	}
	if string(gotRaw) != string(inScope) {
		t.Fatal("forwarded frame differs from the in-scope frame")
	}
	if batch.Packets[0].LinkType != packet.LinkTypeEthernet {
		t.Fatalf("linktype = %d", batch.Packets[0].LinkType)
	}
	if batch.Packets[0].Timestamp != "2026-03-04T05:06:07Z" {
		t.Fatalf("timestamp = %q", batch.Packets[0].Timestamp)
	}
}

func TestRunSplitsBatchesAndKeepsOrder(t *testing.T) {
	rec := &ingestRecorder{}
	server := httptest.NewServer(rec.handler(t))
	defer server.Close()

	var frames [][]byte
	for i := 0; i < 5; i++ {
		frames = append(frames, udpFrame("10.0.0.5", "10.0.0.53", uint16(40000+i), 53))
	}
	path := filepath.Join(t.TempDir(), "five.pcap")
	writeTestPCAP(t, path, frames...)
	src, err := packet.OpenPCAP(path)
	if err != nil {
		t.Fatalf("OpenPCAP: %v", err)
	}
	defer src.Close()

	ag := newTestAgent(t, server.URL, filepath.Join(t.TempDir(), "spool"), 2)
	stats, err := ag.Run(context.Background(), src, time.Hour)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if stats.Sent != 5 {
		t.Fatalf("sent = %d", stats.Sent)
	}
	batches, _, _ := rec.snapshot()
	if len(batches) != 3 || len(batches[0].Packets) != 2 || len(batches[1].Packets) != 2 || len(batches[2].Packets) != 1 {
		t.Fatalf("batch sizes = %d/%d/%d", len(batches[0].Packets), len(batches[1].Packets), len(batches[2].Packets))
	}
	// The packet order must survive batching: ports 40000..40004.
	seen := []string{}
	for _, batch := range batches {
		for _, p := range batch.Packets {
			raw, _ := base64.StdEncoding.DecodeString(p.Data)
			ep, err := packet.Parse(raw, p.LinkType)
			if err != nil {
				t.Fatalf("parse forwarded: %v", err)
			}
			seen = append(seen, fmt.Sprintf("%d", ep.SrcPort))
		}
	}
	if strings.Join(seen, ",") != "40000,40001,40002,40003,40004" {
		t.Fatalf("order = %s", strings.Join(seen, ","))
	}
}

func TestStoreAndForwardPersistsAcrossRestartAndRetries(t *testing.T) {
	rec := &ingestRecorder{}
	rec.setFail(http.StatusServiceUnavailable)
	server := httptest.NewServer(rec.handler(t))
	defer server.Close()

	frame := udpFrame("10.0.0.5", "10.0.0.53", 40000, 53)
	path := filepath.Join(t.TempDir(), "one.pcap")
	writeTestPCAP(t, path, frame)
	spoolDir := filepath.Join(t.TempDir(), "spool")

	src, err := packet.OpenPCAP(path)
	if err != nil {
		t.Fatalf("OpenPCAP: %v", err)
	}
	ag := newTestAgent(t, server.URL, spoolDir, 64)
	stats, err := ag.Run(context.Background(), src, time.Hour)
	src.Close()
	if err != nil {
		t.Fatalf("Run while controller down: %v", err)
	}
	if stats.Queued != 1 || stats.Sent != 0 {
		t.Fatalf("stats = %+v", stats)
	}

	// Restart the agent process: a new Agent/Spool on the same directory must
	// see the queued batch.
	restarted := newTestAgent(t, server.URL, spoolDir, 64)
	pending, err := restarted.spoolLen()
	if err != nil || pending != 1 {
		t.Fatalf("pending after restart = %d, err=%v", pending, err)
	}
	name, queuedBatch, err := restarted.Spool.Peek()
	if err != nil {
		t.Fatalf("Peek: %v", err)
	}
	if name == "" || len(queuedBatch.Packets) != 1 {
		t.Fatalf("queued batch = %+v", queuedBatch)
	}
	raw, _ := base64.StdEncoding.DecodeString(queuedBatch.Packets[0].Data)
	if string(raw) != string(frame) {
		t.Fatal("queued frame differs from captured frame")
	}

	rec.setFail(0)
	sent, err := restarted.Flush(context.Background())
	if err != nil {
		t.Fatalf("Flush after recovery: %v", err)
	}
	if sent != 1 {
		t.Fatalf("flushed = %d", sent)
	}
	pending, _ = restarted.spoolLen()
	if pending != 0 {
		t.Fatalf("spool not drained: %d", pending)
	}
	batches, _, _ := rec.snapshot()
	if len(batches) != 1 || len(batches[0].Packets) != 1 {
		t.Fatalf("delivered batches = %+v", batches)
	}
	// A second Flush must not re-send the delivered batch.
	if sent, err := restarted.Flush(context.Background()); err != nil || sent != 0 {
		t.Fatalf("second Flush = %d, %v", sent, err)
	}
	batches, _, calls := rec.snapshot()
	if len(batches) != 1 || calls < 2 {
		t.Fatalf("batches=%d calls=%d", len(batches), calls)
	}
}

func TestNewBatchesQueueBehindPendingSpoolInOrder(t *testing.T) {
	rec := &ingestRecorder{}
	rec.setFail(http.StatusBadGateway)
	server := httptest.NewServer(rec.handler(t))
	defer server.Close()

	var frames [][]byte
	for i := 0; i < 4; i++ {
		frames = append(frames, udpFrame("10.0.0.5", "10.0.0.53", uint16(40000+i), 53))
	}
	path := filepath.Join(t.TempDir(), "order.pcap")
	writeTestPCAP(t, path, frames...)
	src, err := packet.OpenPCAP(path)
	if err != nil {
		t.Fatal(err)
	}
	spoolDir := filepath.Join(t.TempDir(), "spool")
	ag := newTestAgent(t, server.URL, spoolDir, 2)
	if _, err := ag.Run(context.Background(), src, time.Hour); err != nil {
		t.Fatalf("Run: %v", err)
	}
	src.Close()
	if pending, _ := ag.spoolLen(); pending != 2 {
		t.Fatalf("pending = %d, want 2", pending)
	}

	rec.setFail(0)
	if _, err := ag.Flush(context.Background()); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	batches, _, _ := rec.snapshot()
	if len(batches) != 2 {
		t.Fatalf("delivered batches = %d, want 2", len(batches))
	}
	order := []string{}
	for _, batch := range batches {
		for _, p := range batch.Packets {
			raw, _ := base64.StdEncoding.DecodeString(p.Data)
			ep, _ := packet.Parse(raw, p.LinkType)
			order = append(order, fmt.Sprintf("%d", ep.SrcPort))
		}
	}
	if strings.Join(order, ",") != "40000,40001,40002,40003" {
		t.Fatalf("order = %s", order)
	}
}

func TestPermanentRejectionIsNotQueued(t *testing.T) {
	rec := &ingestRecorder{}
	rec.setFail(http.StatusUnauthorized)
	server := httptest.NewServer(rec.handler(t))
	defer server.Close()

	path := filepath.Join(t.TempDir(), "one.pcap")
	writeTestPCAP(t, path, udpFrame("10.0.0.5", "10.0.0.53", 40000, 53))
	src, err := packet.OpenPCAP(path)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	ag := newTestAgent(t, server.URL, filepath.Join(t.TempDir(), "spool"), 64)
	_, err = ag.Run(context.Background(), src, time.Hour)
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("Run error = %v, want permanent 401 rejection", err)
	}
	if pending, _ := ag.spoolLen(); pending != 0 {
		t.Fatalf("permanent rejection must not queue, pending=%d", pending)
	}
}

func TestSpoolIsBoundedAndCorruptFilesDoNotBlock(t *testing.T) {
	dir := t.TempDir()
	spool, err := NewSpool(dir)
	if err != nil {
		t.Fatal(err)
	}
	spool.maxBatches = 2
	for i := 0; i < 3; i++ {
		if err := spool.Enqueue(wire.Batch{Packets: []wire.Packet{{Data: fmt.Sprintf("p%d", i)}}}); err != nil {
			t.Fatalf("Enqueue %d: %v", i, err)
		}
	}
	names, err := spool.listLocked()
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 2 {
		t.Fatalf("bounded spool has %d files, want 2", len(names))
	}
	_, oldest, err := spool.Peek()
	if err != nil || oldest.Packets[0].Data != "p1" {
		t.Fatalf("oldest = %+v, err=%v", oldest, err)
	}

	// A corrupt file at the head is removed and reported; the queue survives.
	corrupt := filepath.Join(dir, "00000000000000000000-corrupt.json")
	if err := os.WriteFile(corrupt, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := spool.Peek(); err == nil || !strings.Contains(err.Error(), "corrupt") {
		t.Fatalf("Peek corrupt error = %v", err)
	}
	if _, err := os.Stat(corrupt); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("corrupt spool file was not removed: %v", err)
	}
	if _, batch, err := spool.Peek(); err != nil || batch.Packets[0].Data != "p1" {
		t.Fatalf("next Peek = %+v, err=%v", batch, err)
	}
}

func TestStateRoundTripAndPrivatePermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	st := State{
		Controller: "http://127.0.0.1:8000",
		SensorID:   "sensor-1",
		Token:      "nyxs_secret",
		ScopeCIDRs: []string{"10.0.0.0/24"},
		Ports:      []int{53},
		SavedAt:    time.Now().UTC().Format(time.RFC3339),
	}
	if err := SaveState(path, st); err != nil {
		t.Fatalf("SaveState: %v", err)
	}
	loaded, err := LoadState(path)
	if err != nil {
		t.Fatalf("LoadState: %v", err)
	}
	if loaded.Token != st.Token || loaded.Controller != st.Controller || len(loaded.ScopeCIDRs) != 1 {
		t.Fatalf("loaded = %+v", loaded)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("state permissions = %o, want 600", info.Mode().Perm())
		}
	}
}
