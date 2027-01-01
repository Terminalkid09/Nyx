// Package agent implements the Nyx Sensor HTTP client, spool and filtering.
package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Terminalkid09/nyx/sensor/internal/packet"
	"github.com/Terminalkid09/nyx/sensor/internal/scope"
	"github.com/Terminalkid09/nyx/sensor/internal/wire"
)

const (
	AgentVersion  = "0.1.0"
	MaxSpoolFiles = 512
)

// HTTPError is a non-2xx response from the controller.
type HTTPError struct {
	StatusCode int
	Body       string
}

func (e *HTTPError) Error() string {
	if e.Body == "" {
		return fmt.Sprintf("controller returned HTTP %d", e.StatusCode)
	}
	return fmt.Sprintf("controller returned HTTP %d: %s", e.StatusCode, e.Body)
}

// Retryable reports whether the batch should be kept for store-and-forward.
func (e *HTTPError) Retryable() bool {
	return e.StatusCode == http.StatusTooManyRequests || e.StatusCode >= 500
}

// Client talks to the Nyx controller sensor endpoints.
type Client struct {
	BaseURL    string
	HTTPClient *http.Client
}

func NewClient(baseURL string, timeout time.Duration) *Client {
	return &Client{
		BaseURL:    strings.TrimRight(baseURL, "/"),
		HTTPClient: &http.Client{Timeout: timeout},
	}
}

func (c *Client) postJSON(ctx context.Context, path, token string, payload any, out any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "nyx-sensor/"+AgentVersion)
	if token != "" {
		req.Header.Set("X-Sensor-Token", token)
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if readErr != nil {
		return readErr
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &HTTPError{StatusCode: resp.StatusCode, Body: strings.TrimSpace(string(respBody))}
	}
	if out != nil {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("decode controller response: %w", err)
		}
	}
	return nil
}

// Pair exchanges a one-time pairing code for a sensor token and scope.
func (c *Client) Pair(ctx context.Context, code string) (wire.PairResponse, error) {
	var out wire.PairResponse
	err := c.postJSON(ctx, "/api/sensors/pair", "", wire.PairRequest{
		Code:         code,
		AgentVersion: AgentVersion,
	}, &out)
	if err != nil {
		return out, err
	}
	if out.SensorID == "" || out.Token == "" {
		return out, errors.New("controller returned an incomplete pairing response")
	}
	return out, nil
}

// Ingest sends one batch of packets.
func (c *Client) Ingest(ctx context.Context, token string, batch wire.Batch) (wire.Result, error) {
	var out wire.Result
	err := c.postJSON(ctx, "/api/sensors/ingest", token, batch, &out)
	return out, err
}

// State is the persisted pairing result. The token file must stay private.
type State struct {
	Controller string   `json:"controller"`
	SensorID   string   `json:"sensor_id"`
	Token      string   `json:"token"`
	ScopeCIDRs []string `json:"scope_cidrs"`
	Ports      []int    `json:"ports"`
	SavedAt    string   `json:"saved_at"`
}

func SaveState(path string, st State) error {
	if path == "" {
		return errors.New("state path is required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	_ = os.Chmod(tmp, 0o600)
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func LoadState(path string) (State, error) {
	var st State
	data, err := os.ReadFile(path)
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(data, &st); err != nil {
		return st, fmt.Errorf("parse state %s: %w", path, err)
	}
	return st, nil
}

// Spool is a bounded on-disk queue of batches waiting for the controller.
type Spool struct {
	dir        string
	maxBatches int
	mu         sync.Mutex
}

func NewSpool(dir string) (*Spool, error) {
	if dir == "" {
		return nil, errors.New("spool directory is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Spool{dir: dir, maxBatches: MaxSpoolFiles}, nil
}

func randomSuffix() string {
	var raw [4]byte
	_, _ = rand.Read(raw[:])
	return hex.EncodeToString(raw[:])
}

func (s *Spool) listLocked() ([]string, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	return names, nil
}

// Len returns the number of queued batches.
func (s *Spool) Len() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	names, err := s.listLocked()
	return len(names), err
}

// Enqueue writes a batch atomically. When the cap is reached the oldest batch
// is dropped, so a long controller outage cannot fill the disk forever.
func (s *Spool) Enqueue(batch wire.Batch) error {
	data, err := json.Marshal(batch)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	names, err := s.listLocked()
	if err != nil {
		return err
	}
	for len(names) >= s.maxBatches {
		if err := os.Remove(filepath.Join(s.dir, names[0])); err != nil {
			return err
		}
		names = names[1:]
	}
	name := fmt.Sprintf("%020d-%s.json", time.Now().UnixNano(), randomSuffix())
	tmp := filepath.Join(s.dir, name+".tmp")
	final := filepath.Join(s.dir, name)
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, final); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// Peek returns the oldest queued batch; io.EOF means the queue is empty.
func (s *Spool) Peek() (string, wire.Batch, error) {
	var batch wire.Batch
	s.mu.Lock()
	defer s.mu.Unlock()
	names, err := s.listLocked()
	if err != nil {
		return "", batch, err
	}
	if len(names) == 0 {
		return "", batch, io.EOF
	}
	name := names[0]
	data, err := os.ReadFile(filepath.Join(s.dir, name))
	if err != nil {
		return "", batch, err
	}
	if err := json.Unmarshal(data, &batch); err != nil {
		// A corrupt spool file must not block the queue forever.
		_ = os.Remove(filepath.Join(s.dir, name))
		return name, batch, fmt.Errorf("drop corrupt spool file %s: %w", name, err)
	}
	return name, batch, nil
}

// Remove deletes a delivered batch by its file name.
func (s *Spool) Remove(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	err := os.Remove(filepath.Join(s.dir, filepath.Base(name)))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// RunStats summarises one agent run.
type RunStats struct {
	Read              int `json:"read"`
	Sent              int `json:"sent"`
	Flushed           int `json:"flushed"`
	Queued            int `json:"queued"`
	DroppedOutOfScope int `json:"dropped_out_of_scope"`
	DroppedInvalid    int `json:"dropped_invalid"`
}

// Agent filters, batches and forwards packets with store-and-forward.
type Agent struct {
	Client    *Client
	Scope     *scope.Scope
	Token     string
	Spool     *Spool
	BatchSize int
	sendMu    sync.Mutex
}

func (a *Agent) batchSize() int {
	if a.BatchSize <= 0 {
		return 64
	}
	return a.BatchSize
}

// Flush sends queued batches in order. A retryable error stops the flush and
// leaves the remaining batches on disk; a permanent rejection is returned.
func (a *Agent) Flush(ctx context.Context) (int, error) {
	a.sendMu.Lock()
	defer a.sendMu.Unlock()
	return a.flushLocked(ctx)
}

func (a *Agent) flushLocked(ctx context.Context) (int, error) {
	sent := 0
	for {
		if err := ctx.Err(); err != nil {
			return sent, err
		}
		name, batch, err := a.Spool.Peek()
		if errors.Is(err, io.EOF) {
			return sent, nil
		}
		if err != nil {
			return sent, err
		}
		if _, err := a.Client.Ingest(ctx, a.Token, batch); err != nil {
			var httpErr *HTTPError
			if errors.As(err, &httpErr) && !httpErr.Retryable() {
				return sent, fmt.Errorf("controller rejected queued batch: %w", err)
			}
			return sent, nil
		}
		if err := a.Spool.Remove(name); err != nil {
			return sent, err
		}
		sent += len(batch.Packets)
	}
}

// sendBatch delivers immediately when the spool is empty, otherwise queues to
// preserve ordering. A controller outage is not fatal: the batch is spooled.
func (a *Agent) sendBatch(ctx context.Context, batch wire.Batch) (queued bool, err error) {
	if len(batch.Packets) == 0 {
		return false, nil
	}
	a.sendMu.Lock()
	defer a.sendMu.Unlock()
	if pending, err := a.spoolLen(); err != nil {
		return false, err
	} else if pending > 0 {
		return true, a.Spool.Enqueue(batch)
	}
	if _, err := a.Client.Ingest(ctx, a.Token, batch); err != nil {
		var httpErr *HTTPError
		if errors.As(err, &httpErr) && !httpErr.Retryable() {
			return false, fmt.Errorf("controller rejected batch: %w", err)
		}
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		if qErr := a.Spool.Enqueue(batch); qErr != nil {
			return false, errors.Join(err, qErr)
		}
		return true, nil
	}
	return false, nil
}

// spoolLen reports the number of queued batches.
func (a *Agent) spoolLen() (int, error) {
	if a.Spool == nil {
		return 0, errors.New("agent has no spool")
	}
	return a.Spool.Len()
}

// Run reads packets from src until EOF (PCAP replay) or context cancellation
// (live capture). Out-of-scope and malformed packets are dropped before they
// can reach the batch, let alone the network.
func (a *Agent) Run(ctx context.Context, src packet.Source, flushEvery time.Duration) (RunStats, error) {
	var stats RunStats
	if flushEvery <= 0 {
		flushEvery = 5 * time.Second
	}
	if flushed, err := a.Flush(ctx); err != nil && ctx.Err() == nil {
		return stats, err
	} else {
		stats.Flushed += flushed
	}

	batch := wire.Batch{AgentVersion: AgentVersion}
	lastFlush := time.Now()

	flushPending := func() error {
		if len(batch.Packets) > 0 {
			queued, err := a.sendBatch(ctx, batch)
			if err != nil {
				return err
			}
			if queued {
				stats.Queued += len(batch.Packets)
			} else {
				stats.Sent += len(batch.Packets)
			}
			batch = wire.Batch{AgentVersion: AgentVersion}
		}
		flushed, err := a.Flush(ctx)
		if err != nil && ctx.Err() == nil {
			return err
		}
		stats.Flushed += flushed
		return nil
	}

	for {
		rec, err := src.Next(ctx)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			return stats, err
		}
		if ctx.Err() != nil {
			break
		}
		stats.Read++
		ep, parseErr := packet.Parse(rec.Data, rec.LinkType)
		if parseErr != nil {
			stats.DroppedInvalid++
			continue
		}
		if !a.Scope.Match(ep.Src, ep.Dst, ep.SrcPort, ep.DstPort) {
			stats.DroppedOutOfScope++
			continue
		}
		batch.Packets = append(batch.Packets, wire.Packet{
			Timestamp: rec.Timestamp.UTC().Format(time.RFC3339Nano),
			Data:      base64.StdEncoding.EncodeToString(rec.Data),
			LinkType:  rec.LinkType,
		})
		if len(batch.Packets) >= a.batchSize() {
			if err := flushPending(); err != nil {
				return stats, err
			}
			lastFlush = time.Now()
		} else if time.Since(lastFlush) >= flushEvery {
			if err := flushPending(); err != nil {
				return stats, err
			}
			lastFlush = time.Now()
		}
	}

	// Final drain uses a fresh context so a cancelled live source still
	// persists its last partial batch (or sends it if the controller is up).
	if len(batch.Packets) > 0 || ctx.Err() != nil {
		finalCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if len(batch.Packets) > 0 {
			queued, err := a.sendBatch(finalCtx, batch)
			if err != nil {
				return stats, err
			}
			if queued {
				stats.Queued += len(batch.Packets)
			} else {
				stats.Sent += len(batch.Packets)
			}
		}
		flushed, err := a.Flush(finalCtx)
		if err != nil && !errors.Is(err, context.Canceled) {
			return stats, err
		}
		stats.Flushed += flushed
	}
	return stats, nil
}
