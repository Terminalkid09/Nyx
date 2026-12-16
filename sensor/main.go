// Command nyx-sensor is the lightweight Nyx Sensor agent.
//
// It pairs with a Nyx controller using a one-time code, applies the scope
// allowlist before any packet is queued or sent, captures frames (Linux
// AF_PACKET or a PCAP replay) and forwards them in batches with bounded
// store-and-forward when the controller is unreachable.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Terminalkid09/nyx/sensor/internal/agent"
	"github.com/Terminalkid09/nyx/sensor/internal/packet"
	"github.com/Terminalkid09/nyx/sensor/internal/scope"
)

type options struct {
	controller    string
	code          string
	statePath     string
	spoolDir      string
	iface         string
	pcapPath      string
	batchSize     int
	flushInterval time.Duration
	timeout       time.Duration
	forcePair     bool
	showVersion   bool
}

func parseFlags() options {
	var opts options
	flag.StringVar(&opts.controller, "controller", "", "Nyx controller URL, e.g. http://192.168.1.10:8000")
	flag.StringVar(&opts.code, "code", "", "one-time pairing code from POST /api/sensors/enrollments")
	flag.StringVar(&opts.statePath, "state", "nyx-sensor-state.json", "pairing state file (private, contains the sensor token)")
	flag.StringVar(&opts.spoolDir, "spool", "nyx-sensor-spool", "store-and-forward spool directory")
	flag.StringVar(&opts.iface, "iface", "", "capture interface (Linux AF_PACKET)")
	flag.StringVar(&opts.pcapPath, "pcap", "", "replay a classic PCAP file instead of live capture")
	flag.IntVar(&opts.batchSize, "batch", 64, "packets per batch")
	flag.DurationVar(&opts.flushInterval, "flush-interval", 5*time.Second, "maximum time before a partial batch is sent")
	flag.DurationVar(&opts.timeout, "timeout", 10*time.Second, "controller HTTP timeout")
	flag.BoolVar(&opts.forcePair, "force-pair", false, "ignore an existing state file and pair again with -code")
	flag.BoolVar(&opts.showVersion, "version", false, "print the agent version")
	flag.Parse()
	return opts
}

func validateController(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("controller URL is required (-controller)")
	}
	parsed, err := url.Parse(raw)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return "", fmt.Errorf("invalid controller URL %q: expected http://host:port", raw)
	}
	return strings.TrimRight(raw, "/"), nil
}

func loadOrPair(ctx context.Context, opts options) (agent.State, *agent.Agent, error) {
	controller, err := validateController(opts.controller)
	if err != nil {
		return agent.State{}, nil, err
	}
	if opts.batchSize < 1 || opts.batchSize > 512 {
		return agent.State{}, nil, errors.New("-batch must be between 1 and 512")
	}

	client := agent.NewClient(controller, opts.timeout)
	st, loadErr := agent.LoadState(opts.statePath)
	needPair := loadErr != nil || st.Token == "" || opts.forcePair
	if !needPair && strings.TrimRight(st.Controller, "/") != controller {
		return agent.State{}, nil, fmt.Errorf(
			"state file %s belongs to controller %s, not %s; use a different -state or -force-pair",
			opts.statePath, st.Controller, controller,
		)
	}
	if needPair {
		if opts.code == "" {
			return agent.State{}, nil, errors.New(
				"sensor is not paired: pass -code with a one-time pairing code from the controller",
			)
		}
		resp, pairErr := client.Pair(ctx, opts.code)
		if pairErr != nil {
			return agent.State{}, nil, fmt.Errorf("pairing failed: %w", pairErr)
		}
		st = agent.State{
			Controller: controller,
			SensorID:   resp.SensorID,
			Token:      resp.Token,
			ScopeCIDRs: resp.ScopeCIDRs,
			Ports:      resp.Ports,
			SavedAt:    time.Now().UTC().Format(time.RFC3339),
		}
		if err := agent.SaveState(opts.statePath, st); err != nil {
			return agent.State{}, nil, fmt.Errorf("save pairing state: %w", err)
		}
		log.Printf("paired as %s (%s); scope=%v ports=%v", st.SensorID, resp.Name, st.ScopeCIDRs, st.Ports)
	}

	sc, err := scope.Parse(st.ScopeCIDRs, st.Ports)
	if err != nil {
		return agent.State{}, nil, fmt.Errorf("invalid stored scope: %w", err)
	}
	spool, err := agent.NewSpool(opts.spoolDir)
	if err != nil {
		return agent.State{}, nil, fmt.Errorf("spool: %w", err)
	}
	ag := &agent.Agent{
		Client:    client,
		Scope:     sc,
		Token:     st.Token,
		Spool:     spool,
		BatchSize: opts.batchSize,
	}
	return st, ag, nil
}

func main() {
	log.SetFlags(log.Ldate | log.Ltime)
	opts := parseFlags()
	if opts.showVersion {
		fmt.Printf("nyx-sensor %s\n", agent.AgentVersion)
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, ag, err := loadOrPair(ctx, opts)
	if err != nil {
		log.Printf("nyx-sensor: %v", err)
		os.Exit(1)
	}

	var src packet.Source
	switch {
	case opts.pcapPath != "" && opts.iface != "":
		log.Printf("nyx-sensor: choose either -pcap or -iface, not both")
		os.Exit(2)
	case opts.pcapPath != "":
		src, err = packet.OpenPCAP(opts.pcapPath)
		if err != nil {
			log.Printf("nyx-sensor: open pcap: %v", err)
			os.Exit(1)
		}
	case opts.iface != "":
		src, err = packet.OpenLive(opts.iface)
		if err != nil {
			log.Printf("nyx-sensor: live capture: %v", err)
			os.Exit(1)
		}
	default:
		log.Printf("nyx-sensor: pass -iface <name> or -pcap <file>")
		os.Exit(2)
	}
	defer src.Close()

	if opts.pcapPath == "" {
		// While a live capture is idle the spool still needs retries.
		go func() {
			ticker := time.NewTicker(opts.flushInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if _, err := ag.Flush(ctx); err != nil && ctx.Err() == nil {
						log.Printf("nyx-sensor: flush: %v", err)
					}
				}
			}
		}()
	}

	stats, err := ag.Run(ctx, src, opts.flushInterval)
	if err != nil {
		log.Printf("nyx-sensor: run: %v", err)
		os.Exit(1)
	}
	summary, _ := json.Marshal(stats)
	log.Printf("sensor=%s %s", st.SensorID, summary)
}
