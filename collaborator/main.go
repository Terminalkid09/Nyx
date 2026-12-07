package main

import (
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/Terminalkid09/nyx/collaborator/config"
	"github.com/Terminalkid09/nyx/collaborator/dns"
	"github.com/Terminalkid09/nyx/collaborator/http"
	"github.com/Terminalkid09/nyx/collaborator/storage"
	"github.com/Terminalkid09/nyx/collaborator/webhook"
)

func main() {
	log.SetFlags(log.Ldate | log.Ltime | log.Lshortfile)
	log.Println("Nyx Collaborator starting...")

	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	store := storage.New(cfg.InteractionTTL)

	if cfg.WebhookURL != "" {
		notifier := webhook.New(cfg.WebhookURL, cfg.WebhookToken)
		store.SetNotifier(notifier)
	}

	dnsSrv := dns.New(cfg, store)
	httpSrv := http.New(cfg, store)

	errCh := make(chan error, 2)

	go func() {
		if err := dnsSrv.Start(); err != nil {
			errCh <- fmt.Errorf("dns: %w", err)
		}
	}()

	go func() {
		if err := httpSrv.Start(); err != nil {
			errCh <- fmt.Errorf("http: %w", err)
		}
	}()

	log.Printf("collaborator starting: domain=%s, dns=:%d, http=:%d (falls back if busy)",
		cfg.Domain, cfg.DNSPort, cfg.HTTPPort)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	// A busy port is not fatal: each listener walks to the next free one. If
	// one of them still cannot bind, keep the other running instead of
	// taking the whole helper down.
	failed := 0
	for {
		select {
		case sig := <-sigCh:
			log.Printf("received signal %v, shutting down", sig)
			return
		case err := <-errCh:
			failed++
			log.Printf("server error: %v", err)
			if failed >= 2 {
				log.Fatalf("no listener could bind")
			}
			log.Printf("continuing with the remaining listener")
		}
	}
}
