package webhook

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"time"

	"github.com/Terminalkid09/nyx/collaborator/storage"
)

type Notifier struct {
	url    string
	token  string
	client *http.Client
}

func isLoopbackWebhook(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	switch u.Hostname() {
	case "127.0.0.1", "localhost", "::1":
		return true
	default:
		return false
	}
}

func New(webhookURL, token string) *Notifier {
	return &Notifier{
		url:   webhookURL,
		token: token,
		client: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

func (n *Notifier) InteractionReceived(token string, interaction storage.Interaction) {
	if n.url == "" {
		return
	}

	body := map[string]interface{}{
		"token":     token,
		"type":      string(interaction.Type),
		"source_ip": interaction.RemoteAddr,
	}

	switch interaction.Type {
	case storage.InteractionDNS:
		body["raw"] = interaction.QueryType + " " + interaction.QueryName
	case storage.InteractionHTTP, storage.InteractionHTTPS:
		raw := interaction.Method + " " + interaction.URL
		if interaction.UserAgent != "" {
			raw += "\nUser-Agent: " + interaction.UserAgent
		}
		if interaction.Body != "" {
			raw += "\n\n" + interaction.Body
		}
		body["raw"] = raw
	}

	data, err := json.Marshal(body)
	if err != nil {
		log.Printf("[webhook] marshal error: %v", err)
		return
	}

	go func() {
		req, err := http.NewRequest(http.MethodPost, n.url, bytes.NewReader(data))
		if err != nil {
			log.Printf("[webhook] build request: %v", err)
			return
		}
		req.Header.Set("Content-Type", "application/json")
		if n.token != "" && isLoopbackWebhook(n.url) {
			// Packaged Nyx requires the per-boot token on API calls; without it
			// the callback is a 403 and the interaction never reaches the DB.
			// Never disclose that secret to a remote webhook.
			req.Header.Set("X-Nyx-Token", n.token)
		}
		resp, err := n.client.Do(req)
		if err != nil {
			log.Printf("[webhook] send error: %v", err)
			return
		}
		resp.Body.Close()
		if resp.StatusCode >= 300 {
			log.Printf("[webhook] unexpected status: %d", resp.StatusCode)
		}
	}()
}
