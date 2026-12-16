// Package wire holds the JSON contract shared with the Nyx controller.
package wire

type Packet struct {
	Timestamp string `json:"timestamp"`
	Data      string `json:"data"`
	LinkType  uint32 `json:"linktype"`
}

type Batch struct {
	AgentVersion string   `json:"agent_version,omitempty"`
	Packets      []Packet `json:"packets"`
}

type Result struct {
	SensorID          string `json:"sensor_id"`
	Accepted          int    `json:"accepted"`
	DroppedOutOfScope int    `json:"dropped_out_of_scope"`
	DroppedInvalid    int    `json:"dropped_invalid"`
	PacketsReceived   int    `json:"packets_received"`
}

type PairRequest struct {
	Code         string `json:"code"`
	AgentVersion string `json:"agent_version"`
}

type PairResponse struct {
	SensorID   string   `json:"sensor_id"`
	Token      string   `json:"token"`
	Name       string   `json:"name"`
	ScopeCIDRs []string `json:"scope_cidrs"`
	Ports      []int    `json:"ports"`
	IngestPath string   `json:"ingest_path"`
}
