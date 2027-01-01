//go:build !linux

package packet

import "fmt"

// OpenLive is not available in this build: the sensor targets Linux (Raspberry
// Pi, Kali, small VPS). Offline replay with -pcap works everywhere.
func OpenLive(iface string) (Source, error) {
	return nil, fmt.Errorf("live capture is only available on Linux; use -pcap %s for offline replay", iface)
}
