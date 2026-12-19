package relay

import (
	"slices"
	"strings"
	"sync/atomic"
)

type trafficCounters struct {
	upload      atomic.Uint64
	download    atomic.Uint64
	connections atomic.Int64
}

type routeTraffic struct {
	id     uint64
	port   int
	domain string
	trafficCounters
}

// Traffic reports bytes written in each direction, without reading TLS contents.
// The ID stays stable on a rule edit, but changes if a rule is removed and added again.
type Traffic struct {
	ID          uint64 `json:"id"`
	Port        int    `json:"port"`
	Domain      string `json:"domain"`
	Upload      uint64 `json:"upload_bytes"`
	Download    uint64 `json:"download_bytes"`
	Connections int64  `json:"connections"`
}

// TrafficSnapshot returns the process total (including removed rules) and current rules.
func (m *Manager) TrafficSnapshot() (Traffic, []Traffic) {
	m.mu.Lock()
	out := make([]Traffic, 0, len(m.traffic))
	for _, c := range m.traffic {
		out = append(out, Traffic{c.id, c.port, c.domain, c.upload.Load(), c.download.Load(), c.connections.Load()})
	}
	m.mu.Unlock()
	slices.SortFunc(out, func(a, b Traffic) int {
		if a.Port != b.Port {
			return a.Port - b.Port
		}
		return strings.Compare(a.Domain, b.Domain)
	})
	total := Traffic{Upload: m.total.upload.Load(), Download: m.total.download.Load(), Connections: m.total.connections.Load()}
	return total, out
}
