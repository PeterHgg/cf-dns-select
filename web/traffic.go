package web

import (
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"
)

const trafficInterval = 5 * time.Second
const trafficHistory = int(time.Hour / trafficInterval)

type bytePair struct{ in, out uint64 }

type trafficSource struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Connections int64  `json:"connections"`
	Transfer    uint64 `json:"transfer_bytes"`
}

type trafficPoint struct {
	Time int64 `json:"time"`
	// Mbps (decimal); null means no valid interval, not zero traffic.
	Rate *[2]float64 `json:"rate"`
}

type trafficFrame struct {
	time  int64
	rates map[string][2]float64
}

type trafficMonitor struct {
	mu          sync.Mutex
	frames      [trafficHistory]trafficFrame
	next, count int
	last        time.Time
	previous    map[string]bytePair
	sources     []trafficSource
}

const allTraffic = "all"

func (m *trafficMonitor) record(now time.Time, counts map[string]bytePair, sources []trafficSource) {
	m.mu.Lock()
	defer m.mu.Unlock()
	frame := trafficFrame{time: now.UnixMilli(), rates: make(map[string][2]float64, len(counts))}
	elapsed := now.Sub(m.last)
	if elapsed > 0 && elapsed <= 3*trafficInterval {
		factor := 8 / (1_000_000 * elapsed.Seconds())
		for id, current := range counts {
			prev := m.previous[id] // a newly created rule started from zero
			if current.in < prev.in || current.out < prev.out {
				continue
			}
			frame.rates[id] = [2]float64{float64(current.in-prev.in) * factor, float64(current.out-prev.out) * factor}
		}
	}
	m.frames[m.next] = frame
	m.next = (m.next + 1) % trafficHistory
	if m.count < trafficHistory {
		m.count++
	}
	m.last, m.previous, m.sources = now, counts, sources
}

func (s *Server) sampleTraffic() {
	total, routes := s.relay.TrafficSnapshot()
	counts := make(map[string]bytePair, len(routes)+1)
	counts[allTraffic] = bytePair{total.Download, total.Upload}
	sources := make([]trafficSource, 1, len(routes)+1)
	sources[0] = trafficSource{ID: allTraffic, Name: "透传服务合计", Connections: total.Connections, Transfer: total.Download + total.Upload}
	for _, route := range routes {
		id := "relay:" + strconv.FormatUint(route.ID, 10)
		counts[id] = bytePair{route.Download, route.Upload}
		transfer := route.Download + route.Upload
		sources = append(sources, trafficSource{ID: id, Name: fmt.Sprintf("%d · %s", route.Port, route.Domain), Connections: route.Connections, Transfer: transfer})
	}
	s.traffic.record(time.Now(), counts, sources)
}

// StartTrafficMonitor samples passively even when nobody is viewing the page.
func (s *Server) StartTrafficMonitor() func() {
	s.sampleTraffic()
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(trafficInterval)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				s.sampleTraffic()
			}
		}
	}()
	return sync.OnceFunc(func() { close(stop); <-done })
}

func (s *Server) handleTraffic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	m := &s.traffic
	m.mu.Lock()
	id := r.URL.Query().Get("source")
	if !slices.ContainsFunc(m.sources, func(src trafficSource) bool { return src.ID == id }) {
		id = allTraffic
	}
	points := make([]trafficPoint, 0, m.count)
	for i := 0; i < m.count; i++ {
		frame := m.frames[(m.next-m.count+i+trafficHistory)%trafficHistory]
		p := trafficPoint{Time: frame.time}
		if rate, ok := frame.rates[id]; ok {
			p.Rate = &rate
		}
		points = append(points, p)
	}
	sources := m.sources
	m.mu.Unlock()
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"sources": sources, "source": id, "points": points,
		"interval_seconds": int(trafficInterval.Seconds()),
	})
}
