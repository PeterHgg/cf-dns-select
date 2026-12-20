package web

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"slices"
	"sort"
	"time"

	"github.com/neon9809/cf-dns-select/relay"
	"github.com/neon9809/cf-dns-select/speedtest"
)

// StartRelay restores the saved listeners after the dashboard port has been bound.
func (s *Server) StartRelay() error {
	s.mu.Lock()
	routes := append([]relay.Route(nil), s.cfg.RelayRoutes...)
	s.mu.Unlock()
	return s.relay.Apply(routes, nil)
}

func (s *Server) relayCandidatesFor(route relay.Route) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if selected := s.relaySelectionLocked(route); selected != nil {
		return selected.Candidates // replaced as a snapshot, never mutated in place
	}
	return s.relayCandidatesLocked()
}

func (s *Server) relaySelectionLocked(route relay.Route) *relay.Selection {
	if route.ProbeMode != "" {
		for i := range s.cfg.RelaySelections {
			if s.cfg.RelaySelections[i].Route == route {
				return &s.cfg.RelaySelections[i]
			}
		}
	}
	return nil
}

type relayPrimary struct {
	Port     int                `json:"port"`
	Domain   string             `json:"domain"`
	IP       string             `json:"ip"`
	Shared   bool               `json:"shared"`
	TestedAt *time.Time         `json:"tested_at,omitempty"`
	Probe    *relay.ProbeResult `json:"probe,omitempty"`
}

func (s *Server) relayPrimariesLocked() []relayPrimary {
	shared := relay.Candidates(s.relayCandidatesLocked())
	rows := make([]relayPrimary, 0, len(s.cfg.RelayRoutes))
	for _, route := range s.cfg.RelayRoutes {
		row := relayPrimary{Port: route.Port, Domain: route.Domain}
		candidates := shared
		if selected := s.relaySelectionLocked(route); selected != nil {
			candidates = relay.Candidates(selected.Candidates)
			if !selected.TestedAt.IsZero() {
				testedAt := selected.TestedAt
				row.TestedAt = &testedAt
			}
			if len(candidates) > 0 {
				for _, probe := range selected.Results {
					if probe.IP == candidates[0] {
						row.Probe = &probe
						break
					}
				}
			}
		} else {
			row.Shared = true
		}
		if len(candidates) > 0 {
			row.IP = candidates[0]
		}
		rows = append(rows, row)
	}
	return rows
}

func (s *Server) relayCandidatesLocked() []string {
	raw := []string{s.activeIP}
	for _, result := range s.status.Results {
		raw = append(raw, result.IP)
	}
	return append(raw, s.cfg.LastResultIP)
}

func (s *Server) handleRelay(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
	case http.MethodPut:
		var body struct {
			Routes *[]relay.Route `json:"routes"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Routes == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求必须包含 routes 数组"})
			return
		}
		clean, err := relay.NormalizeRoutes(*body.Routes)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		for _, route := range clean {
			check := testCloudflareDomain(route.Domain)
			if ok, _ := check["is_cloudflare"].(bool); !ok {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "目标域名未通过 Cloudflare CDN 检测", "domain": route.Domain, "check": check})
				return
			}
			if route.ProbeMode == "" {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "每条透传规则必须选择 HTTPS 或 WebSocket 握手方式", "domain": route.Domain})
				return
			}
		}
		if err := s.relay.Apply(clean, func(routes []relay.Route) error {
			s.mu.Lock()
			defer s.mu.Unlock()
			previous, previousSelections := s.cfg.RelayRoutes, s.cfg.RelaySelections
			s.cfg.RelayRoutes = routes
			s.cfg.RelaySelections = nil
			for _, selected := range previousSelections {
				if slices.Contains(routes, selected.Route) {
					s.cfg.RelaySelections = append(s.cfg.RelaySelections, selected)
				}
			}
			if err := s.cfg.Save(); err != nil {
				s.cfg.RelayRoutes, s.cfg.RelaySelections = previous, previousSelections
				return err
			}
			return nil
		}); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
	default:
		w.Header().Set("Allow", "GET, PUT")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.Lock()
	routes := append([]relay.Route{}, s.cfg.RelayRoutes...)
	shared := relay.Candidates(s.relayCandidatesLocked())
	selections := append([]relay.Selection{}, s.cfg.RelaySelections...)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"routes": routes, "candidates": shared, "selections": selections,
	})
}

// Handshake selection is independent of the DNS winner. Include a few candidates
// with the best generic network latency even when they didn't win on download.
func relayProbeCandidates(results []speedtest.Result, recent []string, shared []string) []string {
	byDelay := append([]speedtest.Result(nil), results...)
	sort.SliceStable(byDelay, func(i, j int) bool {
		if byDelay[i].LossRate != byDelay[j].LossRate {
			return byDelay[i].LossRate < byDelay[j].LossRate
		}
		return byDelay[i].DelayMs < byDelay[j].DelayMs
	})
	var pool []string
	for i := range 3 {
		if i < len(byDelay) {
			pool = append(pool, byDelay[i].IP)
		}
		if i < len(results) {
			pool = append(pool, results[i].IP)
		}
		if i < len(recent) {
			pool = append(pool, recent[i])
		}
	}
	return append(pool, shared...)
}

func (s *Server) measureRelayRoutes(routes []relay.Route, results []speedtest.Result, onProgress speedtest.ProgressFunc, check func(context.Context, relay.Route, string) (time.Duration, error)) []relay.Selection {
	var enabled []relay.Route
	for _, route := range routes {
		if route.ProbeMode != "" {
			enabled = append(enabled, route)
		}
	}
	if len(enabled) == 0 {
		return nil
	}
	s.mu.Lock()
	shared := relay.Candidates(s.relayCandidatesLocked())
	prior := append([]relay.Selection(nil), s.cfg.RelaySelections...)
	var recent []string
	for _, run := range s.history {
		if run.OK && run.BestIP != "" && !slices.Contains(recent, run.BestIP) {
			recent = append(recent, run.BestIP)
		}
	}
	s.mu.Unlock()
	pool := relayProbeCandidates(results, recent, shared)
	lastTested := make(map[relay.Route]time.Time, len(prior))
	for _, selected := range prior {
		lastTested[selected.Route] = selected.TestedAt
	}
	// A bounded round may not reach every rule; test the oldest ones first next time.
	sort.SliceStable(enabled, func(i, j int) bool {
		return lastTested[enabled[i]].Before(lastTested[enabled[j]])
	})
	// A slow target must not hold up scheduled tasks indefinitely. One probe at
	// a time avoids adding a second high-concurrency traffic burst to the VPS.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var measured []relay.Selection
	for i, route := range enabled {
		if onProgress != nil {
			onProgress(speedtest.Progress{Phase: "relay", PhaseLabel: "透传握手测速", Current: i, Total: len(enabled), Detail: route.Key()})
		}
		previous := shared
		if idx := slices.IndexFunc(prior, func(old relay.Selection) bool { return old.Route == route }); idx >= 0 {
			previous = prior[idx].Candidates
		}
		selection, ok := relay.Measure(ctx, route, previous, pool, check)
		if !ok {
			log.Printf("[透传] 握手测速达到本轮时间上限，未完成规则保留原结果")
			break
		}
		measured = append(measured, selection)
	}
	return measured
}

func (s *Server) saveRelayMeasurementsLocked(measured []relay.Selection) {
	if len(measured) == 0 {
		return
	}
	previous := slices.Clone(s.cfg.RelaySelections)
	s.applyStableRelayMeasurementsLocked(measured)
	if err := s.cfg.Save(); err != nil {
		s.cfg.RelaySelections = previous
		log.Printf("[透传] 保存握手测速结果失败: %v", err)
	}
}

// applyStableRelayMeasurementsLocked requires two consecutive measurements
// before changing an established primary. A single noisy round can still
// refresh the stored evidence, but cannot move new connections to a new edge.
func (s *Server) applyStableRelayMeasurementsLocked(measured []relay.Selection) {
	if s.relayPending == nil {
		s.relayPending = make(map[string]pendingRelay)
	}
	for _, result := range measured {
		if !slices.Contains(s.cfg.RelayRoutes, result.Route) {
			continue
		}
		idx := slices.IndexFunc(s.cfg.RelaySelections, func(old relay.Selection) bool { return old.Route == result.Route })
		if idx < 0 || len(result.Candidates) == 0 {
			s.applyRelayMeasurementsLocked([]relay.Selection{result})
			continue
		}
		old := s.cfg.RelaySelections[idx]
		if len(old.Candidates) > 0 && result.Candidates[0] != old.Candidates[0] {
			pending := s.relayPending[result.Route.Key()]
			if pending.ip != result.Candidates[0] {
				pending = pendingRelay{ip: result.Candidates[0]}
			}
			pending.confirmed++
			s.relayPending[result.Route.Key()] = pending
			if pending.confirmed < 2 {
				continue
			}
		}
		delete(s.relayPending, result.Route.Key())
		s.applyRelayMeasurementsLocked([]relay.Selection{result})
	}
}

// Apply after the run under the same lock as config save. A rule edited or
// removed while probing must never receive measurements for its old settings.
func (s *Server) applyRelayMeasurementsLocked(measured []relay.Selection) {
	for _, result := range measured {
		if !slices.Contains(s.cfg.RelayRoutes, result.Route) {
			continue
		}
		idx := slices.IndexFunc(s.cfg.RelaySelections, func(old relay.Selection) bool { return old.Route == result.Route })
		if idx < 0 {
			s.cfg.RelaySelections = append(s.cfg.RelaySelections, result)
		} else {
			s.cfg.RelaySelections[idx] = result
		}
	}
}
