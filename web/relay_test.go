package web

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/neon9809/cf-dns-select/config"
	"github.com/neon9809/cf-dns-select/relay"
	"github.com/neon9809/cf-dns-select/speedtest"
)

func newTestConfig() *config.Config {
	return &config.Config{Port: 443, IntervalMinutes: 60, RelayRoutes: []relay.Route{}}
}
func mustParseCIDRs(t *testing.T) *cidrList {
	t.Helper()
	c, err := ParseCIDRs("127.0.0.1/32")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestRelayAPIUsesDashboardAuth(t *testing.T) {
	s, err := New(newTestConfig(), "test-password", mustParseCIDRs(t))
	if err != nil {
		t.Fatal(err)
	}
	s.cfg.LastResultIP = "172.64.53.67"
	s.activeIP = "172.64.53.69"
	s.status.Results = []speedtest.Result{{IP: "172.64.53.68"}}
	token, err := s.sessions.newSession()
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	request := func(method, remote, bearer, body string, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "/api/relay", strings.NewReader(body))
		r.RemoteAddr = remote
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s from %s: got status %d, want %d: %s", method, remote, w.Code, want, w.Body)
		}
		return w
	}
	request(http.MethodGet, "127.0.0.1:30000", "", "", http.StatusUnauthorized)
	request(http.MethodPut, "192.0.2.2:30000", token, `{"routes":[]}`, http.StatusForbidden)
	request(http.MethodPut, "127.0.0.1:30000", token, `{"routes":null}`, http.StatusBadRequest)
	request(http.MethodPut, "127.0.0.1:30000", token, `{"routes":[{"port":65536,"domain":"cdn.example.com"}]}`, http.StatusBadRequest)
	request(http.MethodPut, "127.0.0.1:30000", token, `{"routes":[{"port":25000.5,"domain":"cdn.example.com"}]}`, http.StatusBadRequest)
	w := request(http.MethodGet, "127.0.0.1:30000", token, "", http.StatusOK)
	var response struct {
		Routes     []relay.Route `json:"routes"`
		Candidates []string      `json:"candidates"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || response.Routes == nil || len(response.Routes) != 0 || strings.Join(response.Candidates, ",") != "172.64.53.69,172.64.53.68,172.64.53.67" {
		t.Fatalf("unexpected relay status: %s", w.Body)
	}
}

func TestStatusRestoresSavedResultsAndShowsCurrentRelayPrimaries(t *testing.T) {
	const saved, active, dedicated = "172.64.53.67", "172.64.53.68", "172.64.53.69"
	cfg := newTestConfig()
	cfg.LastResultIP, cfg.LastResultTime = saved, "2026-12-05 04:47:28"
	cfg.RelayRoutes = []relay.Route{
		{Port: 13570, Domain: "a.example.com", ProbeMode: relay.ProbeWS, ProbePath: "/"},
		{Port: 13571, Domain: "b.example.com"},
	}
	tested := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	cfg.RelaySelections = []relay.Selection{{Route: cfg.RelayRoutes[0], TestedAt: tested,
		Candidates: []string{"127.0.0.1", dedicated},
		Results:    []relay.ProbeResult{{IP: dedicated, Attempts: 3, Success: 3, MedianMS: 350}},
	}}
	s, err := New(cfg, "test-password", mustParseCIDRs(t))
	if err != nil {
		t.Fatal(err)
	}
	read := func() (Status, []relayPrimary) {
		t.Helper()
		w := httptest.NewRecorder()
		s.handleStatus(w, httptest.NewRequest(http.MethodGet, "/api/status", nil))
		var got struct {
			Status    Status
			SavedIP   string         `json:"saved_best_ip"`
			SavedTime string         `json:"saved_result_time"`
			Primaries []relayPrimary `json:"relay_primaries"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got.SavedIP != saved || got.SavedTime != cfg.LastResultTime || len(got.Primaries) != 2 || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("incorrect status: %s (%v)", w.Body, err)
		}
		return got.Status, got.Primaries
	}
	st, rows := read()
	if st.Running || st.LastRunTime != "" || len(st.Results) != 0 || st.BestIP != "" {
		t.Fatalf("saved metadata must not create a live result: %+v", st)
	}
	if r := rows[0]; r.IP != dedicated || r.Shared || r.TestedAt == nil || !r.TestedAt.Equal(tested) || r.Probe == nil || r.Probe.MedianMS != 350 {
		t.Fatalf("wrong independent primary: %+v", r)
	}
	if r := rows[1]; r.IP != saved || !r.Shared || r.TestedAt != nil || r.Probe != nil {
		t.Fatalf("wrong shared primary after startup: %+v", r)
	}
	s.activeIP = active
	_, rows = read()
	if rows[0].IP != dedicated || rows[1].IP != active {
		t.Fatalf("homepage did not reflect the current shared selection: %+v", rows)
	}
	cfg.RelaySelections[0].Candidates = nil
	_, rows = read()
	if rows[0].IP != "" || rows[0].Shared || rows[0].Probe != nil {
		t.Fatalf("homepage invented a fallback for an empty independent selection: %+v", rows[0])
	}
}

func TestRelayPrimaryNeedsTwoConsecutiveConfirmations(t *testing.T) {
	cfg := newTestConfig()
	route := relay.Route{Port: 13570, Domain: "cdn.example.com", ProbeMode: relay.ProbeWS, ProbePath: "/ws"}
	cfg.RelayRoutes = []relay.Route{route}
	cfg.RelaySelections = []relay.Selection{{Route: route, Candidates: []string{"172.64.53.67", "172.64.53.68"}}}
	s, err := New(cfg, "test-password", mustParseCIDRs(t))
	if err != nil {
		t.Fatal(err)
	}
	measurement := func(ip string) []relay.Selection {
		return []relay.Selection{{Route: route, Candidates: []string{ip, "172.64.53.67"}}}
	}
	s.applyStableRelayMeasurementsLocked(measurement("172.64.53.68"))
	if got := cfg.RelaySelections[0].Candidates[0]; got != "172.64.53.67" {
		t.Fatalf("single noisy round changed primary to %s", got)
	}
	s.applyStableRelayMeasurementsLocked(measurement("172.64.53.68"))
	if got := cfg.RelaySelections[0].Candidates[0]; got != "172.64.53.68" {
		t.Fatalf("confirmed candidate did not become primary: %s", got)
	}
}

func TestRelayMeasurementsAreIndependent(t *testing.T) {
	const shared, ipA, ipB = "172.64.53.67", "172.64.53.68", "172.64.53.69"
	cfg := newTestConfig()
	cfg.LastResultIP = shared
	cfg.RelayRoutes = []relay.Route{
		{Port: 13570, Domain: " A.Example.com. ", ProbeMode: relay.ProbeWS, ProbePath: "/a"},
		{Port: 13570, Domain: "b.example.com", ProbeMode: relay.ProbeHTTPS},
		{Port: 13571, Domain: "c.example.com"},
	}
	s, err := New(cfg, "test-password", mustParseCIDRs(t))
	if err != nil {
		t.Fatal(err)
	}
	a, b, legacy := cfg.RelayRoutes[0], cfg.RelayRoutes[1], cfg.RelayRoutes[2]
	if a.Domain != "a.example.com" || b.ProbePath != "/" {
		t.Fatalf("loaded rules were not normalized: %+v", cfg.RelayRoutes)
	}
	results := []speedtest.Result{{IP: ipA}, {IP: ipB}}
	measured := s.measureRelayRoutes(cfg.RelayRoutes, results, nil, func(_ context.Context, r relay.Route, ip string) (time.Duration, error) {
		switch {
		case r == a && ip == ipA, r == b && ip == ipB:
			return 100 * time.Millisecond, nil
		case ip == shared:
			return 200 * time.Millisecond, nil
		default:
			return 0, errors.New("failed handshake")
		}
	})
	if len(measured) != 2 {
		t.Fatalf("expected only rules with probing enabled, got %+v", measured)
	}
	s.applyRelayMeasurementsLocked(measured)
	for r, want := range map[relay.Route][]string{a: {ipA, shared}, b: {ipB, shared}, legacy: {"", shared}} {
		if got := s.relayCandidatesFor(r); !slices.Equal(got, want) {
			t.Errorf("%s candidates=%v want=%v", r.Key(), got, want)
		}
	}
	if cfg.LastResultIP != shared {
		t.Fatal("relay selection affected the DNS winner")
	}

	// The snapshot passed to a running measurement may outlive edits made in the UI.
	changed := a
	changed.ProbePath = "/edited"
	cfg.RelayRoutes = []relay.Route{changed, b, legacy}
	cfg.RelaySelections = nil
	s.applyRelayMeasurementsLocked(measured)
	if len(cfg.RelaySelections) != 1 || cfg.RelaySelections[0].Route != b {
		t.Fatalf("applied measurement for stale route: %+v", cfg.RelaySelections)
	}

	// Force a save error without relying on process-wide config-path initialization.
	cfg.MinSpeed = math.NaN()
	previous := cfg.RelaySelections[0]
	s.saveRelayMeasurementsLocked([]relay.Selection{{Route: b, Candidates: []string{ipA}}, {Route: changed, Candidates: []string{ipB}}})
	if len(cfg.RelaySelections) != 1 || !slices.Equal(cfg.RelaySelections[0].Candidates, previous.Candidates) {
		t.Fatalf("failed save changed the active selection: %+v", cfg.RelaySelections)
	}
}
