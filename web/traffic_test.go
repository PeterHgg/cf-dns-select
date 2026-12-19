package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestTrafficRatesAndRetention(t *testing.T) {
	m := &trafficMonitor{}
	start := time.Unix(1700000000, 0)
	const old, added = "relay:1", "relay:2"
	m.record(start, map[string]bytePair{allTraffic: {100, 200}, old: {100, 200}}, nil)
	m.record(start.Add(4*time.Second), map[string]bytePair{allTraffic: {5_000_100, 1_000_200}, old: {5_000_100, 1_000_200}}, nil)
	if len(m.frames[0].rates) != 0 || m.frames[1].rates[old] != [2]float64{10, 2} || m.frames[1].rates[allTraffic] != [2]float64{10, 2} {
		t.Fatalf("incorrect rate or initial gap: %v / %v", m.frames[0], m.frames[1])
	}
	m.record(start.Add(8*time.Second), map[string]bytePair{allTraffic: {6_000_100, 3_000_200}, added: {500_000, 500_000}}, nil)
	rates := m.frames[2].rates
	if _, ok := rates[old]; ok || rates[added] != [2]float64{1, 1} || rates[allTraffic] != [2]float64{2, 4} {
		t.Fatalf("incorrect rates after replacing a rule: %v", rates)
	}
	m.record(start.Add(9*time.Second), map[string]bytePair{allTraffic: {2, 3}, added: {2, 3}}, nil)
	m.record(start.Add(50*time.Second), map[string]bytePair{allTraffic: {50, 100}}, nil)
	if len(m.frames[3].rates) != 0 || len(m.frames[4].rates) != 0 {
		t.Fatal("reset or missing interval created a rate")
	}
	for i := range trafficHistory + 1 {
		m.record(start.Add(time.Minute+time.Duration(i)*trafficInterval), map[string]bytePair{allTraffic: {100, 100}}, nil)
	}
	oldest := m.frames[m.next].time
	if m.count != trafficHistory || oldest != start.Add(time.Minute+trafficInterval).UnixMilli() {
		t.Fatalf("wrong history boundary count=%d first=%d", m.count, oldest)
	}
}

func TestTrafficAPIAuthenticatedAndSelectsSource(t *testing.T) {
	s, err := New(newTestConfig(), "test-password", mustParseCIDRs(t))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	sources := []trafficSource{{ID: allTraffic, Name: "透传服务合计", Connections: 3, Transfer: 21_250_000},
		{ID: "relay:1", Name: "13570 · cdn.example.com", Connections: 2, Transfer: 13_750_000},
		{ID: "relay:2", Name: "13571 · cdn.example.com", Connections: 1, Transfer: 7_500_000}}
	s.traffic.record(now, map[string]bytePair{allTraffic: {}, "relay:1": {}, "relay:2": {}}, sources)
	s.traffic.record(now.Add(5*time.Second), map[string]bytePair{allTraffic: {18_750_000, 2_500_000}, "relay:1": {12_500_000, 1_250_000}, "relay:2": {6_250_000, 1_250_000}}, sources)
	token, err := s.sessions.newSession()
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	request := func(method, query, bearer, remote string, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "/api/traffic"+query, nil)
		r.RemoteAddr = remote
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("expected %d, got %d: %s", want, w.Code, w.Body)
		}
		return w
	}
	const loopback = "127.0.0.1:30000"
	request(http.MethodGet, "", "", loopback, http.StatusUnauthorized)
	request(http.MethodGet, "", token, "192.0.2.2:30000", http.StatusForbidden)
	request(http.MethodPost, "", token, loopback, http.StatusMethodNotAllowed)
	for _, tc := range []struct {
		query, id string
		rate      [2]float64
	}{{"", allTraffic, [2]float64{30, 4}}, {"?source=relay:1", "relay:1", [2]float64{20, 2}}, {"?source=removed", allTraffic, [2]float64{30, 4}}} {
		w := request(http.MethodGet, tc.query, token, loopback, http.StatusOK)
		var got struct {
			Source  string
			Sources []trafficSource
			Points  []trafficPoint
		}
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got.Source != tc.id || len(got.Sources) != 3 || got.Sources[0] != sources[0] || len(got.Points) != 2 || got.Points[0].Rate != nil || got.Points[1].Rate == nil || *got.Points[1].Rate != tc.rate {
			t.Fatalf("invalid response: %s (%v)", w.Body, err)
		}
	}
}
