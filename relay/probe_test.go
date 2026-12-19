package relay

import (
	"context"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"
)

func TestProbeUsesRealHandshake(t *testing.T) {
	const ip = "172.64.53.67:443"
	for _, tc := range []struct {
		name, mode, domain, host, path string
		wantOK                         bool
	}{
		{"https redirect not followed", ProbeHTTPS, "example.com", "host.example.com", "/redirect?q=1", true},
		{"https error", ProbeHTTPS, "example.com", "host.example.com", "/error", false},
		{"valid upgrade", ProbeWS, "example.com", "host.example.com", "/ws?q=1", true},
		{"wrong accept", ProbeWS, "example.com", "host.example.com", "/wrong-accept", false},
		{"missing connection upgrade", ProbeWS, "example.com", "host.example.com", "/wrong-connection", false},
		{"http 200 is not an upgrade", ProbeWS, "example.com", "host.example.com", "/ok", false},
		{"wrong certificate name", ProbeHTTPS, "not-example.invalid", "host.example.com", "/ok", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.TLS.ServerName != tc.domain || r.Host != tc.host || r.URL.RequestURI() != tc.path {
					t.Errorf("unexpected request: SNI=%q Host=%q URI=%q", r.TLS.ServerName, r.Host, r.URL.RequestURI())
				}
				if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
					t.Error("probe should not send credentials")
				}
				switch r.URL.Path {
				case "/redirect":
					w.Header().Set("Location", "/unexpected")
					w.WriteHeader(http.StatusFound)
				case "/error":
					w.WriteHeader(http.StatusBadGateway)
				case "/ws", "/wrong-accept", "/wrong-connection":
					key := r.Header.Get("Sec-WebSocket-Key")
					if nonce, err := base64.StdEncoding.DecodeString(key); err != nil || len(nonce) != 16 ||
						r.Header.Get("Connection") != "Upgrade" || r.Header.Get("Upgrade") != "websocket" || r.Header.Get("Sec-WebSocket-Version") != "13" {
						t.Errorf("invalid upgrade request: %v", r.Header)
					}
					sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
					accept := base64.StdEncoding.EncodeToString(sum[:])
					if r.URL.Path == "/wrong-accept" {
						accept = "invalid"
					}
					if r.URL.Path != "/wrong-connection" {
						w.Header().Set("Connection", "Upgrade")
					}
					w.Header().Set("Upgrade", "websocket")
					w.Header().Set("Sec-WebSocket-Accept", accept)
					w.WriteHeader(http.StatusSwitchingProtocols)
				case "/ok":
					w.WriteHeader(http.StatusOK)
				default:
					t.Errorf("unexpected follow-up request: %s", r.URL)
				}
			}))
			defer server.Close()
			dial := func(ctx context.Context, network, address string) (net.Conn, error) {
				if network != "tcp" || address != ip {
					t.Errorf("unexpected destination: %s %s", network, address)
				}
				return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
			}
			route := Route{Port: 13570, Domain: tc.domain, ProbeMode: tc.mode, ProbePath: tc.path, ProbeHost: tc.host}
			elapsed, err := probe(context.Background(), route, dial, ip, server.Client().Transport.(*http.Transport))
			if (err == nil) != tc.wantOK || (tc.wantOK && elapsed <= 0) {
				t.Fatalf("probe: elapsed=%v err=%v wantOK=%t", elapsed, err, tc.wantOK)
			}
		})
	}
}

func TestProbeValidation(t *testing.T) {
	for _, path := range []string{"", "https://example.com/ws", "//example.com/ws", "/ws#fragment", "/bad path", `/bad\path`} {
		route := Route{Port: 13570, Domain: "example.com", ProbeMode: ProbeWS, ProbePath: path}
		if err := route.normalize(); err == nil {
			t.Errorf("accepted invalid path %q", path)
		}
	}
	route := Route{Port: 13570, Domain: "Example.com.", ProbeMode: ProbeHTTPS, ProbeHost: " EXAMPLE.com "}
	if err := route.normalize(); err != nil || route.ProbePath != "/" || route.ProbeHost != "" || route.Domain != "example.com" {
		t.Fatalf("route=%+v err=%v", route, err)
	}
	for _, ip := range []string{"127.0.0.1", "169.254.169.254", "example.com"} {
		if _, err := Probe(context.Background(), route, ip); err == nil {
			t.Errorf("accepted non-Cloudflare address %q", ip)
		}
	}
}

func TestMeasureHandshakeSelection(t *testing.T) {
	const current, faster, flaky, backup = "172.64.53.67", "172.64.53.68", "172.64.53.69", "172.64.53.70"
	route := Route{Port: 13570, Domain: "example.com", ProbeMode: ProbeWS, ProbePath: "/ws"}
	for _, tc := range []struct {
		name                  string
		currentMS, fasterMS   int
		allFail, currentFails bool
		want                  []string
	}{
		{"under 10 percent", 500, 465, false, false, []string{current, faster, backup}},
		{"under 30 ms", 200, 175, false, false, []string{current, faster, backup}},
		{"significantly faster", 500, 448, false, false, []string{faster, current, backup}},
		{"unreliable incumbent", 450, 500, false, true, []string{faster, backup}},
		{"all fail preserves existing order", 500, 450, true, true, []string{current, backup}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			counts := map[string]int{}
			measurement, ok := Measure(context.Background(), route, []string{current, backup}, []string{faster, flaky, current, "127.0.0.1"}, func(_ context.Context, r Route, ip string) (time.Duration, error) {
				if r != route {
					t.Fatalf("got route %+v", r)
				}
				counts[ip]++
				calls = append(calls, ip)
				if tc.allFail || counts[ip] == 2 && (ip == flaky || ip == current && tc.currentFails) {
					return 0, errors.New("handshake failed")
				}
				ms := map[string]int{current: tc.currentMS, faster: tc.fasterMS, flaky: 1, backup: 650}[ip]
				return time.Duration(ms+counts[ip]-2) * time.Millisecond, nil
			})
			if !ok || !slices.Equal(measurement.Candidates, tc.want) {
				t.Fatalf("ok=%t candidates=%v want=%v", ok, measurement.Candidates, tc.want)
			}
			ordered := []string{current, backup, faster, flaky}
			wantCalls := append(slices.Clone(ordered), backup, faster, flaky, current)
			wantCalls = append(wantCalls, faster, flaky, current, backup)
			wantCalls = append(wantCalls, flaky, current, backup, faster)
			wantCalls = append(wantCalls, current, backup, faster, flaky)
			if !slices.Equal(calls, wantCalls) {
				t.Fatalf("samples not interleaved: %v", calls)
			}
			for _, result := range measurement.Results {
				if result.Attempts != 5 || (!tc.allFail && result.IP == faster && result.MedianMS != int64(tc.fasterMS+1)) {
					t.Errorf("unexpected measurement: %+v", result)
				}
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if result, ok := Measure(ctx, route, []string{current}, []string{faster}, func(context.Context, Route, string) (time.Duration, error) {
		cancel()
		return time.Millisecond, nil
	}); ok || len(result.Candidates) != 0 || len(result.Results) != 0 {
		t.Fatalf("published partial result on cancellation: %+v", result)
	}
}
